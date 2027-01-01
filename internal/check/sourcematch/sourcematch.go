// Package sourcematch compares a published package with its public source.
package sourcematch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/check/install"
	"sqrt/internal/check/place"
	"sqrt/internal/check/suspect"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/source"
)

const (
	part    = "package source"
	maxJSON = 20 << 20
	maxFile = 50 << 20
)

// Check compares files by their git hash, so it never downloads the source.
type Check struct {
	Guard                           *guard.Guard
	NPMURL, PyPIURL, APIURL, RawURL string
}

// New returns a check that uses the public services.
func New(g *guard.Guard) Check {
	return Check{Guard: g, NPMURL: "https://registry.npmjs.org", PyPIURL: "https://pypi.org", APIURL: "https://api.github.com", RawURL: "https://raw.githubusercontent.com"}
}

// Run reports install-time files and code that differ from the source. Built files
// often differ for good reasons, so these are only counted.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	if s.Target.Kind != "npm" && s.Target.Kind != "pypi" {
		return nil
	}
	o, err := c.origin(ctx, s.Target)
	detail := ""
	if err == nil {
		detail, err = c.compare(ctx, s, o, out)
		if errors.Is(err, errNoMatch) && o.commit != "" && o.named != "" && o.named != o.repo {
			// The signed record names a repository that only holds the release steps.
			detail, err = c.compare(ctx, s, origin{repo: o.named, dir: o.dir}, out)
			detail += "; its signed build record names another repository, github.com/" + o.repo
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cov := model.Coverage{Part: part, Status: model.Completed, Detail: detail}
	if err != nil {
		cov.Status, cov.Detail = model.Skipped, "not compared with its source: "+err.Error()
	}
	out.AddCoverage(cov)
	return nil
}

// tree is the source at one commit.
type tree struct {
	paths map[string]string // path to git hash
	blobs map[string]string // git hash to one path
}

var errNoMatch = errors.New("none of its files are in")

func (c Check) compare(ctx context.Context, s *model.Snapshot, o origin, out model.Sink) (string, error) {
	src, ref, how, err := c.source(ctx, o, s.Target)
	if err != nil {
		return "", err
	}
	files, err := list(s.Root, s.Target.Kind)
	if err != nil {
		return "", err
	}
	prefixes := src.prefixes(files, o.dir)
	matched, real := 0, 0 // real leaves out files that any project could share
	var changed []file
	for i := range files {
		f := &files[i]
		for _, id := range f.ids {
			f.same = f.same || src.blobs[id] != ""
		}
		if f.same {
			matched++
			if f.size > 0 && !shared.MatchString(path.Base(f.rel)) {
				real++
			}
			continue
		}
		for _, p := range prefixes {
			if src.paths[path.Join(p, f.short)] != "" {
				f.differs = true
			}
		}
		if f.differs && codeFile.MatchString(f.rel) && !rebuilt.MatchString(f.short) {
			changed = append(changed, *f)
		}
	}
	where := "github.com/" + o.repo + " at " + how
	if matched == 0 || real == 0 && s.Target.Kind != "npm" { // for npm, the package's name settles it
		return "", fmt.Errorf("%w %s", errNoMatch, where)
	}

	special := map[string]bool{} // files reported as part of installation
	report := func(f file, level model.Level, title, evidence string) {
		special[f.rel] = true
		out.AddFinding(model.Finding{ID: "source-install-file", Class: "E3", Title: title, Evidence: evidence, Severity: level, Confidence: model.Confirmed, Producer: "sqrt",
			Why: "Attackers who take over a release add files that never appear in the public source.", Fix: "Read this file before installing, or ask the maintainers about it.",
			Location: model.Location{File: f.rel}})
	}
	byPath := map[string]file{}
	for _, f := range files {
		byPath[f.rel] = f
	}
	unsure := ""
	if s.Target.Kind == "npm" {
		if unsure, err = c.scripts(ctx, s, o, ref, src, prefixes, byPath, out, report); err != nil {
			return "", err
		}
	}
	for _, f := range files {
		if path.Base(f.rel) == "setup.py" && strings.HasPrefix(f.rel, "sdist/") && strings.Count(f.rel, "/") == 2 && !f.same && !f.differs {
			report(f, model.Medium, "Runs a file while installing that is not in its source", "not in "+where+"; some build tools create it")
		}
	}
	for _, f := range files {
		if name := path.Base(f.rel); !f.same && (strings.HasSuffix(name, ".pth") || name == "sitecustomize.py" || name == "usercustomize.py") {
			report(f, startLevel(s.Root, f, byPath), "Runs code when Python starts that is not in the package's source", "not in "+where)
		}
	}
	for _, f := range changed {
		if !special[f.rel] {
			out.AddFinding(model.Finding{ID: "source-changed-code", Class: "E3", Title: "Code differs from the same file in the package's source", Evidence: "differs from " + where,
				Severity: model.Medium, Confidence: model.Confirmed, Producer: "sqrt", Why: "Some release steps change files, for example to add a version. An attacker could do the same.",
				Fix: "Compare the two files.", Location: model.Location{File: f.rel}})
		}
	}
	detail := fmt.Sprintf("%d of %d files match %s", matched, len(files), where)
	var extra []string
	built := 0
	for _, f := range files {
		if f.same || f.differs || special[f.rel] {
			continue
		}
		if codeFile.MatchString(f.rel) && !builtFile.MatchString(f.short) {
			extra = append(extra, f.rel)
		} else {
			built++
		}
	}
	if built > 0 {
		detail += fmt.Sprintf("; %d could not be verified, which is normal for built files", built)
	}
	if len(extra) > 0 {
		shown := strings.Join(extra[:min(3, len(extra))], ", ")
		if more := len(extra) - 3; more > 0 {
			shown += fmt.Sprintf(" and %d more", more)
		}
		detail += "; code that the source does not have: " + shown
	}
	if unsure != "" {
		return "", fmt.Errorf("%s. But %s", detail, unsure)
	}
	return detail, nil
}

var imports = regexp.MustCompile(`\bimport\s+([A-Za-z_][\w.]*)`)

// startLevel rates a start-up file that the source lacks. Some builds create a harmless
// one, so it is HIGH only if it does something unusual or loads code the source lacks too.
func startLevel(root string, f file, files map[string]file) model.Level {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.rel)))
	if err != nil || !strings.HasSuffix(f.rel, ".pth") || install.HarmfulStart(string(b)) {
		return model.High
	}
	for _, m := range imports.FindAllStringSubmatch(string(b), -1) {
		module := path.Join(path.Dir(f.rel), strings.ReplaceAll(m[1], ".", "/"))
		for _, p := range []string{module + ".py", module + "/__init__.py"} {
			if x, ok := files[p]; ok && !x.same && !x.differs {
				return model.High
			}
		}
	}
	return model.Medium
}

// scripts compares the install scripts, and the files they run. unsure says why the
// source may belong to another package, or could not be read.
func (c Check) scripts(ctx context.Context, s *model.Snapshot, o origin, ref string, src tree, prefixes []string, files map[string]file, out model.Sink,
	report func(f file, level model.Level, title, evidence string)) (unsure string, err error) {
	const rel = "package/package.json"
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return "", err
	}
	defer root.Close()
	b, err := root.ReadFile(rel)
	if err != nil {
		return "", nil // the install check reports this
	}
	ours, err := install.Scripts(b)
	if err != nil {
		return "", nil
	}
	var theirs map[string]string // nil if the source's package.json is not known
	for _, p := range prefixes {
		if theirs = c.sourceScripts(ctx, o.repo, ref, path.Join(p, "package.json"), src, b, s.Target.Name); theirs != nil {
			break
		}
	}
	if theirs == nil {
		unsure = "no package.json for " + s.Target.Name + " could be read there, so this may be another project's source"
	}
	for _, n := range install.Names {
		if ours[n] == "" {
			continue
		}
		added := theirs != nil && theirs[n] == ""
		if theirs != nil && theirs[n] != ours[n] {
			level, evidence := model.High, n+" is not in the source"
			if !added {
				level, evidence = model.Medium, n+" is different in the source" // some builds replace it
			}
			out.AddFinding(model.Finding{ID: "source-install-script", Class: "E3", Title: "Its install script is not the one in its source", Evidence: evidence,
				Severity: level, Confidence: model.Confirmed, Producer: "sqrt", Why: "Adding an install script is the most common way to hide malware in a hijacked release.",
				Fix: "Do not install it until you know why the script was added.", Location: model.Location{File: rel}})
		}
		for _, f := range install.Files(ctx, root, "package", ours[n], ours) {
			known, ok := files[f.Path]
			if !ok || known.same || f.Path == rel {
				continue
			}
			level, title := model.Medium, "Runs a file while installing that is not in its source"
			if added || known.differs {
				level = model.High
			}
			if known.differs {
				title = "Runs a file while installing that differs from its source"
			}
			report(known, level, title, "started by "+n)
		}
	}
	// npm also runs the commands in binding.gyp.
	if build := install.Build(root, "package"); build != "" {
		for _, f := range append(install.Files(ctx, root, "package", build, nil), suspect.Script{Path: "package/binding.gyp"}) {
			if known, ok := files[f.Path]; ok && !known.same {
				title := "Runs a file while installing that is not in its source"
				if known.differs {
					title = "Runs a file while installing that differs from its source"
				}
				report(known, model.High, title, "part of its build")
			}
		}
	}
	return unsure, nil
}

// sourceScripts reads the scripts of the source's package.json, if it is the same package.
func (c Check) sourceScripts(ctx context.Context, repo, ref, file string, src tree, ours []byte, name string) map[string]string {
	id := src.paths[file]
	if id == "" {
		return nil
	}
	b := ours
	if source.BlobID(ours) != id {
		var err error
		if b, err = c.Guard.Get(ctx, c.RawURL+"/"+repo+"/"+escape(ref)+"/"+escape(file), maxJSON); err != nil || source.BlobID(b) != id {
			return nil
		}
	}
	var theirs struct{ Name string }
	if json.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &theirs) != nil || theirs.Name != name {
		return nil
	}
	scripts, err := install.Scripts(b)
	if err != nil {
		return nil
	}
	return scripts
}

type file struct {
	size          int
	rel, short    string // in the download, and as the source would name it
	ids           []string
	same, differs bool
}

var (
	codeFile  = regexp.MustCompile(`\.([mc]?[jt]s|[jt]sx|py|sh|rb|pl|ps1)$`)
	builtFile = regexp.MustCompile(`(^|/)(dist|build|lib|out|esm|cjs|umd|es|bundles?|node_modules)/|\.min\.|\.d\.[mc]?ts$|(^|/)_?version(_info)?\.py$|(^|/)version\.[mc]?[jt]s$`)
	// rebuilt files are often in the source too, but made again for each release.
	rebuilt   = regexp.MustCompile(`(^|/)(dist|build|out|umd|bundles?)/|\.min\.|\.d\.[mc]?ts$|(^|/)_?version(_info)?\.py$|(^|/)version\.[mc]?[jt]s$`)
	shared    = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|authors|code_of_conduct|security|contributing)|^\.(gitignore|npmignore|editorconfig|gitattributes|nvmrc|prettierrc)$`)
	generated = regexp.MustCompile(`^package/package\.json$|^sdist/[^/]+/(PKG-INFO|(src/)?[^/]+\.egg-info/.*)$|^wheel[^/]*/[^/]+\.dist-info/.*$`)
	wheelData = regexp.MustCompile(`^[^/]+\.data/[^/]+/`)
)

// list hashes the package's files, except for those a release always rewrites.
func list(root, kind string) ([]file, error) {
	var out []file
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel := place.Relative(root, p)
		if generated.MatchString(rel) || strings.Contains("/"+rel, "/node_modules/") {
			return nil
		}
		if st, err := d.Info(); err != nil || st.Size() > maxFile {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if string(b) == install.SetuptoolsPth {
			return nil // made by its build
		}
		f := file{rel: rel, size: len(b), ids: []string{source.BlobID(b)}}
		if bytes.Contains(b, []byte("\r\n")) {
			f.ids = append(f.ids, source.BlobID(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))))
		}
		_, f.short, _ = strings.Cut(rel, "/") // package/, wheel/ or sdist/
		if strings.HasPrefix(rel, "sdist/") {
			_, f.short, _ = strings.Cut(f.short, "/")
		}
		f.short = wheelData.ReplaceAllString(f.short, "")
		out = append(out, f)
		return nil
	})
	return out, err
}

// prefixes guesses the source folder that the package was made from: the one it
// names, and the one where most of the same files are.
func (t tree) prefixes(files []file, named string) []string {
	count := map[string]int{}
	for _, f := range files {
		for _, id := range f.ids {
			if p := t.blobs[id]; p == f.short {
				count["."]++
			} else if before, ok := strings.CutSuffix(p, "/"+f.short); ok {
				count[before]++
			}
		}
	}
	best := slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		if count[a] != count[b] {
			return count[b] - count[a]
		}
		return strings.Compare(a, b)
	})
	out := []string{path.Clean(named)}
	for _, p := range append(best[:min(len(best), 2)], ".", "src") {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func escape(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = urlEscape(parts[i])
	}
	return strings.Join(parts, "/")
}
