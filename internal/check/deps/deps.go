// Package deps finds known-vulnerable and known-malicious dependencies.
package deps

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"sqrt/internal/check/place"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

const (
	part    = "dependencies"
	kevPart = "known-exploited list"
	bomName = "bom.cdx.json"
)

// Runner runs an engine. engine.Manager is the real one.
type Runner interface {
	Run(ctx context.Context, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}

// Check compares a target's dependencies with public lists of known problems.
type Check struct {
	Engine  Runner
	Guard   *guard.Guard
	DepsURL string
	KEVURL  string
	NPMURL  string
	Offline *Data // use data on this computer instead of the services
}

// New returns a check that uses the public services.
func New(r Runner, g *guard.Guard) Check {
	return Check{
		Engine:  r,
		Guard:   g,
		DepsURL: "https://api.deps.dev",
		KEVURL:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		NPMURL:  "https://registry.npmjs.org",
	}
}

// Run reports problems as findings, and anything it could not check as coverage.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	work, err := os.MkdirTemp("", "sqrt-deps-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	var findings []model.Finding
	var coverage []model.Coverage
	if s.Target.Kind == "npm" || s.Target.Kind == "pypi" {
		findings, coverage = c.checkPackage(ctx, s, work)
	} else {
		findings, coverage = c.checkFolder(ctx, s, mode, work, out)
	}
	for _, cov := range coverage {
		out.AddCoverage(cov)
	}
	if c.Offline != nil {
		out.AddCoverage(c.Offline.coverage(time.Now()))
	}
	if len(findings) > 0 {
		out.AddCoverage(c.markExploited(ctx, findings))
	}
	for _, f := range findings {
		out.AddFinding(f)
	}
	return nil
}

func failed(err error) []model.Coverage {
	return []model.Coverage{{Part: part, Required: true, Status: model.Failed, Detail: err.Error()}}
}

// checkPackage checks a published package, which rarely includes a lock file.
func (c Check) checkPackage(ctx context.Context, s *model.Snapshot, work string) ([]model.Finding, []model.Coverage) {
	packages, estimated, resolveErr := c.resolve(ctx, s.Target)
	// The package's own copies of its dependencies are what really gets installed.
	known := map[pkg]bool{newPkg(s.Target.Kind, s.Target.Name, s.Target.Version): true}
	v := takeInventory(s.Root)
	for p := range v.installed {
		known[p] = true
		if !slices.Contains(packages, p) {
			packages = append(packages, p)
		}
	}
	bom := filepath.Join(work, bomName)
	if err := writeBOM(bom, packages); err != nil {
		return nil, failed(err)
	}
	args := []string{"-L", bom}
	for _, p := range v.locks {
		if path.Base(p) == "npm-shrinkwrap.json" && strings.Count(p, "/") <= 1 { // the only lock file npm obeys here
			args = append(args, "-L", v.explicit(p))
		}
	}
	got, err := c.scan(ctx, work, s.Root, true, args...)
	if err != nil {
		return nil, failed(err)
	}
	v.locate(got.findings)
	if estimated {
		markEstimated(got.findings, known)
	}
	if resolveErr != nil && estimated {
		return got.findings, failed(fmt.Errorf("exact versions were estimated; %w", resolveErr))
	}
	if resolveErr != nil {
		return got.findings, failed(resolveErr)
	}
	detail := fmt.Sprintf("%d packages checked", len(packages))
	if len(packages) == 1 {
		detail = "1 package checked"
	}
	if estimated {
		detail += "; exact versions were estimated"
	}
	return got.findings, []model.Coverage{{Part: part, Required: true, Status: model.Completed, Detail: detail}}
}

// markEstimated lowers the confidence of flaws in versions we only expect npm to install.
func markEstimated(findings []model.Finding, known map[pkg]bool) {
	for i := range findings {
		f := &findings[i]
		certain := f.Location.File != ""
		for p := range known {
			certain = certain || strings.HasPrefix(f.Evidence, p.name+" "+p.version+" (")
		}
		if !certain {
			f.Confidence = model.Likely
			f.Why = "This version fits what the package asks for, but it is an estimate: npm may install a newer, fixed version."
		}
	}
}

func (c Check) checkFolder(ctx context.Context, s *model.Snapshot, mode model.Mode, work string, out model.Sink) ([]model.Finding, []model.Coverage) {
	v := takeInventory(s.Root)
	if mode == model.Vet {
		if err := v.checkIncludes(); err != nil {
			return nil, failed(err)
		}
	}
	args := []string{"--recursive", s.Root}
	for _, p := range v.extra(mode) {
		args = append(args, "-L", v.explicit(p))
	}
	strictArgs := slices.Clone(args)
	if len(v.installed) > 0 {
		bom := filepath.Join(work, bomName)
		if err := writeBOM(bom, slices.Collect(maps.Keys(v.installed))); err != nil {
			return nil, failed(err)
		}
		strictArgs = append(strictArgs, "-L", bom)
	}
	full, err := c.scan(ctx, work, s.Root, true, strictArgs...)
	if err != nil {
		return nil, failed(err)
	}
	v.compare(full.files, full.stderr)

	fromLocks := targetKeys(full.findings)
	hidden := map[string]bool{}
	if mode == model.Own && len(fromLocks) > 0 {
		// If the project's settings cannot be applied, show everything.
		if visible, err := c.scan(ctx, work, s.Root, false, args...); err == nil {
			shown := targetKeys(visible.findings)
			for k := range fromLocks {
				hidden[k] = !shown[k]
			}
		}
	}
	var findings []model.Finding
	for _, f := range full.findings {
		installed := f.Location.File == ""
		switch {
		case hidden[key(f)]:
			if !installed {
				out.AddIgnored(1)
			}
		case installed && fromLocks[key(f)]: // already reported from a lock file
		default:
			findings = append(findings, v.soften(f))
		}
	}
	v.locate(findings)
	done := "no dependency files found"
	if read := sortedKeys(full.files); len(read) > 0 {
		read = slices.DeleteFunc(read, func(p string) bool { return p == "" })
		if len(v.installed) > 0 {
			read = append(read, "node_modules")
		}
		done = "read " + some(read)
	}
	return findings, v.coverage(done)
}

func key(f model.Finding) string { return f.ID + "\x00" + f.Evidence }

// targetKeys returns the keys of findings that come from a file in the target.
func targetKeys(fs []model.Finding) map[string]bool {
	set := map[string]bool{}
	for _, f := range fs {
		if f.Location.File != "" {
			set[key(f)] = true
		}
	}
	return set
}

// extra lists dependency files the engine would skip by itself.
func (v *inventory) extra(mode model.Mode) []string {
	var out []string
	for _, p := range v.locks {
		// In your own app these belong to installed packages, which are checked directly.
		if mode == model.Vet && inModules(p) && extractors[path.Base(p)] != "" {
			out = append(out, p)
		}
	}
	for _, p := range sortedKeys(v.requirements) {
		if !engineFinds.MatchString(path.Base(p)) && !v.empty[p] {
			out = append(out, p)
		}
	}
	return out
}

// engineFinds matches requirements files that OSV-Scanner finds by name.
var engineFinds = regexp.MustCompile(`^(.*[-_.])?requirements([-_.].*)?\.txt$`)

// extractors names the format to use for a file passed explicitly.
var extractors = map[string]string{
	"package-lock.json":   "package-lock.json",
	"npm-shrinkwrap.json": "package-lock.json",
	"yarn.lock":           "yarn.lock",
	"pnpm-lock.yaml":      "pnpm-lock.yaml",
}

func (v *inventory) explicit(p string) string {
	format := extractors[path.Base(p)]
	if format == "" {
		format = "requirements.txt"
	}
	return format + ":" + filepath.Join(v.root, filepath.FromSlash(p))
}

// soften lowers the confidence of a flaw in a version that is allowed but not fixed.
func (v *inventory) soften(f model.Finding) model.Finding {
	name, _, _ := strings.Cut(f.Evidence, " ")
	for _, loose := range v.requirements[f.Location.File] {
		if newPkg("pypi", loose, "") == newPkg("pypi", name, "") {
			f.Confidence = model.Likely
			f.Why = "This file allows a version with a published security flaw. A newer one may be installed instead."
		}
	}
	return f
}

// locate points findings from our own package list at the installed copy, if there is one.
func (v *inventory) locate(findings []model.Finding) {
	for i := range findings {
		f := &findings[i]
		if f.Location.File != "" {
			continue
		}
		for p, file := range v.installed {
			if strings.HasPrefix(f.Evidence, p.name+" "+p.version+" (") {
				f.Location.File = file
			}
		}
	}
}

type scanned struct {
	findings []model.Finding
	files    map[string]map[string]bool
	stderr   []byte
}

// scan runs OSV-Scanner. With strict set, the target's own settings cannot hide anything.
func (c Check) scan(ctx context.Context, work, root string, strict bool, target ...string) (scanned, error) {
	pin, err := engine.PinFor("osv-scanner", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return scanned{}, err
	}
	dir, err := os.MkdirTemp(work, "run-")
	if err != nil {
		return scanned{}, err
	}
	output := filepath.Join(dir, "result.json")
	args := []string{"scan", "source", "--format", "json", "--output-file", output, "--all-packages",
		"--no-resolve",          // a pom.xml can name servers to contact
		"--no-call-analysis=go", // this would build the target
	}
	if c.Offline != nil {
		args = append(args, "--offline-vulnerabilities")
	}
	if strict {
		empty := filepath.Join(dir, "empty.toml")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			return scanned{}, err
		}
		args = append(args, "--no-ignore", "--config", empty)
	}
	got, err := c.Engine.Run(ctx, pin, work, append(args, target...)...)
	if err != nil {
		return scanned{}, err
	}
	r := scanned{stderr: got.Stderr}
	switch got.ExitCode {
	case 0, 1: // nothing found, findings
	case 128: // no packages found
		return r, nil
	default:
		return scanned{}, fmt.Errorf("osv-scanner failed with exit code %d: %s", got.ExitCode, place.LastLine(got.Stderr))
	}
	b, err := os.ReadFile(output)
	if err != nil {
		return scanned{}, fmt.Errorf("osv-scanner gave no result: %w", err)
	}
	r.findings, r.files, err = parseOSV(b, root)
	return r, err
}
