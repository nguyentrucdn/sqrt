// Package install finds what a package does when it is installed or when Python starts.
package install

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/check/suspect"
	"sqrt/internal/model"
)

const part = "install behaviour"

// Check reads install scripts. It never runs them.
type Check struct{}

type scan struct {
	root *os.Root
	kind string
	mode model.Mode
	out  model.Sink
	ok   bool
	seen map[string]bool // findings already reported
}

// Run reports install scripts, and signs of harm in them and in the files they run.
func (Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	c := &scan{root: root, kind: s.Target.Kind, mode: mode, out: out, ok: true, seen: map[string]bool{}}
	err = filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel := place.Relative(s.Root, p)
		if err != nil {
			c.problem(true, "could not read "+rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		switch name := path.Base(rel); {
		case name == "package.json" && c.installs(rel):
			c.npm(rel)
		case name == "setup.py" && !place.IsExample(rel) && !inModules(rel):
			c.python(rel)
		case name == "pyproject.toml" && !place.IsExample(rel) && !inModules(rel):
			c.backend(rel)
		case strings.HasSuffix(strings.ToLower(name), ".pth") && !place.IsExample(rel):
			c.pth(rel)
		case (name == "sitecustomize.py" || name == "usercustomize.py") && atTop(rel):
			c.customize(rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if c.ok {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Completed, Required: true})
	}
	return nil
}

func (c *scan) problem(required bool, detail string) {
	status := model.Skipped
	if required {
		status, c.ok = model.Failed, false
	}
	c.out.AddCoverage(model.Coverage{Part: part, Status: status, Required: required, Detail: detail})
}

func inModules(rel string) bool { return strings.Contains("/"+rel, "/node_modules/") }

var installedPackage = regexp.MustCompile(`(^|/)node_modules/(@[^/]+/)?[^/]+/package\.json$`)

// installs reports whether npm would run this package's install scripts.
func (c *scan) installs(rel string) bool {
	switch {
	case inModules(rel):
		return installedPackage.MatchString(rel)
	case c.kind == "npm":
		return strings.Count(rel, "/") <= 1
	}
	return !place.IsExample(rel)
}

// atTop reports whether a file lands directly in Python's package folder.
func atTop(rel string) bool { return topFolder.MatchString(path.Dir(rel)) }

var topFolder = regexp.MustCompile(`^\.$|(^|/)(wheel[^/]*|site-packages|[^/]+\.data/(purelib|platlib))$`)

func (c *scan) read(rel string) (string, bool) {
	st, err := c.root.Stat(rel)
	if err == nil && st.Mode().IsRegular() && st.Size() <= 5<<20 {
		if b, err := c.root.ReadFile(rel); err == nil {
			return string(bytes.TrimPrefix(b, []byte("\ufeff"))), true
		}
	}
	c.problem(true, "could not read "+rel)
	return "", false
}

func (c *scan) npm(rel string) {
	text, ok := c.read(rel)
	if !ok {
		return
	}
	scripts, err := Scripts([]byte(text))
	if err != nil {
		c.problem(!inModules(rel) || c.mode == model.Vet, "could not read "+rel)
		return
	}
	names := slices.Clone(Names)
	if c.kind != "npm" && c.kind != "pypi" && !inModules(rel) {
		names = append(names, "preprepare", "prepare", "postprepare") // npm runs these in a repository
	}
	dir := path.Dir(rel)
	for _, n := range names {
		if scripts[n] != "" {
			c.script(rel, lineOf(text, n), dir, n, expand(scripts[n], scripts, 0))
		}
	}
	gyp := path.Join(dir, "binding.gyp")
	if st, err := c.root.Stat(gyp); err == nil && st.Mode().IsRegular() && scripts["install"] == "" && scripts["preinstall"] == "" {
		if text, ok := c.read(gyp); ok {
			var commands []string
			for _, m := range gypCommand.FindAllStringSubmatch(text, -1) {
				commands = append(commands, m[1])
			}
			c.script(gyp, 0, dir, "build", strings.ReplaceAll(strings.Join(append(commands, "node-gyp rebuild"), " ; "), `\"`, `"`))
		}
	}
}

// Names are the scripts npm runs when it installs a published package.
var Names = []string{"preinstall", "install", "postinstall"}

// Scripts returns the scripts in a package.json file.
func Scripts(body []byte) (map[string]string, error) {
	// Exact names matter: npm ignores "Scripts", which a Go struct would accept.
	var file, raw map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimPrefix(body, []byte("\ufeff")), &file); err != nil {
		return nil, err
	}
	json.Unmarshal(file["scripts"], &raw)
	out := map[string]string{}
	for k, v := range raw {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out[k] = s
		}
	}
	return out, nil
}

// Files returns the files that a script runs, relative to root.
func Files(root *os.Root, dir, name string, scripts map[string]string) []suspect.Script {
	files, _ := suspect.Reach(root, dir, expand(scripts[name], scripts, 0))
	return files
}

var (
	gypCommand = regexp.MustCompile(`<!@?\((.*?)\)["'\s,\]]`)
	runScript  = regexp.MustCompile(`\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?(?:-\S+\s+)*([A-Za-z0-9:_.-]+)`)
)

// expand adds the commands behind "npm run name" to a command.
func expand(command string, scripts map[string]string, depth int) string {
	if depth > 5 {
		return command
	}
	out := command
	for _, m := range runScript.FindAllStringSubmatch(command, -1) {
		if s := scripts[m[1]]; s != "" {
			out += " ; " + expand(s, scripts, depth+1)
		}
	}
	return out
}

func lineOf(text, key string) int {
	if i := strings.Index(text, `"`+key+`"`); i >= 0 {
		return 1 + strings.Count(text[:i], "\n")
	}
	return 0
}

func (c *scan) script(rel string, line int, dir, name, command string) {
	if c.mode == model.Vet {
		c.add(model.Finding{ID: "install-script", Class: "E2", Title: "Runs a program when it is installed", Severity: model.Low, Confidence: model.Confirmed,
			Evidence: name + " runs: " + suspect.Short(command), Why: "Install scripts run with your access before you use the package. Many good packages have them.",
			Fix: "Read the script first, or install with scripts turned off (npm install --ignore-scripts).", Location: model.Location{File: rel, Line: line}})
	}
	for _, s := range suspect.In(command) {
		c.sign(s, rel, line, name+" runs: "+suspect.Short(command))
	}
	files, missing := suspect.Reach(c.root, dir, command)
	for _, f := range files {
		c.judge(f.Path, f.Body, "started by "+name+" in "+rel)
	}
	for _, m := range missing {
		// In a repository, a build often creates the file later.
		c.problem(c.kind == "npm" && c.mode == model.Vet, "an install script runs a file that is missing: "+m)
	}
}

var (
	network = regexp.MustCompile(`\bhttps?\.(get|request)\(|\bfetch\(|\baxios\b|\brequire\(["'](got|node-fetch|request|follow-redirects)["']\)|\burllib\.request\b|\burlretrieve\b|\burlopen\b|\brequests\.(get|post)\(|\bhttp\.client\b|\bsocket\.(socket|create_connection)\(`)
	starts  = regexp.MustCompile(`\bchild_process\b|\bchmod(Sync)?\(|\bsubprocess\b|\bos\.(system|popen|exec\w+)\(`)
)

// judge looks for signs of harm in a file that runs during installation.
func (c *scan) judge(rel, body, how string) {
	signs := suspect.In(body)
	for _, s := range signs {
		c.sign(s, rel, s.Line, fmt.Sprintf("line %d, %s", s.Line, how))
	}
	loc := model.Location{File: rel}
	if n := network.FindStringIndex(body); n != nil && starts.MatchString(body) && c.mode == model.Vet {
		loc.Line = 1 + strings.Count(body[:n[0]], "\n")
		c.add(model.Finding{ID: "install-downloads", Class: "E2", Title: "Uses the network and runs programs while installing", Severity: model.Medium, Confidence: model.Likely,
			Evidence: fmt.Sprintf("line %d, %s", loc.Line, how), Why: "Good packages do this to fetch ready-made programs. Harmful ones do it to fetch malware.",
			Fix: "Check which address it uses, and that the download is verified.", Location: loc})
	}
	if l := suspect.Unreadable(body); l > 0 && !slices.ContainsFunc(signs, func(s suspect.Sign) bool { return s.ID == "hidden-code" }) {
		loc.Line = l
		c.add(model.Finding{ID: "install-unreadable-code", Class: "E2", Title: "Runs code that is too compressed to read while installing", Severity: model.Medium, Confidence: model.Confirmed,
			Evidence: fmt.Sprintf("line %d, %s", l, how), Why: "Neither people nor our code rules can check it properly.",
			Fix: "Compare it with the project's source before installing.", Location: loc})
	}
}

func (c *scan) sign(s suspect.Sign, rel string, line int, evidence string) {
	c.add(model.Finding{ID: "install-" + s.ID, Class: s.Class, Title: "While installing, it " + s.Title, Severity: model.High, Confidence: model.Likely,
		Evidence: evidence, Why: s.Why, Fix: "Do not install it until you know why it does this.", Location: model.Location{File: rel, Line: line}})
}

func (c *scan) add(f model.Finding) {
	f.Producer = "sqrt"
	key := fmt.Sprint(f.ID, "\x00", f.Location)
	if f.ID == "install-script" {
		key += f.Evidence
	}
	if !c.seen[key] {
		c.seen[key] = true
		c.out.AddFinding(f)
	}
}

func (c *scan) python(rel string) {
	if body, ok := c.read(rel); ok {
		c.judge(rel, body, "run by pip")
	}
}

var (
	backendPath = regexp.MustCompile(`(?m)^\s*backend-path\s*=\s*\[([^\]]*)\]`)
	quoted      = regexp.MustCompile(`["']([^"']+)["']`)
)

// backend reads build code that a package brings itself.
func (c *scan) backend(rel string) {
	text, ok := c.read(rel)
	if !ok {
		return
	}
	m := backendPath.FindStringSubmatch(text)
	if m == nil {
		return
	}
	for _, q := range quoted.FindAllStringSubmatch(m[1], -1) {
		files, _ := fs.Glob(c.root.FS(), path.Join(path.Dir(rel), q[1], "*.py"))
		for _, f := range files {
			if path.Base(f) != "setup.py" {
				c.python(f)
			}
		}
	}
}

var harmfulStart = regexp.MustCompile(`\b(base64|subprocess|socket|urllib|requests|ctypes|marshal|zlib)\b|\bos\.(system|popen)\b`)

// HarmfulStart reports whether a start-up line does what an ordinary one has no need to do.
func HarmfulStart(l string) bool { return harmfulStart.MatchString(l) || len(suspect.In(l)) > 0 }

// SetuptoolsPth is the start-up file that setuptools has shipped for years. Only this
// exact text is trusted. The code it loads is part of the package, and is checked.
const SetuptoolsPth = "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n"

// pth reads a file whose import lines run whenever Python starts.
func (c *scan) pth(rel string) {
	text, ok := c.read(rel)
	if !ok || text == SetuptoolsPth {
		return
	}
	for i, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "import ") || strings.HasPrefix(l, "import\t") {
			c.startup(rel, i+1, HarmfulStart(l))
			return
		}
	}
}

func (c *scan) customize(rel string) {
	c.startup(rel, 1, true)
	if body, ok := c.read(rel); ok {
		c.judge(rel, body, "run whenever Python starts")
	}
}

func (c *scan) startup(rel string, line int, harmful bool) {
	f := model.Finding{ID: "startup-file", Class: "E2", Title: "Runs code every time Python starts", Severity: model.Medium, Confidence: model.Confirmed,
		Evidence: fmt.Sprintf("line %d", line), Why: "This code runs even if you never use the package. Attackers use it to stay hidden.",
		Fix: "Read the file before installing.", Location: model.Location{File: rel, Line: line}}
	if harmful {
		f.Severity = model.High
	} else if c.mode == model.Own {
		return
	}
	c.add(f)
}
