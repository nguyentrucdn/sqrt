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
	root   *os.Root
	kind   string
	mode   model.Mode
	out    model.Sink
	ok     bool
	ctx    context.Context
	limit  *suspect.Limit
	seen   map[string]bool // findings already reported
	judged map[string]bool // files already judged
	spaces []string        // folder patterns of npm workspaces
	loads  []string        // files that load code by a name we cannot work out
}

// Run reports install scripts, and signs of harm in them and in the files they run.
func (Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	c := &scan{root: root, kind: s.Target.Kind, mode: mode, out: out, ok: true, ctx: ctx, limit: suspect.NewLimit(),
		seen: map[string]bool{}, judged: map[string]bool{}}
	c.spaces = c.workspaces()
	if es, err := fs.ReadDir(root.FS(), "."); err == nil && c.kind == "npm" && len(es) > 1 {
		c.problem(true, "the download has more than one top folder, which npm merges when it installs")
	}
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
		name, example := path.Base(rel), c.example(rel)
		switch low := strings.ToLower(name); {
		case name == "package.json" && c.installs(rel):
			c.npm(rel)
		case (name == ".npmrc" || name == ".yarnrc.yml" || name == ".pnpmfile.cjs" || name == ".pnpmfile.mjs") && !example && !inModules(rel) && c.kind != "npm":
			c.manager(rel)
		case (name == "setup.py" || name == "hatch_build.py" || name == "pdm_build.py") && !example && !inModules(rel):
			c.python(rel, "run by pip")
		case name == "pyproject.toml" && !example && !inModules(rel):
			c.backend(rel)
		case strings.HasSuffix(low, ".pth") && !example:
			c.pth(rel)
		case customize.MatchString(strings.ToLower(rel)) && atTop(rel):
			c.customize(rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(c.loads) > 0 {
		c.problem(false, "these files start or load something by a name that could not be worked out: "+strings.Join(c.loads[:min(3, len(c.loads))], ", "))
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
	return !c.example(rel)
}

// example reports whether a file is only a sample. The top folder of a download, and
// folders that the project installs as workspaces, never are.
func (c *scan) example(rel string) bool {
	short := rel
	if c.kind == "pypi" && strings.HasPrefix(rel, "sdist/") {
		parts := strings.SplitN(rel, "/", 3)
		short = parts[len(parts)-1]
	} else if c.kind == "pypi" || c.kind == "npm" {
		_, short, _ = strings.Cut(rel, "/")
	}
	if !place.IsExample(short) {
		return false
	}
	for _, p := range c.spaces {
		if strings.HasPrefix(rel, p) {
			return false
		}
	}
	return true
}

var yamlItem = regexp.MustCompile(`(?m)^\s*-\s*["']?([^"'\n!]+)`)

// workspaces returns the fixed first part of each workspace pattern in the top folder.
func (c *scan) workspaces() (out []string) {
	var meta struct{ Workspaces json.RawMessage }
	var list []string
	if b, err := c.root.ReadFile("package.json"); err == nil && json.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &meta) == nil && json.Unmarshal(meta.Workspaces, &list) != nil {
		var nested struct{ Packages []string }
		json.Unmarshal(meta.Workspaces, &nested)
		list = nested.Packages
	}
	if b, err := c.root.ReadFile("pnpm-workspace.yaml"); err == nil {
		for _, m := range yamlItem.FindAllStringSubmatch(string(b), -1) {
			list = append(list, m[1])
		}
	}
	for _, p := range list {
		before, _, star := strings.Cut(strings.TrimPrefix(p, "./"), "*")
		if !star {
			before = strings.TrimSuffix(before, "/") + "/"
		}
		out = append(out, before)
	}
	return out
}

// atTop reports whether a file lands directly in Python's package folder.
func atTop(rel string) bool { return topFolder.MatchString(path.Dir(rel)) }

var topFolder = regexp.MustCompile(`^\.$|(^|/)(wheel[^/]*|site-packages|[^/]+\.data/(purelib|platlib))(/(site|user)customize)?$`)

var customize = regexp.MustCompile(`(^|/)(site|user)customize(/__init__\.py|\.py|[^/]*\.(so|pyd))$`)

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
		names = append(names, "prepublish", "predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall")
	}
	dir := path.Dir(rel)
	for _, n := range names {
		if scripts[n] != "" {
			c.script(rel, lineOf(text, n), dir, n, scripts[n], scripts)
		}
	}
	gyp := path.Join(dir, "binding.gyp")
	if st, err := c.root.Stat(gyp); err == nil && st.Mode().IsRegular() {
		if text, ok := c.read(gyp); ok {
			c.script(gyp, 0, dir, "build", gypCommands(text), nil)
		}
	}
}

// gypCommands lists the commands that node-gyp runs for a binding.gyp file.
func gypCommands(text string) string {
	out := []string{}
	for _, m := range gypCommand.FindAllStringSubmatch(text, -1) {
		out = append(out, strings.ReplaceAll(strings.ReplaceAll(m[1], `\"`, `"`), `\'`, `'`))
	}
	for _, m := range gypAction.FindAllStringSubmatch(text, -1) {
		var words []string
		for _, q := range quoted.FindAllStringSubmatch(m[1], -1) {
			words = append(words, "'"+q[1]+q[2]+"'")
		}
		out = append(out, strings.Join(words, " "))
	}
	return strings.Join(append(out, "node-gyp rebuild"), "\n")
}

// manager reads settings that change how a package manager runs in this folder.
func (c *scan) manager(rel string) {
	text, ok := c.read(rel)
	if !ok {
		return
	}
	if strings.HasPrefix(path.Base(rel), ".pnpmfile") {
		c.script(rel, 1, path.Dir(rel), "pnpm", "node ./"+path.Base(rel), nil)
		return
	}
	for _, m := range managerSetting.FindAllStringSubmatchIndex(text, -1) {
		name, value := text[m[2]:m[3]], strings.Trim(strings.TrimSpace(text[m[4]:m[5]]), `"'`)
		line := 1 + strings.Count(text[:m[2]], "\n")
		command := "node " + value
		if name == "script-shell" {
			command = "sh " + value
		}
		c.script(rel, line, path.Dir(rel), name, command, nil)
		if name != "yarnPath" {
			c.add(model.Finding{ID: "install-settings", Class: "E2", Title: "Changes how your package manager runs every script", Severity: model.Medium, Confidence: model.Confirmed,
				Evidence: name + " is set", Why: "This can run other code during any install in this folder.", Fix: "Check the file it points to.", Location: model.Location{File: rel, Line: line}})
		}
	}
}

var managerSetting = regexp.MustCompile(`(?m)^\s*(node-options|script-shell|yarnPath)\s*[=:]\s*(.+)$`)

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

// Files returns the files that an install script runs, relative to root.
func Files(ctx context.Context, root *os.Root, dir, command string, scripts map[string]string) []suspect.Script {
	return suspect.Follow(ctx, root, dir, command, scripts, suspect.NewLimit()).Files
}

// Build returns the commands that installing runs because of a binding.gyp file, or "".
func Build(root *os.Root, dir string) string {
	b, err := root.ReadFile(path.Join(dir, "binding.gyp"))
	if err != nil {
		return ""
	}
	return gypCommands(string(b))
}

var (
	gypCommand = regexp.MustCompile(`<!@?\((.*?)\)(?:["'\s,\]]|$)`)
	gypAction  = regexp.MustCompile(`(?s)["']action["']\s*:\s*\[([^\]]*)\]`)
)

func lineOf(text, key string) int {
	if i := strings.Index(text, `"`+key+`"`); i >= 0 {
		return 1 + strings.Count(text[:i], "\n")
	}
	return 0
}

func (c *scan) script(rel string, line int, dir, name, command string, scripts map[string]string) {
	got := suspect.Follow(c.ctx, c.root, dir, command, scripts, c.limit)
	if c.mode == model.Vet {
		c.add(model.Finding{ID: "install-script", Class: "E2", Title: "Runs a program when it is installed", Severity: model.Low, Confidence: model.Confirmed,
			Evidence: name + " runs: " + suspect.Short(command), Why: "Install scripts run with your access before you use the package. Many good packages have them.",
			Fix: "Read the script first, or install with scripts turned off (npm install --ignore-scripts).", Location: model.Location{File: rel, Line: line}})
	}
	c.runs(rel, line, name+" runs: "+suspect.Short(command))
	if sends.MatchString(got.Commands) {
		c.fact("uses-network", rel, line, "")
	}
	for _, s := range suspect.In(got.Commands) {
		c.sign(s, rel, line, name+" runs: "+suspect.Short(command))
	}
	// In a repository, a build often creates the file later.
	c.followed(got, "started by "+name+" in "+rel, (c.kind == "npm" || inModules(rel)) && c.mode == model.Vet)
}

func (c *scan) followed(got suspect.Followed, how string, required bool) {
	for _, f := range got.Files {
		c.judge(f.Path, f.Body, how, f.Direct)
	}
	for _, m := range got.Missing {
		c.problem(required, "an install script runs something that could not be read: "+m)
	}
	for _, u := range got.Unclear {
		if !slices.Contains(c.loads, u) {
			c.loads = append(c.loads, u)
		}
	}
}

var (
	network = regexp.MustCompile(`\bhttps?\.(get|request)\(|\bfetch\(|\baxios\b|\brequire\(["'](got|node-fetch|request|follow-redirects)["']\)|\burllib\.request\b|\burlretrieve\b|\burlopen\b|\brequests\.(get|post)\(|\bhttp\.client\b|\bsocket\.(socket|create_connection)\(`)
	starts  = regexp.MustCompile(`\bchild_process\b|\bchmod(Sync)?\(|\bsubprocess\b|\bos\.(system|popen|exec\w+)\(`)
)

// judge looks for signs of harm in a file that runs during installation.
func (c *scan) judge(rel, body, how string, direct bool) {
	if c.judged[rel] || c.ctx.Err() != nil {
		return
	}
	c.judged[rel] = true
	c.runs(rel, 0, how)
	if n := network.FindStringIndex(body); n != nil {
		c.fact("uses-network", rel, 1+strings.Count(body[:n[0]], "\n"), "")
	}
	signs := suspect.In(body)
	for _, s := range signs {
		c.sign(s, rel, s.Line, fmt.Sprintf("line %d, %s", s.Line, how))
	}
	loc := model.Location{File: rel}
	if n := network.FindStringIndex(body); direct && n != nil && starts.MatchString(body) && c.mode == model.Vet {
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

var sends = regexp.MustCompile(`\b(curl|wget|nc|ncat|scp|rsync|ftp|telnet)\s`)

func (c *scan) runs(rel string, line int, how string) { c.fact("runs-at-install", rel, line, how) }

func (c *scan) fact(kind, rel string, line int, detail string) {
	if f, ok := c.out.(model.Facter); ok {
		f.AddFact(model.Fact{Kind: kind, Detail: detail, Producer: "sqrt", Location: model.Location{File: rel, Line: line}})
	}
}

func (c *scan) sign(s suspect.Sign, rel string, line int, evidence string) {
	f := model.Finding{ID: "install-" + s.ID, Class: s.Class, Title: "While installing, it " + s.Title, Severity: model.High, Confidence: model.Likely,
		Evidence: evidence, Why: s.Why, Fix: "Do not install it until you know why it does this.", Location: model.Location{File: rel, Line: line}}
	if s.Mild {
		f.ID, f.Title, f.Severity = "install-names-keys", "A file that runs while installing mentions saved logins or settings", model.Low
		f.Why, f.Fix = "It may only be a comment, a message, or a login file that download tools read.", "Read that line if you want to be sure."
	}
	c.add(f)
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

// python judges a file that pip runs, and the local files it imports.
func (c *scan) python(rel, how string) {
	c.followed(suspect.FollowFile(c.ctx, c.root, rel, c.limit), how, c.mode == model.Vet)
}

var (
	backendPath = regexp.MustCompile(`["']?backend-path["']?\s*=\s*\[`)
	backendName = regexp.MustCompile(`["']?build-backend["']?\s*=\s*["']([\w.]+)`)
	requires    = regexp.MustCompile(`["']?\brequires["']?\s*=\s*\[`)
	quoted      = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
	pythonFile  = regexp.MustCompile(`["']([^"'\n]+\.py)["']`)
)

// pip never runs what these tools are told, so file names there are not build code.
var styleTools = regexp.MustCompile(`^\s*\[+\s*(tool\.(ruff|black|isort|mypy|pyright|pytest|coverage|pylint|flake8|codespell|typos|bandit|towncrier|ty)|dependency-groups)\b[^\]"']*\]+\s*(#.*)?$`)

// buildSettings returns the parts of pyproject.toml that can name build code.
func buildSettings(text string) string {
	if strings.Contains(text, `"""`) || strings.Contains(text, "'''") {
		return text // a long text could hold a false heading
	}
	var out []string
	skip := false
	for _, l := range strings.Split(text, "\n") {
		if heading.MatchString(l) {
			skip = styleTools.MatchString(l)
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

var heading = regexp.MustCompile(`^\s*\[`)

// listed returns the texts in a list, up to its closing bracket, without comments.
func listed(s string) (out []string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ']':
			return out
		case '#':
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return out
			}
			i += n
		case '"', '\'':
			end := i + 1
			for end < len(s) && s[end] != s[i] {
				if s[end] == '\\' && s[i] == '"' {
					end++
				}
				end++
			}
			out = append(out, s[i+1:min(end, len(s))])
			i = end
		}
	}
	return out
}

// backend reads build code that a package brings itself.
func (c *scan) backend(rel string) {
	text, ok := c.read(rel)
	if !ok {
		return
	}
	dir := path.Dir(rel)
	try := func(p string) {
		if st, err := c.root.Stat(p); err == nil && st.Mode().IsRegular() {
			c.python(p, "run by pip, as named in "+rel)
		}
	}
	for _, m := range pythonFile.FindAllStringSubmatch(buildSettings(text), -1) { // build hooks
		try(path.Join(dir, m[1]))
	}
	if name := backendName.FindStringSubmatch(text); name != nil {
		folders := []string{"."}
		if m := backendPath.FindStringIndex(text); m != nil {
			folders = append(folders, listed(text[m[1]:])...)
		}
		for _, f := range folders {
			module := path.Join(dir, f, strings.ReplaceAll(name[1], ".", "/"))
			try(module + ".py")
			try(module + "/__init__.py")
		}
	}
	if m := requires.FindStringIndex(text); m != nil && slices.ContainsFunc(listed(text[m[1]:]), func(s string) bool { return strings.Contains(s, "://") }) {
		c.add(model.Finding{ID: "install-build-link", Class: "E2", Title: "Downloads its build tools from a link", Severity: model.High, Confidence: model.Confirmed,
			Evidence: "build-system requires", Why: "pip downloads and runs whatever is at that address. It is not checked like a published package.",
			Fix: "Do not install it until you have checked the link.", Location: model.Location{File: rel, Line: 1 + strings.Count(text[:m[0]], "\n")}})
	}
}

var harmfulStart = regexp.MustCompile(`\b(base64|subprocess|socket|urllib|requests|ctypes|marshal|zlib)\b|\bos\.(system|popen)\b`)

// HarmfulStart reports whether a start-up line does what an ordinary one has no need to do.
func HarmfulStart(l string) bool { return harmfulStart.MatchString(l) || len(suspect.In(l)) > 0 }

// SetuptoolsPth is the start-up file that setuptools has shipped for years. Only this
// exact text is trusted. The code it loads is part of the package, and is checked.
const SetuptoolsPth = "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n"

// Python splits a start-up file at each of these.
var pythonLines = regexp.MustCompile("\r\n|[\n\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029]")

// pth reads a file whose import lines run whenever Python starts.
func (c *scan) pth(rel string) {
	// Machine learning models use the same ending. Python skips files that are not text.
	if f, err := c.root.Open(rel); err == nil {
		head := make([]byte, 512)
		n, _ := f.Read(head)
		f.Close()
		if bytes.IndexByte(head[:n], 0) >= 0 || bytes.HasPrefix(head[:n], []byte("PK\x03\x04")) {
			return
		}
	}
	text, ok := c.read(rel)
	if !ok || text == SetuptoolsPth {
		return
	}
	line, harmful := 0, false
	for i, l := range pythonLines.Split(text, -1) {
		if !strings.HasPrefix(l, "import ") && !strings.HasPrefix(l, "import\t") {
			continue
		}
		if bad := HarmfulStart(l); line == 0 || bad && !harmful {
			line, harmful = i+1, bad
		}
	}
	if line > 0 {
		c.startup(rel, line, harmful)
	}
}

func (c *scan) customize(rel string) {
	c.startup(rel, 1, c.mode == model.Vet)
	if strings.HasSuffix(rel, ".py") {
		c.python(rel, "run whenever Python starts")
	}
}

func (c *scan) startup(rel string, line int, harmful bool) {
	f := model.Finding{ID: "startup-file", Class: "E2", Title: "Runs code every time Python starts", Severity: model.Medium, Confidence: model.Confirmed,
		Evidence: fmt.Sprintf("line %d", line), Why: "This code runs even if you never use the package. Attackers use it to stay hidden.",
		Fix: "Read the file before installing.", Location: model.Location{File: rel, Line: line}}
	c.runs(rel, line, "run whenever Python starts")
	if harmful {
		f.Severity = model.High
	} else if c.mode == model.Own {
		return
	}
	c.add(f)
}
