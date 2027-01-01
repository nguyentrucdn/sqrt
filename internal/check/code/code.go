// Package code finds risky code with rule packs.
package code

import (
	"bytes"
	"cmp"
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
	"runtime"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/engine"
	"sqrt/internal/model"
)

const (
	part           = "code flaws"
	ignoreFile     = ".semgrepignore"
	minifiedReason = "always_skipped"
)

// Runner runs an engine. engine.Manager is the real one.
type Runner interface {
	Run(ctx context.Context, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}

// Check looks for code that passes outside input to something dangerous.
type Check struct {
	Engine Runner
	Packs  []string // folders with extra rule packs, chosen by the user
}

type location struct {
	Path  string
	Start struct{ Line int }
}

type result struct {
	CheckID string `json:"check_id"`
	location
	copied bool // found in our copy of the file
	Extra  struct {
		Message, Severity string
		Ignored           bool `json:"is_ignored"`
		Metadata          struct{ Class, Title, Why, Fix string }
		Trace             []struct {
			Kind     string
			Location location
		} `json:"dataflow_trace"`
	}
}

type report struct {
	Results []result
	Errors  []struct {
		Type          json.RawMessage // a name, or a list that starts with one
		Message, Path string
	}
	Paths struct {
		Scanned []string
		Skipped []struct{ Path, Reason string }
	}
}

// Run reports risky code, and names what it could not read.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	note := func(format string, args ...any) {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Skipped, Detail: fmt.Sprintf(format, args...)})
	}
	fail := func(err error) {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: err.Error()})
	}
	done := model.Coverage{Part: part, Status: model.Completed, Required: true}

	v, err := list(s.Root)
	if err != nil {
		return err
	}
	if v.installed > 0 {
		note("%s of installed packages not checked", count(v.installed, "file"))
	}
	if len(v.others) > 0 {
		note("no rules yet for %s", strings.Join(slices.Sorted(maps.Keys(v.others)), ", "))
	}
	if len(v.files) == 0 {
		done.Detail = "no JavaScript, TypeScript or Python files found"
		out.AddCoverage(done)
		return nil
	}

	work, err := os.MkdirTemp("", "sqrt-code-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	extra, err := c.extra(s.Root)
	if err != nil {
		fail(err)
		return nil
	}
	// A Python package holds most files twice, in its wheel and its source archive.
	twice := s.Target.Kind == "pypi"
	if twice { // report the installed copy, which is the wheel's
		slices.SortStableFunc(v.files, func(a, b string) int { return -strings.Compare(a[:min(5, len(a))], b[:min(5, len(b))]) })
	}
	ours, err := narrow(work, s.Root, v.files, twice)
	if err != nil {
		return err
	}
	rules := append([]string{ours}, extra...)
	all, err := c.scan(ctx, s.Root, rules, true)
	if err != nil {
		fail(err)
		return nil
	}

	if files := unreadable(all, v.files); len(files) > 0 {
		c.recheck(ctx, s.Root, work, extra, files, &all)
	}

	var shown map[string]bool // nil shows everything
	if _, err := os.Lstat(filepath.Join(s.Root, ignoreFile)); err == nil && mode == model.Own && len(all.Results) > 0 {
		if visible, err := c.scan(ctx, s.Root, rules, false); err == nil {
			shown = map[string]bool{}
			for _, r := range visible.Results {
				shown[key(r)] = true
			}
			for _, r := range all.Results {
				if r.copied && !visible.hiddenBy(r.Path) {
					shown[key(r)] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	var labels []string
	for _, r := range all.Results {
		if id(r) == labelRule {
			labels = append(labels, path.Clean(r.Path))
			continue
		}
		if id(r) == readRule {
			continue
		}
		k := key(r)
		if seen[k] {
			continue // the same line, reached from another input
		}
		seen[k] = true
		if mode == model.Own && (r.Extra.Ignored || shown != nil && !shown[k]) {
			out.AddIgnored(1)
			continue
		}
		f := finding(r)
		// In a published library, a value called "request" is often not outside input but the
		// library's own subject, as in a package that makes web requests.
		if f.Class == "B7" && (s.Target.Kind == "npm" || s.Target.Kind == "pypi") && f.Severity == model.High {
			f.Severity = model.Medium
			f.Why += " In a library this can be its normal job."
		}
		if len(extra) > 0 && !ourRules()[f.ID] {
			f.Producer = "opengrep, with a rule from an added pack"
		}
		out.AddFinding(f)
	}

	// The engine may leave files out without an error, so compare with our own list.
	read := map[string]bool{}
	for _, p := range all.Paths.Scanned {
		read[path.Clean(p)] = true
	}
	unread := slices.DeleteFunc(slices.Clone(v.files), func(p string) bool { return read[p] })
	complete := true
	// problem reports something unchecked. Before using an app, that is never a detail.
	problem := func(important bool, detail string) {
		if mode == model.Vet || important {
			complete = false
			fail(errors.New(detail))
		} else {
			note("%s", detail)
		}
	}
	var partly, slow []string
	for _, e := range all.Errors {
		switch {
		case string(e.Type) == `"Timeout"` && e.Path != "": // one for each rule
			slow = append(slow, path.Clean(e.Path))
		case bytes.Contains(e.Type, []byte(`"PartialParsing"`)):
			partly = append(partly, path.Clean(e.Path))
		default:
			problem(!place.IsExample(e.Path), strings.TrimPrefix(e.Path+": "+e.Message, ": "))
		}
	}
	slices.Sort(slow)
	for _, p := range slices.Compact(slow) {
		problem(!place.IsExample(p), "took too long to check: "+p)
	}
	if len(labels) > 0 {
		slices.Sort(labels)
		problem(false, "not fully checked, because of jumps to labels: "+some(slices.Compact(labels)))
	}
	if len(partly) > 0 {
		slices.Sort(partly)
		note("only partly read: %s", some(slices.Compact(partly)))
	}
	if len(unread) == len(v.files) {
		complete = false
		fail(fmt.Errorf("could not read any code: %s", some(unread)))
	} else {
		minified := map[string]bool{}
		for _, s := range all.Paths.Skipped {
			minified[path.Clean(s.Path)] = s.Reason == minifiedReason
		}
		var small, other []string
		for _, p := range unread {
			if minified[p] {
				small = append(small, p)
			} else {
				other = append(other, p)
			}
		}
		if len(small) > 0 {
			note("minified, not read: %s", some(small))
		}
		if len(other) > 0 {
			problem(false, "could not read "+some(other))
		}
	}
	if complete {
		done.Detail = "1 JavaScript, TypeScript and Python file read"
		if n := len(v.files) - len(unread); n != 1 {
			done.Detail = fmt.Sprintf("%d JavaScript, TypeScript and Python files read", n)
		}
		out.AddCoverage(done)
	}
	return nil
}

// A bug in Opengrep 2.2.0 stops taint rules for a whole file that uses "break label"
// or "continue label", without a message. This rule finds those files.
const (
	labelRule = "sqrt-label-jump"
	// This rule finds nothing. With it, the engine opens and lists every Python file.
	readRule  = "sqrt-read-python"
	everyFile = `{"rules": [{"id": "sqrt-read-python", "languages": ["python"], "severity": "INFO", "message": "-", "pattern": "sqrt_matches_nothing(...)"},
		{"id": "sqrt-label-jump", "languages": ["javascript", "typescript"], "severity": "INFO", "message": "jump to a label",
		"pattern-either": [{"pattern": "break $L;"}, {"pattern": "continue $L;"}]}]}`
)

// script matches the first line of a program without a file extension.
var script = regexp.MustCompile(`^#!.*\b(node|deno|bun|tsx|python[0-9.]*)\b`)

func isScript(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 128)
	n, _ := f.Read(head)
	first, _, _ := bytes.Cut(head[:n], []byte("\n"))
	return script.Match(first)
}

var supported = map[string]bool{
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true, ".es6": true, ".py": true,
}

var unsupported = map[string]string{
	".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".rs": "Rust", ".swift": "Swift",
	".c": "C", ".cc": "C++", ".cpp": "C++", ".scala": "Scala", ".vue": "Vue", ".svelte": "Svelte", ".sh": "shell",
}

type inventory struct {
	files     []string        // that the engine should read
	installed int             // files of installed packages
	others    map[string]bool // languages without rules
}

func list(root string) (inventory, error) {
	v := inventory{others: map[string]bool{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, ext := place.Relative(root, p), strings.ToLower(filepath.Ext(p))
		if d.IsDir() && rel == ".git" {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 && supported[ext] {
			real, err := filepath.EvalSymlinks(p)
			if err == nil && place.Relative(root, real) != "" && supported[strings.ToLower(filepath.Ext(real))] {
				return nil // read under its own name
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		switch {
		case ext == "" && isScript(p):
			v.files = append(v.files, rel)
		case !supported[ext] && unsupported[ext] == "":
		case strings.Contains("/"+rel, "/node_modules/") || strings.Contains("/"+rel, "/site-packages/"):
			v.installed++
		case supported[ext]:
			v.files = append(v.files, rel)
		default:
			v.others[unsupported[ext]] = true
		}
		return nil
	})
	return v, err
}

// extra returns the rule folders the user chose. Packs never come from the target.
func (c Check) extra(root string) (dirs []string, err error) {
	for _, p := range c.Packs {
		real, err := filepath.Abs(p)
		if err == nil {
			real, err = filepath.EvalSymlinks(real)
		}
		if err != nil {
			return nil, fmt.Errorf("rule pack: %w", err)
		}
		if place.Relative(root, real) != "" {
			return nil, fmt.Errorf("rule pack %s is inside the app being checked; copy it somewhere else first", p)
		}
		dir := filepath.Join(real, "rules")
		// The engine only loads these names, and says nothing about others.
		yml, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		yaml, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if len(yml)+len(yaml) == 0 {
			if books, _ := filepath.Glob(filepath.Join(real, "playbooks", "*.md")); len(books) > 0 {
				continue // only for AI review
			}
			return nil, fmt.Errorf("rule pack %s has no rules/*.yml files", p)
		}
		for _, f := range append(yml, yaml...) {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, fmt.Errorf("rule pack: %w", err)
			}
			for _, m := range ruleID.FindAllSubmatch(b, -1) {
				if ourRules()[string(m[1])] { // its findings would look like ours
					return nil, fmt.Errorf("rule pack %s uses the ID of one of our rules: %s", p, m[1])
				}
			}
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

// scan runs Opengrep. With strict set, the target's ignore file is not used.
func (c Check) scan(ctx context.Context, root string, rules []string, strict bool) (r report, err error) {
	pin, err := engine.PinFor("opengrep", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return r, err
	}
	args := []string{"scan", "--json", "--taint-intrafile", "--disable-nosem", "--no-git-ignore", "--max-target-bytes", "0",
		"--timeout", "20", // seconds for each rule and file; the usual 5 is too short on a busy computer
		"--verbose", "--no-exclude-minified-files", "--exclude", "node_modules", "--exclude", "site-packages"}
	if strict {
		args = append(args, "--x-ignore-semgrepignore-files")
	}
	for _, dir := range rules {
		args = append(args, "--config", dir)
	}
	got, err := c.Engine.Run(ctx, pin, root, append(args, ".")...)
	if err != nil {
		return r, err
	}
	if got.ExitCode != 0 {
		return r, fmt.Errorf("opengrep failed with exit code %d: %s", got.ExitCode, place.LastLine(got.Stderr))
	}
	if err := json.Unmarshal(got.Stdout, &r); err != nil {
		return r, fmt.Errorf("read opengrep result: %w", err)
	}
	return r, nil
}

// id removes the folder names that Opengrep puts before a rule's own ID.
func id(r result) string { return r.CheckID[strings.LastIndex(r.CheckID, ".")+1:] }

func key(r result) string {
	return fmt.Sprintf("%s\x00%s\x00%d", id(r), path.Clean(r.Path), r.Start.Line)
}

func finding(r result) model.Finding {
	m := r.Extra.Metadata
	f := model.Finding{
		ID:         id(r),
		Class:      m.Class,
		Title:      cmp.Or(m.Title, r.Extra.Message),
		Evidence:   fmt.Sprintf("line %d", r.Start.Line),
		Why:        cmp.Or(m.Why, "A rule marks this code as risky."),
		Fix:        cmp.Or(m.Fix, "Read the rule's message: "+r.Extra.Message),
		Producer:   "opengrep",
		Severity:   model.Low,
		Confidence: model.Likely,
		Location:   model.Location{File: path.Clean(r.Path), Line: r.Start.Line},
	}
	for _, t := range r.Extra.Trace {
		if t.Kind != "source" {
			continue
		}
		switch first := t.Location.Start.Line; {
		case !strings.HasPrefix(m.Class, "B"): // not about outside input
			f.Evidence = fmt.Sprintf("starts on line %d and ends on line %d", first, r.Start.Line)
		case first == r.Start.Line:
			f.Evidence = fmt.Sprintf("input is used directly on line %d", first)
		default:
			f.Evidence = fmt.Sprintf("input enters on line %d and is used on line %d", first, r.Start.Line)
		}
		break
	}
	switch strings.ToUpper(r.Extra.Severity) {
	case "ERROR", "HIGH", "CRITICAL":
		f.Severity = model.High
	case "WARNING", "MEDIUM":
		f.Severity = model.Medium
	}
	if place.IsExample(f.Location.File) {
		f.Severity = model.Low
	}
	return f
}

func count(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// some names the first few files.
func some(names []string) string {
	const most = 3
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
}
