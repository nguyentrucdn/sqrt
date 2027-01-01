package code

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sqrt/internal/engine"
	"sqrt/internal/model"
)

type object = map[string]any

func hit(rule, file string, line, from int, ignored bool) object {
	at := func(n int) object { return object{"path": file, "start": object{"line": n}} }
	return object{"check_id": "private.tmp.x." + rule, "path": file, "start": object{"line": line},
		"extra": object{"message": "the message", "severity": "ERROR", "is_ignored": ignored,
			"metadata":       object{"class": "B1", "title": "the title", "why": "the reason", "fix": "the fix"},
			"dataflow_trace": []any{object{"kind": "source", "location": at(from)}, object{"kind": "sink", "location": at(line)}}}}
}

func output(scanned []string, hits ...object) object {
	return object{"results": hits, "errors": []any{}, "paths": object{"scanned": scanned}}
}

type fake struct {
	t     *testing.T
	runs  []any // an object, an exit code or an error
	calls [][]string
	packs []string // rule files found in the folders given to the engine
}

func (f *fake) Run(_ context.Context, p engine.Pin, _ string, args ...string) (engine.Output, error) {
	r := f.runs[min(len(f.calls), len(f.runs)-1)]
	f.calls = append(f.calls, args)
	if p.Name != "opengrep" {
		f.t.Errorf("engine %s", p.Name)
	}
	f.packs = nil
	for i, a := range args {
		if a == "--config" {
			m, _ := filepath.Glob(filepath.Join(args[i+1], "*.y*ml"))
			f.packs = append(f.packs, m...)
		}
	}
	switch r := r.(type) {
	case error:
		return engine.Output{}, r
	case int:
		return engine.Output{ExitCode: r, Stderr: []byte("engine message")}, nil
	}
	b, _ := json.Marshal(r)
	return engine.Output{Stdout: b}, nil
}

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
	ignored  int
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(n int)             { s.ignored += n }

func (s *sink) has(status model.Status, required bool, text string) bool {
	return slices.ContainsFunc(s.coverage, func(c model.Coverage) bool {
		return c.Status == status && c.Required == required && strings.Contains(c.Detail, text)
	})
}

func folder(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range files {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o700)
		os.WriteFile(filepath.Join(root, p), nil, 0o600)
	}
	return root
}

func run(t *testing.T, mode model.Mode, root string, packs []string, runs ...any) (*sink, *fake) {
	t.Helper()
	f, out := &fake{t: t, runs: runs}, &sink{}
	if err := (Check{Engine: f, Packs: packs}).Run(context.Background(), &model.Snapshot{Root: root}, mode, out); err != nil {
		t.Fatal(err)
	}
	return out, f
}

func TestFinding(t *testing.T) {
	r := output([]string{"a.js", "tests/a.js"}, hit("js-sql-injection", "a.js", 9, 4, false), hit("js-sql-injection", "a.js", 9, 5, false), hit("js-sql-injection", "tests/a.js", 2, 2, false))
	out, f := run(t, model.Vet, folder(t, "a.js", "tests/a.js"), nil, r)
	want := model.Finding{ID: "js-sql-injection", Class: "B1", Title: "the title", Evidence: "input enters on line 4 and is used on line 9", Why: "the reason", Fix: "the fix",
		Producer: "opengrep", Severity: model.High, Confidence: model.Likely, Location: model.Location{File: "a.js", Line: 9}}
	if len(out.findings) != 2 || out.findings[0] != want {
		t.Fatalf("findings = %+v", out.findings)
	}
	if e := out.findings[1]; e.Severity != model.Low || e.Evidence != "input is used directly on line 2" {
		t.Errorf("example = %+v", e)
	}
	if !out.has(model.Completed, true, "2 JavaScript, TypeScript and Python files read") || len(out.coverage) != 1 {
		t.Errorf("coverage = %+v", out.coverage)
	}
	for _, flag := range []string{"--x-ignore-semgrepignore-files", "--disable-nosem", "--no-git-ignore", "--no-exclude-minified-files", "--taint-intrafile", "--timeout"} {
		if !slices.Contains(f.calls[0], flag) {
			t.Errorf("missing %s", flag)
		}
	}
	if len(f.packs) == 0 {
		t.Error("no rules were given to the engine")
	}
}

// Rules written by others may leave details out.
func TestPlainRule(t *testing.T) {
	h := hit("my-rule", "a.py", 3, 3, false)
	h["extra"] = object{"message": "Do not do this", "severity": "WARNING"}
	out, _ := run(t, model.Own, folder(t, "a.py"), nil, output([]string{"a.py"}, h))
	if f := out.findings[0]; f.Title != "Do not do this" || f.Severity != model.Medium || f.Evidence != "line 3" || f.Class != "" || f.Why == "" || f.Fix == "" {
		t.Errorf("finding = %+v", f)
	}
}

func TestIgnored(t *testing.T) {
	root := folder(t, "a.js", "b.js", ".semgrepignore")
	all := output([]string{"a.js", "b.js"}, hit("r", "a.js", 1, 1, true), hit("r", "a.js", 2, 2, false), hit("r", "b.js", 1, 1, false))
	out, f := run(t, model.Vet, root, nil, all)
	if len(out.findings) != 3 || out.ignored != 0 || len(f.calls) != 1 {
		t.Errorf("vet: %d findings, %d ignored, %d runs", len(out.findings), out.ignored, len(f.calls))
	}
	out, f = run(t, model.Own, root, nil, all, output([]string{"a.js"}, hit("r", "a.js", 1, 1, true), hit("r", "a.js", 2, 2, false)))
	if len(out.findings) != 1 || out.findings[0].Location.Line != 2 || out.ignored != 2 || slices.Contains(f.calls[1], "--x-ignore-semgrepignore-files") {
		t.Errorf("own: %+v, %q", out, f.calls)
	}
	// Broken settings hide nothing except what the code itself marks.
	out, _ = run(t, model.Own, root, nil, all, 2)
	if len(out.findings) != 2 || out.ignored != 1 {
		t.Errorf("broken settings: %+v", out)
	}
}

func TestUnreadFiles(t *testing.T) {
	root := folder(t, "a.js", "lib.min.js", "node_modules/x/i.js", "venv/lib/site-packages/y.py", "main.go", "b.go", "App.vue")
	r := output([]string{"a.js"})
	r["paths"].(object)["skipped"] = []any{object{"path": "lib.min.js", "reason": "always_skipped"}}
	r["errors"] = []any{object{"level": "warn", "type": []any{"PartialParsing", []any{}}, "path": "a.js"}}
	out, _ := run(t, model.Vet, root, nil, r)
	for _, text := range []string{"only partly read: a.js", "not read: lib.min.js", "2 files of installed packages", "no rules yet for Go, Vue"} {
		if !out.has(model.Skipped, false, text) {
			t.Errorf("no note %q in %+v", text, out.coverage)
		}
	}
	if !out.has(model.Completed, true, "1 JavaScript, TypeScript and Python file read") {
		t.Errorf("coverage = %+v", out.coverage)
	}
}

func TestFailures(t *testing.T) {
	timeout := output([]string{"a.js"}, hit("r", "a.js", 1, 1, false))
	timeout["errors"] = []any{object{"level": "warn", "type": "Timeout", "message": "Timeout when running tmp.x.r1", "path": "a.js"},
		object{"level": "warn", "type": "Timeout", "message": "Timeout when running tmp.x.r2", "path": "a.js"}}
	for name, r := range map[string]any{"engine": errors.New("broke"), "exit": 7, "timeout": timeout, "nothing read": output(nil), "not JSON": "x"} {
		out, _ := run(t, model.Vet, folder(t, "a.js"), nil, r)
		if !out.has(model.Failed, true, "") || out.has(model.Completed, true, "") {
			t.Errorf("%s: %+v", name, out.coverage)
		}
		if name == "timeout" && (len(out.findings) != 1 || len(out.coverage) != 1 || out.coverage[0].Detail != "took too long to check: a.js") {
			t.Errorf("timeout: %+v", out)
		}
	}
	// The same problem in a test file is only worth a note.
	for _, e := range timeout["errors"].([]any) {
		e.(object)["path"] = "test/a.js"
	}
	if out, _ := run(t, model.Own, folder(t, "a.js", "test/a.js"), nil, timeout); out.has(model.Failed, true, "") || !out.has(model.Skipped, false, "test/a.js") {
		t.Errorf("example: %+v", out.coverage)
	}
}

func TestNoCode(t *testing.T) {
	out, f := run(t, model.Vet, folder(t, "README.md", "main.go"), nil, 1)
	if len(f.calls) != 0 || !out.has(model.Completed, true, "no JavaScript, TypeScript or Python files found") || !out.has(model.Skipped, false, "Go") {
		t.Errorf("%d runs, %+v", len(f.calls), out.coverage)
	}
}

func TestPacks(t *testing.T) {
	mine, err := filepath.EvalSymlinks(folder(t, "rules/a.yml"))
	if err != nil {
		t.Fatal(err)
	}
	root := folder(t, "a.js", "packs/evil/rules/x.yml")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(root, "packs/evil"), link); err != nil {
		t.Fatal(err)
	}
	out, f := run(t, model.Vet, root, []string{mine}, output([]string{"a.js"}))
	if !slices.Contains(f.packs, filepath.Join(mine, "rules", "a.yml")) || out.has(model.Failed, true, "") {
		t.Errorf("packs %q, %+v", f.packs, out.coverage)
	}
	if slices.ContainsFunc(f.packs, func(p string) bool { return strings.Contains(p, "evil") }) {
		t.Error("loaded a pack from the target")
	}
	for _, bad := range []string{filepath.Join(root, "packs/evil"), link, folder(t, "rules/a.json"), "/does/not/exist"} {
		out, f := run(t, model.Vet, root, []string{bad}, output([]string{"a.js"}))
		if len(f.calls) != 0 || !out.has(model.Failed, true, "rule pack") {
			t.Errorf("%s: %d runs, %+v", bad, len(f.calls), out.coverage)
		}
	}
}

// copier answers the second run, on copies, from what the copies hold.
type copier struct {
	first object
	dirs  []string
	files map[string]string
}

func (c *copier) Run(_ context.Context, _ engine.Pin, dir string, args ...string) (engine.Output, error) {
	c.dirs = append(c.dirs, dir)
	r := c.first
	if len(c.dirs) > 1 {
		c.files = map[string]string{}
		var scanned []string
		var hits []object
		ms, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, m := range ms {
			b, _ := os.ReadFile(m)
			name := filepath.Base(m)
			c.files[name] = string(b)
			scanned = append(scanned, name)
			if strings.Contains(string(b), "eval") {
				hits = append(hits, hit("js-x", name, 2, 2, false))
			}
			if strings.Contains(string(b), "stuck") {
				hits = append(hits, hit(labelRule, name, 1, 1, false))
			}
		}
		r = output(scanned, hits...)
	}
	b, _ := json.Marshal(r)
	return engine.Output{Stdout: b}, nil
}

// The engine skips some code without a message, so it gets a copy that it can read.
func TestCopiesOfHiddenCode(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"a.js": "1", "payload.txt": "\neval(1)", "sub/.git/x.js": "\neval(1)", "old.es6": "\neval(1)", "README": "eval(1)", "run": "#!/usr/bin/env node\neval(1)",
		"job": "#!/usr/bin/python3 -u\n1", "label.js": "a: for(;;) { break a }\neval(1); continue  a;", "stuck.js": "stuck",
	} {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(body), 0o600)
	}
	os.Symlink("payload.txt", filepath.Join(root, "server.js"))
	os.Symlink("a.js", filepath.Join(root, "same.js")) // its target is read anyway
	outside := filepath.Join(folder(t, "x.txt"), "x.txt")
	os.Symlink(outside, filepath.Join(root, "out.js"))
	e := &copier{first: output([]string{"a.js", "label.js", "stuck.js"}, hit(labelRule, "label.js", 1, 1, false), hit(labelRule, "stuck.js", 1, 1, false))}
	out := &sink{}
	if err := (Check{Engine: e}).Run(context.Background(), &model.Snapshot{Root: root}, model.Vet, out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range out.findings {
		got = append(got, f.Location.File)
	}
	slices.Sort(got)
	if want := []string{"label.js", "old.es6", "run", "server.js", "sub/.git/x.js"}; !slices.Equal(got, want) {
		t.Errorf("found in %q, want %q", got, want)
	}
	all := strings.Join(slices.Collect(maps.Values(e.files)), "\n")
	if strings.Contains(all, "break a") || strings.Contains(all, "continue  a") || !strings.Contains(all, "break   }") {
		t.Errorf("label jumps are still there: %q", all)
	}
	if !out.has(model.Failed, true, "jumps to labels: stuck.js") || !out.has(model.Failed, true, "could not read out.js") {
		t.Errorf("%+v", out.coverage)
	}
}

func TestTimeoutInExampleBeforeUse(t *testing.T) {
	r := output([]string{"demo/a.js"})
	r["errors"] = []any{object{"type": "Timeout", "path": "demo/a.js"}}
	if out, _ := run(t, model.Vet, folder(t, "demo/a.js"), nil, r); !out.has(model.Failed, true, "demo/a.js") {
		t.Errorf("%+v", out.coverage)
	}
}

// Rules run only on files with the words they need.
func TestRulesAreNarrowed(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"plain.js": "1", "app/[id].js": "eval(req.query.x)", "b.py": "request.args; eval(x)", "escaped.js": `\u0065val(x)`,
	} {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(body), 0o600)
	}
	seen := map[string][]string{}
	e := runner(func(args []string) {
		for i, a := range args {
			if a != "--config" {
				continue
			}
			ms, _ := filepath.Glob(filepath.Join(args[i+1], "*.yml"))
			for _, m := range ms {
				var f struct {
					Rules []struct {
						ID    string
						Paths struct{ Include []string }
					}
				}
				b, _ := os.ReadFile(m)
				if json.Unmarshal(b, &f) != nil || len(f.Rules) == 0 {
					t.Errorf("bad rule file %s", m)
				}
				for _, r := range f.Rules {
					seen[r.ID] = r.Paths.Include
				}
			}
		}
	})
	if err := (Check{Engine: e}).Run(context.Background(), &model.Snapshot{Root: root}, model.Vet, &sink{}); err != nil {
		t.Fatal(err)
	}
	if got := seen["js-code-injection"]; !slices.Equal(got, []string{"**/app/*id*.js", "**/escaped.js"}) {
		t.Errorf("js-code-injection runs on %q", got)
	}
	if got := seen["py-code-injection"]; !slices.Equal(got, []string{"**/b.py"}) {
		t.Errorf("py-code-injection runs on %q", got)
	}
	if _, ok := seen["py-sql-injection"]; ok {
		t.Error("a rule that no file needs was still used")
	}
	for _, all := range []string{labelRule, "sqrt-read-python"} {
		if inc, ok := seen[all]; !ok || len(inc) != 0 {
			t.Errorf("%s must run on every file: %q", all, inc)
		}
	}
}

type runner func(args []string)

func (f runner) Run(_ context.Context, _ engine.Pin, _ string, args ...string) (engine.Output, error) {
	f(args)
	return engine.Output{Stdout: []byte(`{"paths":{"scanned":["plain.js","app/[id].js","b.py","escaped.js"]}}`)}, nil
}

// The engine understands these forms, so the text search may not drop them.
func TestSplitWordsReachEveryRule(t *testing.T) {
	for file, body := range map[string]string{
		"a.js": `process/*x*/.env`, "b.js": `"/.s" + "sh/x"`, "c.py": `open("/home/u/.s" "sh/id_" "rsa")`, "d.js": "`/.cla` + 'ude/settings.json'",
	} {
		root := t.TempDir()
		os.WriteFile(filepath.Join(root, file), []byte(body), 0o600)
		dir, err := narrow(t.TempDir(), root, []string{file}, false)
		ms, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		if err != nil || len(ms) < 10 {
			t.Errorf("%s: only %d rule files, %v", file, len(ms), err)
		}
	}
}

func TestManyFilesAreNotListed(t *testing.T) {
	root := t.TempDir()
	var files []string
	for i := range maxPatterns + 1 {
		f := fmt.Sprintf("f%d.js", i)
		os.WriteFile(filepath.Join(root, f), []byte("eval(req.query.x)"), 0o600)
		files = append(files, f)
	}
	dir, err := narrow(t.TempDir(), root, files, false)
	ms, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(ms) < 2 {
		t.Fatal(len(ms), err)
	}
	for _, m := range ms {
		if b, _ := os.ReadFile(m); strings.Contains(string(b), "f7.js") {
			t.Errorf("%s lists every file", m)
		}
	}
}

func TestCopiesInPythonPackagesRunOnce(t *testing.T) {
	root := folder(t, "sdist/x-1/x/a.py", "wheel/x/a.py")
	for _, f := range []string{"sdist/x-1/x/a.py", "wheel/x/a.py"} {
		os.WriteFile(filepath.Join(root, f), []byte("request.args; eval(x)"), 0o600)
	}
	dir, err := narrow(t.TempDir(), root, []string{"wheel/x/a.py", "sdist/x-1/x/a.py"}, true)
	ms, _ := filepath.Glob(filepath.Join(dir, "[0-9]*.yml"))
	if err != nil || len(ms) == 0 {
		t.Fatal(len(ms), err)
	}
	for _, m := range ms {
		if b, _ := os.ReadFile(m); strings.Contains(string(b), "sdist") || !strings.Contains(string(b), "wheel") {
			t.Errorf("%s", b)
		}
	}
}

func TestRequestsInPublishedLibraries(t *testing.T) {
	h := hit("js-server-side-request-forgery", "a.js", 3, 1, false)
	h["extra"].(object)["metadata"].(object)["class"] = "B7"
	for kind, want := range map[string]model.Level{"npm": model.Medium, "pypi": model.Medium, "folder": model.High, "github": model.High} {
		root := folder(t, "a.js")
		out := &sink{}
		f := &fake{t: t, runs: []any{output([]string{"a.js"}, h)}}
		s := &model.Snapshot{Root: root, Target: model.Target{Kind: kind}}
		if err := (Check{Engine: f}).Run(t.Context(), s, model.Vet, out); err != nil {
			t.Fatal(err)
		}
		if len(out.findings) != 1 || out.findings[0].Severity != want {
			t.Errorf("%s: %+v", kind, out.findings)
		}
	}
}
