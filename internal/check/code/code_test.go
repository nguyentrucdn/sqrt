package code

import (
	"context"
	"encoding/json"
	"errors"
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
	for _, flag := range []string{"--x-ignore-semgrepignore-files", "--disable-nosem", "--no-git-ignore", "--no-exclude-minified-files", "--taint-intrafile"} {
		if !slices.Contains(f.calls[0], flag) {
			t.Errorf("missing %s", flag)
		}
	}
	if len(f.packs) < 12 {
		t.Errorf("rule files = %q", f.packs)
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

// A jump to a label makes the engine give up on a file without saying so.
func TestLabelsAreNotSilent(t *testing.T) {
	r := output([]string{"a.js"}, hit(labelRule, "a.js", 1, 1, false))
	out, f := run(t, model.Vet, folder(t, "a.js"), nil, r)
	if len(out.findings) != 0 || !out.has(model.Failed, true, "not fully checked, because of jumps to labels: a.js") {
		t.Errorf("%+v", out)
	}
	if !slices.ContainsFunc(f.packs, func(p string) bool { return strings.HasSuffix(p, "limits.yml") }) {
		t.Errorf("rules = %q", f.packs)
	}
	out, _ = run(t, model.Own, folder(t, "a.js"), nil, r)
	if out.ignored != 0 || out.has(model.Failed, true, "") || !out.has(model.Skipped, false, "jumps to labels: a.js") {
		t.Errorf("own: %+v", out)
	}
}

func TestHiddenCodeIsNamed(t *testing.T) {
	root := folder(t, "a.js", "payload.txt", "sub/.git/x.js", "old.es6", "README")
	os.WriteFile(filepath.Join(root, "run"), []byte("#!/usr/bin/env node\nx"), 0o600)
	os.WriteFile(filepath.Join(root, "job"), []byte("#!/usr/bin/python3 -u\nx"), 0o600)
	os.Symlink("payload.txt", filepath.Join(root, "server.js"))
	os.Symlink("a.js", filepath.Join(root, "same.js")) // its target is read anyway
	out, _ := run(t, model.Vet, root, nil, output([]string{"a.js"}))
	i := slices.IndexFunc(out.coverage, func(c model.Coverage) bool { return c.Status == model.Failed && c.Required })
	if i < 0 {
		t.Fatalf("%+v", out.coverage)
	}
	if d := out.coverage[i].Detail; d != "could not read job, old.es6, run and 2 more" {
		t.Errorf("detail = %q", d)
	}
	if out, _ = run(t, model.Own, root, nil, output([]string{"a.js"})); out.has(model.Failed, true, "") || !out.has(model.Skipped, false, "could not read job") {
		t.Errorf("own: %+v", out.coverage)
	}
}

func TestTimeoutInExampleBeforeUse(t *testing.T) {
	r := output([]string{"demo/a.js"})
	r["errors"] = []any{object{"type": "Timeout", "path": "demo/a.js"}}
	if out, _ := run(t, model.Vet, folder(t, "demo/a.js"), nil, r); !out.has(model.Failed, true, "demo/a.js") {
		t.Errorf("%+v", out.coverage)
	}
}
