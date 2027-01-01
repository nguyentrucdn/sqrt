package secrets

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

type leak struct {
	RuleID, Description, File, Commit, Secret, Match string
	StartLine                                        int
}

func found(rule, file string) leak {
	return leak{RuleID: rule, Description: "Uncovered a key.", File: file, StartLine: 3, Secret: "REDACTED", Match: "k=REDACTED"}
}

// fake answers each engine run in order. "/target" in a file stands for the scanned folder.
type fake struct {
	t     *testing.T
	root  string
	runs  []any // []leak, an exit code or an error
	calls [][]string
}

func (f *fake) RunWith(_ context.Context, o engine.Options, p engine.Pin, _ string, args ...string) (engine.Output, error) {
	r := f.runs[min(len(f.calls), len(f.runs)-1)]
	f.calls = append(f.calls, args)
	if p.Name != "gitleaks" || o.Git != (args[0] == "git") || !slices.Contains(args, "--redact=100") {
		f.t.Errorf("engine %s, options %+v, arguments %v", p.Name, o, args)
	}
	switch r := r.(type) {
	case error:
		return engine.Output{}, r
	case int:
		return engine.Output{ExitCode: r, Stderr: []byte("engine message")}, nil
	}
	ls := slices.Clone(r.([]leak))
	for i := range ls {
		ls[i].File = strings.Replace(ls[i].File, "/target", f.root, 1)
	}
	b, _ := json.Marshal(ls)
	os.WriteFile(args[slices.Index(args, "--report-path")+1], b, 0o600)
	if len(ls) > 0 {
		return engine.Output{ExitCode: leaksFound}, nil
	}
	return engine.Output{}, nil
}

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
	ignored  int
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(n int)             { s.ignored += n }

func (s *sink) part(t *testing.T, name string) model.Coverage {
	t.Helper()
	for _, c := range s.coverage {
		if c.Part == name {
			return c
		}
	}
	t.Fatalf("no coverage for %q: %+v", name, s.coverage)
	return model.Coverage{}
}

func run(t *testing.T, mode model.Mode, git bool, runs ...any) (*sink, *fake) {
	t.Helper()
	root := t.TempDir()
	if git {
		os.Mkdir(filepath.Join(root, ".git"), 0o700)
	}
	f := &fake{t: t, root: root, runs: runs}
	c := Check{Engine: f, Git: func(_ context.Context, _ string, args ...string) (engine.Output, error) { return engine.Output{}, nil }}
	out := &sink{}
	if err := c.Run(context.Background(), &model.Snapshot{Root: root, Target: model.Target{Kind: "folder"}}, mode, out); err != nil {
		t.Fatal(err)
	}
	return out, f
}

func TestLevels(t *testing.T) {
	for _, tt := range []struct {
		mode       model.Mode
		rule, file string
		want       model.Level
	}{
		{model.Own, "github-pat", "/target/a.py", model.High}, {model.Own, "generic-api-key", "/target/a.py", model.Medium},
		{model.Own, "github-pat", "/target/test/a.py", model.Low}, {model.Vet, "github-pat", "/target/a.py", model.Medium},
		{model.Vet, "github-pat", "/target/docs/a.md", model.Low},
	} {
		ls := []leak{found(tt.rule, tt.file)}
		out, _ := run(t, tt.mode, false, ls, ls)
		if len(out.findings) != 1 {
			t.Fatalf("findings = %+v", out.findings)
		}
		f := out.findings[0]
		if f.Severity != tt.want || f.Confidence != model.Likely || f.Class != "D1" || f.ID != tt.rule || f.Location.Line != 3 || filepath.IsAbs(f.Location.File) || f.Fix == "" || f.Why == "" {
			t.Errorf("%s %s %s: %+v; want %s", tt.mode, tt.rule, tt.file, f, tt.want)
		}
	}
}

func TestVetOverridesTheTargetsSettings(t *testing.T) {
	out, f := run(t, model.Vet, false, []leak{})
	args := strings.Join(f.calls[0], " ")
	for _, flag := range []string{"--config ", "--gitleaks-ignore-path ", "--ignore-gitleaks-allow"} {
		if !strings.Contains(args, flag) {
			t.Errorf("missing %s in %s", flag, args)
		}
	}
	if c := out.part(t, "secrets"); c.Status != model.Completed || !c.Required || !strings.Contains(c.Detail, "node_modules, lock files and images are not searched") {
		t.Errorf("coverage = %+v", c)
	}
}

func TestOwnCountsIgnored(t *testing.T) {
	a, b := found("github-pat", "/target/a"), found("github-pat", "/target/b")
	out, f := run(t, model.Own, false, []leak{a, b}, []leak{a})
	if len(out.findings) != 1 || out.ignored != 1 || slices.Contains(f.calls[1], "--ignore-gitleaks-allow") || slices.Contains(f.calls[1], "--config") {
		t.Errorf("result %+v, calls %v", out, f.calls)
	}
	// Settings that cannot be applied hide nothing.
	out, _ = run(t, model.Own, false, []leak{a, b}, 1)
	if len(out.findings) != 2 || out.ignored != 0 {
		t.Errorf("result %+v", out)
	}
}

func TestNeverPassesOnASecret(t *testing.T) {
	l := found("github-pat", "/target/a")
	l.Secret, l.Match = "ghp_real", "k=ghp_real"
	out, _ := run(t, model.Vet, false, []leak{l})
	b, _ := json.Marshal([]any{out.findings, out.coverage})
	if strings.Contains(string(b), "ghp_real") || out.part(t, "secrets").Status != model.Failed {
		t.Errorf("result = %s", b)
	}
}

func TestEngineFailure(t *testing.T) {
	for _, r := range []any{1, 126, errors.New("broke")} {
		out, _ := run(t, model.Vet, false, r)
		if c := out.part(t, "secrets"); c.Status != model.Failed || !c.Required || c.Detail == "" {
			t.Errorf("%v: %+v", r, c)
		}
	}
}

func TestHistory(t *testing.T) {
	now := found("github-pat", "/target/a.py")
	old, gone := found("github-pat", "a.py"), found("aws-access-token", "old.py")
	old.Commit, gone.Commit = "0123456789abcdef", "fedcba9876543210"
	out, f := run(t, model.Own, true, []leak{now}, []leak{now}, []leak{old, gone}, []leak{old, gone})
	if len(out.findings) != 2 {
		t.Fatalf("findings = %+v", out.findings)
	}
	h := out.findings[1]
	if h.ID != "aws-access-token" || !strings.Contains(h.Evidence, "commit fedcba98") || h.Location.File != "old.py" || h.Severity != model.High {
		t.Errorf("history finding = %+v", h)
	}
	if f.calls[2][0] != "git" || f.calls[2][1] == f.root {
		t.Errorf("history must be read from a clean copy: %v", f.calls[2])
	}
	if c := out.part(t, "git history"); c.Status != model.Completed || c.Required {
		t.Errorf("coverage = %+v", c)
	}
}

func TestHistoryNotSearchedBeforeUse(t *testing.T) {
	out, f := run(t, model.Vet, true, []leak{})
	if c := out.part(t, "git history"); len(f.calls) != 1 || c.Status != model.Skipped || c.Required || c.Detail != "git history was not searched" {
		t.Errorf("%d runs, coverage %+v", len(f.calls), c)
	}
}

func TestHistoryWithoutGit(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, ".git"), 0o700)
	out := &sink{}
	c := Check{Engine: &fake{t: t, root: root, runs: []any{[]leak{}}}}
	c.Run(context.Background(), &model.Snapshot{Root: root}, model.Own, out)
	if c := out.part(t, "git history"); c.Status != model.Skipped || c.Required {
		t.Errorf("coverage = %+v", c)
	}
}
