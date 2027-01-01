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
	RuleID, Description, File, Commit, Date, Secret, Match string
	StartLine                                              int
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
		{model.Vet, "generic-api-key", "/target/a.py", model.Low}, {model.Own, "generic-api-key", "/target/a.py", model.Medium},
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
	if c := out.part(t, "secrets"); c.Status != model.Completed || !c.Required || !strings.Contains(c.Detail, "not searched: installed packages, lock files, images and fonts") {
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

// Replacing a key does not disable the older ones, so each must be reported.
func TestHistoryReportsEveryKey(t *testing.T) {
	now := found("github-pat", "/target/a.py")
	var old []leak
	for i, date := range []string{"2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z", "2026-02-01T00:00:00Z"} {
		l := found("github-pat", "a.py")
		l.Commit, l.Date = strings.Repeat(string(rune('a'+i)), 12), date
		old = append(old, l)
	}
	out, _ := run(t, model.Own, true, []leak{now}, []leak{now}, old, old)
	var commits []string
	for _, f := range out.findings[1:] {
		commits = append(commits, f.Evidence[strings.Index(f.Evidence, "commit ")+7:][:1])
	}
	slices.Sort(commits)
	if !slices.Equal(commits, []string{"a", "c"}) { // b, the newest, is the key that is still there
		t.Errorf("history findings from commits %q", commits)
	}
}

func TestPartialHistory(t *testing.T) {
	for name, answer := range map[string]func(args []string) engine.Output{
		"only part": func(args []string) engine.Output {
			if slices.Contains(args, "--is-shallow-repository") {
				return engine.Output{Stdout: []byte("true\n")}
			}
			return engine.Output{}
		},
		"some files are missing": func(args []string) engine.Output {
			if slices.Contains(args, "rev-list") {
				return engine.Output{ExitCode: 128}
			}
			return engine.Output{}
		},
		"fatal: real reason": func(args []string) engine.Output {
			if slices.Contains(args, "clone") {
				return engine.Output{ExitCode: 128, Stderr: []byte("fatal: real reason\n\nPlease make sure\nand the repository exists.\n")}
			}
			return engine.Output{}
		},
	} {
		root := folder(t, map[string]string{".git/HEAD": "x"})
		out := &sink{}
		c := Check{Engine: &fake{t: t, root: root, runs: []any{[]leak{}}}, Git: func(_ context.Context, _ string, args ...string) (engine.Output, error) { return answer(args), nil }}
		c.Run(context.Background(), &model.Snapshot{Root: root}, model.Own, out)
		if c := out.part(t, "git history"); c.Status == model.Completed || !strings.Contains(c.Detail, name) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestHistoryFromAnotherFolder(t *testing.T) {
	root := folder(t, map[string]string{".git": "gitdir: /else/where"})
	out := &sink{}
	c := Check{Engine: &fake{t: t, root: root, runs: []any{[]leak{}}}, Git: func(context.Context, string, ...string) (engine.Output, error) { return engine.Output{}, nil }}
	c.Run(context.Background(), &model.Snapshot{Root: root}, model.Own, out)
	if c := out.part(t, "git history"); !strings.Contains(c.Detail, "another folder") {
		t.Errorf("%+v", c)
	}
}

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// stager stands in for Gitleaks, and reports "KEY" in the files it is given.
type stager struct{ dirs []string }

func (s *stager) RunWith(_ context.Context, _ engine.Options, _ engine.Pin, _ string, args ...string) (engine.Output, error) {
	s.dirs = append(s.dirs, args[1])
	ls := []leak{}
	if len(s.dirs) > 1 {
		ms, _ := filepath.Glob(filepath.Join(args[1], "*"))
		for _, m := range ms {
			b, _ := os.ReadFile(m)
			for i, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "KEY") {
					f := found("github-pat", m)
					f.StartLine = i + 1
					ls = append(ls, f)
				}
			}
		}
	}
	b, _ := json.Marshal(ls)
	os.WriteFile(args[slices.Index(args, "--report-path")+1], b, 0o600)
	return engine.Output{}, nil
}

func TestSearchesFilesTheEngineSkips(t *testing.T) {
	utf16 := "\xff\xfe" + strings.Join(strings.Split("a\nKEY\n", ""), "\x00") + "\x00"
	root := folder(t, map[string]string{
		"a.cfg": "%PDF-1.4\nKEY", "b.cfg": "PK\x03\x04\nKEY", "c.txt": utf16, ".gitleaks.toml": "x\nKEY", "jquery-3.min.js": "x\nKEY", "d.doc": "x\nKEY",
		"plain.js": "KEY", "node_modules/x/a.pdf": "KEY", "logo.png": "\x89PNG KEY", "yarn.lock": "KEY", "locked.txt": "KEY",
	})
	os.Chmod(filepath.Join(root, "locked.txt"), 0)
	out := &sink{}
	if err := (Check{Engine: &stager{}}).Run(context.Background(), &model.Snapshot{Root: root}, model.Vet, out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range out.findings {
		got = append(got, f.Location.File)
		if f.Location.Line != 2 {
			t.Errorf("%s: line %d", f.Location.File, f.Location.Line)
		}
	}
	slices.Sort(got)
	if want := []string{".gitleaks.toml", "a.cfg", "b.cfg", "c.txt", "d.doc", "jquery-3.min.js"}; !slices.Equal(got, want) {
		t.Errorf("found in %q, want %q", got, want)
	}
	if !slices.ContainsFunc(out.coverage, func(c model.Coverage) bool {
		return c.Status == model.Failed && c.Required && strings.Contains(c.Detail, "locked.txt")
	}) {
		t.Errorf("the unreadable file is not named: %+v", out.coverage)
	}
}

// Gitleaks reports no leaks when git rejects an option, so old versions of git must not get it.
func TestMergesNeedNewerGit(t *testing.T) {
	for _, code := range []int{0, 128} {
		root := folder(t, map[string]string{".git/HEAD": "x"})
		f := &fake{t: t, root: root, runs: []any{[]leak{}}}
		c := Check{Engine: f, Git: func(_ context.Context, _ string, args ...string) (engine.Output, error) {
			if slices.Contains(args, "--remerge-diff") {
				return engine.Output{ExitCode: code}, nil
			}
			return engine.Output{}, nil
		}}
		c.Run(context.Background(), &model.Snapshot{Root: root}, model.Own, &sink{})
		used := strings.Contains(strings.Join(f.calls[len(f.calls)-1], " "), "--remerge-diff")
		if used != (code == 0) {
			t.Errorf("git exit %d: option used: %v", code, used)
		}
	}
}
