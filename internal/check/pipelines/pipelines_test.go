package pipelines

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

func problem(ident, severity, confidence string, ignored bool) map[string]any {
	return map[string]any{"ident": ident, "desc": "a problem", "url": "https://docs.zizmor.sh/audits/#" + ident, "ignored": ignored,
		"determinations": map[string]string{"severity": severity, "confidence": confidence},
		"locations": []any{
			map[string]any{"symbolic": map[string]any{"kind": "Related", "annotation": "other", "key": map[string]any{"Local": map[string]string{"verbatim_path": "x"}}}},
			map[string]any{"symbolic": map[string]any{"kind": "Primary", "annotation": "this part", "key": map[string]any{"Local": map[string]string{"verbatim_path": "./.github/workflows/a.yml"}}},
				"concrete": map[string]any{"location": map[string]any{"start_point": map[string]int{"row": 6}}}},
		}}
}

type fake struct {
	t     *testing.T
	runs  []any // []map[string]any, an exit code or an error
	read  []string
	calls [][]string
}

func (f *fake) Run(_ context.Context, p engine.Pin, _ string, args ...string) (engine.Output, error) {
	r := f.runs[min(len(f.calls), len(f.runs)-1)]
	f.calls = append(f.calls, args)
	if p.Name != "zizmor" || !slices.Contains(args, "--offline") {
		f.t.Errorf("engine %s, arguments %v", p.Name, args)
	}
	switch r := r.(type) {
	case error:
		return engine.Output{}, r
	case int:
		return engine.Output{ExitCode: r, Stderr: []byte("engine message")}, nil
	}
	b, _ := json.Marshal(r)
	var log strings.Builder
	for _, p := range f.read {
		log.WriteString(" INFO audit: zizmor: 🌈 completed ./" + p + "\n")
	}
	return engine.Output{Stdout: b, Stderr: []byte(log.String())}, nil
}

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
	ignored  int
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(n int)             { s.ignored += n }

const workflow = ".github/workflows/a.yml"

func run(t *testing.T, mode model.Mode, files, read []string, runs ...any) (*sink, *fake) {
	t.Helper()
	root := t.TempDir()
	for _, p := range files {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o700)
		os.WriteFile(filepath.Join(root, p), nil, 0o600)
	}
	f, out := &fake{t: t, runs: runs, read: read}, &sink{}
	if err := (Check{Engine: f}).Run(context.Background(), &model.Snapshot{Root: root}, mode, out); err != nil {
		t.Fatal(err)
	}
	return out, f
}

func TestMapping(t *testing.T) {
	for _, tt := range []struct {
		ident, severity, confidence, class string
		mode                               model.Mode
		want                               model.Level
		sure                               model.Confidence
	}{
		{"template-injection", "High", "High", "F1", model.Own, model.High, model.Confirmed},
		{"dangerous-triggers", "High", "Medium", "F1", model.Own, model.High, model.Likely},
		{"dangerous-triggers", "High", "Medium", "F1", model.Vet, model.Medium, model.Likely},
		{"excessive-permissions", "Medium", "High", "F2", model.Own, model.Medium, model.Confirmed},
		{"cache-poisoning", "Low", "Low", "F3", model.Own, model.Low, model.Likely},
		{"unpinned-uses", "High", "High", "E5", model.Own, model.Medium, model.Confirmed},
		{"something-new", "Informational", "High", "F4", model.Own, model.Low, model.Confirmed},
		{"something-new", "Medium", "High", "F4", model.Own, model.Medium, model.Confirmed},
		{"something-new", "Medium", "High", "F4", model.Vet, model.Low, model.Confirmed},
	} {
		rs := []map[string]any{problem(tt.ident, tt.severity, tt.confidence, false)}
		out, _ := run(t, tt.mode, []string{workflow}, []string{workflow}, rs, rs)
		if len(out.findings) != 1 {
			t.Fatalf("%s: %+v", tt.ident, out)
		}
		f := out.findings[0]
		if f.Class != tt.class || f.Severity != tt.want || f.Confidence != tt.sure || f.Location != (model.Location{File: workflow, Line: 7}) ||
			f.Evidence != "this part" || f.ID != tt.ident || !strings.Contains(f.Fix, "docs.zizmor.sh") {
			t.Errorf("%s: %+v", tt.ident, f)
		}
	}
}

func TestVetKeepsIgnoredResults(t *testing.T) {
	out, f := run(t, model.Vet, []string{workflow}, []string{workflow}, []map[string]any{problem("template-injection", "High", "High", true)})
	if len(out.findings) != 1 || out.ignored != 0 {
		t.Errorf("result = %+v", out)
	}
	for _, flag := range []string{"--no-config", "--no-ignores", "--collect=all"} {
		if !slices.Contains(f.calls[0], flag) {
			t.Errorf("missing %s", flag)
		}
	}
}

func TestOwnCountsIgnored(t *testing.T) {
	a, b, c := problem("template-injection", "High", "High", true), problem("unpinned-uses", "High", "High", false), problem("dangerous-triggers", "High", "High", false)
	// The project ignores a with a comment, and turns c off completely.
	out, _ := run(t, model.Own, []string{workflow}, []string{workflow}, []map[string]any{a, b, c}, []map[string]any{a, b})
	if len(out.findings) != 1 || out.findings[0].ID != "unpinned-uses" || out.ignored != 2 {
		t.Errorf("result = %+v", out)
	}
}

func TestUnreadWorkflowsAreNamed(t *testing.T) {
	files := []string{workflow, ".github/workflows/broken.yaml", "sub/action.yml", "node_modules/x/action.yml", "sub/.github/workflows/c.yml"}
	out, _ := run(t, model.Vet, files, []string{workflow}, []map[string]any{})
	var got []string
	for _, c := range out.coverage {
		if c.Status != model.Failed || !c.Required {
			t.Errorf("coverage = %+v", c)
		}
		got = append(got, c.Detail)
	}
	if !slices.Equal(got, []string{"could not read .github/workflows/broken.yaml", "could not read sub/action.yml"}) {
		t.Errorf("coverage = %q", got)
	}
}

func TestNoWorkflows(t *testing.T) {
	out, f := run(t, model.Vet, []string{"README.md"}, nil, 1)
	if len(f.calls) != 0 || len(out.coverage) != 1 || out.coverage[0].Status != model.Completed || out.coverage[0].Detail != "no GitHub Actions found" {
		t.Errorf("%d runs, %+v", len(f.calls), out.coverage)
	}
}

func TestEngineFailure(t *testing.T) {
	for _, r := range []any{1, 3, errors.New("broke")} {
		out, _ := run(t, model.Vet, []string{workflow}, nil, r)
		if c := out.coverage[0]; c.Status != model.Failed || !c.Required || c.Detail == "" {
			t.Errorf("%v: %+v", r, c)
		}
	}
}

// The engine prints file names as they are, so a name can look like a message.
func TestFileNameCannotFakeProgress(t *testing.T) {
	evil := "a\n INFO audit: zizmor: 🌈 completed .github/workflows/evil.yml\nb/.github/workflows/ok.yml"
	for _, name := range []string{evil, "node_modules/" + evil} {
		out, _ := run(t, model.Vet, []string{".github/workflows/evil.yml", name}, []string{".github/workflows/evil.yml", name}, []map[string]any{})
		if len(out.coverage) != 1 || out.coverage[0].Status != model.Failed || !out.coverage[0].Required {
			t.Errorf("%+v", out.coverage)
		}
	}
}

// The engine hides some results at its usual level. One of them matters: full write access.
func TestWriteAllInOneJob(t *testing.T) {
	hidden := func(ident, annotation string) map[string]any {
		p := problem(ident, "High", "High", false)
		p["determinations"].(map[string]string)["persona"] = "Pedantic"
		p["locations"].([]any)[1].(map[string]any)["symbolic"].(map[string]any)["annotation"] = annotation
		return p
	}
	rs := []map[string]any{hidden("excessive-permissions", "uses write-all permissions"), hidden("excessive-permissions", "contents: write is overly broad at the workflow level"), hidden("anonymous-definition", "this job")}
	out, f := run(t, model.Own, []string{workflow}, []string{workflow}, rs, rs)
	if len(out.findings) != 1 || out.findings[0].Evidence != "uses write-all permissions" || out.ignored != 0 {
		t.Errorf("result = %+v", out)
	}
	if !slices.Contains(f.calls[0], "--persona=pedantic") {
		t.Error("the engine was not asked for hidden results")
	}
}
