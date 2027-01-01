package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sqrt/internal/core"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/source"
)

type fakeCheck struct {
	level  model.Level
	status model.Status
	mode   *model.Mode
}

func (c fakeCheck) Run(_ context.Context, _ *model.Snapshot, m model.Mode, out model.Sink) error {
	if c.mode != nil {
		*c.mode = m
	}
	if c.level != "" {
		out.AddFinding(model.Finding{ID: "1", Title: "flaw", Severity: c.level, Confidence: model.Confirmed})
	}
	out.AddCoverage(model.Coverage{Part: "fake", Status: c.status, Required: true, Detail: "detail"})
	return nil
}

// try runs the command with one fake check.
func try(c fakeCheck, args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	a := app{sources: source.Default(), checks: map[string]core.Check{"fake": c}}
	code = a.run(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	done, failed := model.Completed, model.Failed
	tests := []struct {
		name  string
		check fakeCheck
		args  []string
		want  int
	}{
		{"low", fakeCheck{status: done}, nil, 0},
		{"high", fakeCheck{level: model.High, status: done}, nil, 1},
		{"low incomplete", fakeCheck{status: failed}, nil, 2},
		{"high incomplete", fakeCheck{level: model.High, status: failed}, nil, 1},
		{"medium", fakeCheck{level: model.Medium, status: done}, nil, 0},
		{"medium fails on medium", fakeCheck{level: model.Medium, status: done}, []string{"--fail-on", "medium"}, 1},
		{"nothing found fails on low", fakeCheck{status: done}, []string{"--fail-on=low"}, 0},
		{"low finding fails on low", fakeCheck{level: model.Low, status: done}, []string{"--fail-on", "low"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, args := range [][]string{
				append([]string{"scan", dir}, tt.args...),
				append(append([]string{"scan"}, tt.args...), dir),
			} {
				if code, out, errs := try(tt.check, args...); code != tt.want {
					t.Errorf("%v = %d; want %d\n%s%s", args[1:], code, tt.want, out, errs)
				}
			}
		})
	}
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{}, {"nope"}, {"scan"}, {"scan", dir, dir}, {"scan", dir, "--nope"}, {"scan", dir, "--mode", "x"},
		{"scan", dir, "--fail-on", "x"}, {"scan", dir, "--format", "xml"}, {"scan", "ftp://x"}, {"scan", dir + "/none"},
	} {
		code, out, errs := try(fakeCheck{status: model.Completed}, args...)
		if code != 2 || errs == "" || out != "" {
			t.Errorf("%v: code %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	if _, _, errs := try(fakeCheck{}, "scan"); !strings.Contains(errs, "Usage:") {
		t.Errorf("no usage shown: %q", errs)
	}
}

func TestHelpAndVersion(t *testing.T) {
	if code, out, _ := try(fakeCheck{}, "--help"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help = %d, %q", code, out)
	}
	if code, out, _ := try(fakeCheck{}, "version"); code != 0 || !strings.HasPrefix(out, "sqrt ") {
		t.Errorf("version = %d, %q", code, out)
	}
}

func TestModes(t *testing.T) {
	dir := t.TempDir()
	var got model.Mode
	c := fakeCheck{status: model.Completed, mode: &got}
	if try(c, "scan", dir); got != model.Own {
		t.Errorf("default mode for a folder = %s", got)
	}
	if try(c, "scan", dir, "--mode", "vet"); got != model.Vet {
		t.Errorf("mode = %s; want vet", got)
	}
}

func TestOutputFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "out.json")
	code, out, errs := try(fakeCheck{status: model.Completed}, "scan", t.TempDir(), "--format", "json", "--output", file)
	b, err := os.ReadFile(file)
	var r model.ScanResult
	if code != 0 || out != "" || err != nil || json.Unmarshal(b, &r) != nil || r.Rating != model.Low {
		t.Errorf("code %d, stdout %q, stderr %q, file %q, %v", code, out, errs, b, err)
	}
	if code, _, _ := try(fakeCheck{status: model.Completed}, "scan", t.TempDir(), "--output", "/no/such/folder/x"); code != 2 {
		t.Errorf("an unwritable output file gave code %d", code)
	}
}

type fakeSource struct{ cleaned *bool }

func (fakeSource) Match(string) bool { return true }
func (s fakeSource) Acquire(context.Context, string, *guard.Guard) (*model.Snapshot, error) {
	return &model.Snapshot{Target: model.Target{Kind: "npm"}, Cleanup: func() error { *s.cleaned = true; return nil }}, nil
}

func TestCleansUp(t *testing.T) {
	cleaned := false
	a := app{sources: []source.Source{fakeSource{&cleaned}}}
	a.run(context.Background(), []string{"scan", "x"}, &bytes.Buffer{}, &bytes.Buffer{})
	if !cleaned {
		t.Error("the temporary files were not removed")
	}
}

func TestSetup(t *testing.T) {
	var installed []string
	var o, e bytes.Buffer
	a := app{install: func(_ context.Context, p engine.Pin) error { installed = append(installed, p.Name); return nil }}
	if code := a.run(context.Background(), []string{"setup"}, &o, &e); code != 0 || len(installed) != 4 {
		t.Fatalf("code %d, installed %v, stderr %q", code, installed, e.String())
	}
	for _, want := range []string{"osv-scanner 2.8.1", "gitleaks 8.30.1", "zizmor 1.33.1", "opengrep 2.2.0", "MB", "osv.dev", "deps.dev", "npm", "PyPI", "GitHub", "No code is sent"} {
		if !strings.Contains(o.String(), want) {
			t.Errorf("setup does not mention %q:\n%s", want, o.String())
		}
	}
	a.install = func(context.Context, engine.Pin) error { return errors.New("offline") }
	if code := a.run(context.Background(), []string{"setup"}, &o, &e); code != 2 || !strings.Contains(e.String(), "offline") {
		t.Errorf("failed setup: code %d, stderr %q", code, e.String())
	}
}

type failingSource struct{ fakeSource }

func (failingSource) Acquire(context.Context, string, *guard.Guard) (*model.Snapshot, error) {
	return nil, errors.New("bad \x1b[2J name")
}

func TestErrorsAreCleaned(t *testing.T) {
	var o, e bytes.Buffer
	a := app{sources: []source.Source{failingSource{}}}
	if code := a.run(context.Background(), []string{"scan", "x"}, &o, &e); code != 2 || strings.Contains(e.String(), "\x1b") {
		t.Errorf("code %d, stderr %q", code, e.String())
	}
}

func TestPackOption(t *testing.T) {
	var got []string
	a := app{sources: source.Default(), code: func(packs []string) core.Check { got = packs; return fakeCheck{status: model.Completed} }}
	var o, e bytes.Buffer
	if code := a.run(context.Background(), []string{"scan", t.TempDir(), "--pack", "one", "--pack=two"}, &o, &e); code != 0 || !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("code %d, packs %q, %s", code, got, e.String())
	}
}
