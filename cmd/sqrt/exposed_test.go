package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/nuclei"
	"sqrt/internal/seal"
	"sqrt/internal/source"
)

// testWithNuclei runs sqrt test on an app that answers 404, with a stand-in for Nuclei.
func testWithNuclei(t *testing.T, run nucleiFunc, args ...string) (out, log string) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search" {
			shopWithSQLi(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer s.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [{"method": "GET", "path": "/search", "who": "public", "inputs": [{"name": "q", "place": "query", "example": "tea"}]}]}`), 0o644)
	var o, e bytes.Buffer
	a := app{sources: source.Default(), servers: filepath.Join(t.TempDir(), "servers.json"), nuclei: run}
	a.run(context.Background(), append([]string{"test", "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1"}, args...), &o, &e)
	return o.String(), e.String()
}

func TestTestCommandRunsNuclei(t *testing.T) {
	t.Setenv("SQRT_A_TOKEN", "")
	calls := 0
	out, log := testWithNuclei(t, func(ctx context.Context, send guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		calls++
		if r, err := send(ctx, "GET", "/.hg/hgrc?x=private", nil, nil, 100); err != nil || r.Status != 404 {
			t.Errorf("the sender does not reach the app: %d %v", r.Status, err)
		}
		return []model.Finding{{ID: "exposed-hg", Class: "C3", Title: "A .hg folder is public", Severity: model.Medium, Confidence: model.Likely, Location: model.Location{File: "GET /.hg/hgrc"}}},
			map[string]nuclei.Note{"a": {Title: "Page A", Reason: "busy"}, "b": {Title: "Page B", Reason: "busy"}, "c": {Title: "Page C", Reason: "odd"}}, nil
	})
	if calls != 1 || !strings.Contains(out, "A .hg folder is public") || !strings.Contains(out, "busy (a, b)") || !strings.Contains(out, "odd (c)") || strings.Contains(out, "Page A") || !strings.Contains(out, "nuclei") {
		t.Errorf("%d calls\n%s", calls, out)
	}
	if !strings.Contains(log, "/.hg/hgrc: 404") || strings.Contains(log, "private") {
		t.Errorf("log: %s", log)
	}
}

func TestNucleiThatDidNotRunIsNotTested(t *testing.T) {
	for name, c := range map[string]struct {
		run  nucleiFunc
		want string
	}{
		"missing":       {nil, "sqrt setup --nuclei"},
		"not installed": {failing(fmt.Errorf("nuclei: %w", engine.ErrNotInstalled)), "sqrt setup --nuclei"},
		"no seal":       {failing(seal.ErrUnavailable), "could not be sealed"},
		"failed":        {failing(errors.New("nuclei failed with code 3")), "no usable result"},
	} {
		out, _ := testWithNuclei(t, c.run)
		if !strings.Contains(out, c.want) || !strings.Contains(strings.ToLower(out), "not tested") {
			t.Errorf("%s: no %q in\n%s", name, c.want, out)
		}
	}
}

func failing(err error) nucleiFunc {
	return func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		return nil, nil, err
	}
}

func TestOnlyOneRouteSkipsNuclei(t *testing.T) {
	out, _ := testWithNuclei(t, func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		t.Error("Nuclei ran with --only")
		return nil, nil, nil
	}, "--only", "GET /search")
	if strings.Contains(strings.ToLower(out), "nuclei") {
		t.Errorf("the report names Nuclei:\n%s", out)
	}
}

func TestSetupNuclei(t *testing.T) {
	var installed []string
	var o, e bytes.Buffer
	a := app{install: func(_ context.Context, p engine.Pin) error { installed = append(installed, p.Name); return nil }}
	code := a.run(context.Background(), []string{"setup", "--nuclei"}, &o, &e)
	if runtime.GOOS != "darwin" { // it could not be sealed, so it would never run
		if code != 2 || len(installed) != 0 || !strings.Contains(e.String(), "macOS") {
			t.Errorf("code %d, installed %v, %s", code, installed, e.String())
		}
		return
	}
	if code != 0 || len(installed) != 1 || installed[0] != "nuclei" || !strings.Contains(o.String(), "MB") || !strings.Contains(o.String(), "sealed") {
		t.Errorf("code %d, installed %v\n%s%s", code, installed, o.String(), e.String())
	}
	for _, also := range [][]string{{"--ai", "off"}, {"--offline"}} {
		if code := a.run(context.Background(), append([]string{"setup", "--nuclei"}, also...), &o, &e); code != 2 {
			t.Errorf("two setups at once, %v: %d", also, code)
		}
	}
}
