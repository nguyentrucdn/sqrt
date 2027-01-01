package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sqrt/internal/check/deps"
	"sqrt/internal/core"
	"sqrt/internal/model"
	"sqrt/internal/source"
)

type secretsDone struct{}

func (secretsDone) Run(_ context.Context, _ *model.Snapshot, _ model.Mode, out model.Sink) error {
	out.AddCoverage(model.Coverage{Part: "secrets", Status: model.Completed, Required: true})
	return nil
}

// aiApp runs the command with a saved answer to every question.
func aiApp(t *testing.T, file, stdin string, talks bool, args ...string) (int, string, string) {
	var o, e bytes.Buffer
	a := app{sources: source.Default(), checks: map[string]core.Check{"secrets": secretsDone{}}, aiFile: file, stdin: strings.NewReader(stdin), talks: talks}
	code := a.run(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestSetupAI(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "")
	file := filepath.Join(t.TempDir(), "sqrt", "ai.json")
	if code, _, _ := aiApp(t, file, "no\n", true, "setup", "--ai", "anthropic"); code != 2 {
		t.Error("no means no")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("saved without consent")
	}
	code, out, _ := aiApp(t, file, "yes\n", true, "setup", "--ai", "anthropic")
	for _, want := range []string{"claude-opus-5-6", "api.anthropic.com", "are sent", "30 days", "ANTHROPIC_API_KEY"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("code %d, no %q in %s", code, want, out)
		}
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", st, err)
	}
	if code, out, _ = aiApp(t, file, "", false, "setup", "--ai", "http://localhost:11434/v1", "--model", "small"); code != 0 || !strings.Contains(out, "on this computer") {
		t.Errorf("code %d %s", code, out)
	}
	// Ollama sends these to its own servers, so they need consent.
	if code, _, _ = aiApp(t, file, "", false, "setup", "--ai", "http://localhost:11434/v1", "--model", "big:cloud"); code != 2 {
		t.Errorf("code %d", code)
	}
	for _, args := range [][]string{{"--ai", "http://example.com/v1", "--model", "x"}, {"--ai", "https://example.com/v1"}, {"--ai", "anthropic", "--key-env", "sk-ant-key"}, {"--ai", ""}, {"extra"}} {
		if code, _, e := aiApp(t, file, "yes\n", true, append([]string{"setup"}, args...)...); code != 2 || strings.Contains(e, "sk-ant-key") {
			t.Errorf("%v: code %d %s", args, code, e)
		}
	}
	if code, _, _ = aiApp(t, file, "", false, "setup", "--ai", "off"); code != 0 {
		t.Error("off failed")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("settings were kept")
	}
}

func TestScanAsksBeforeSending(t *testing.T) {
	asked := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`)
	}))
	defer s.Close()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.WriteFile(filepath.Join(dir, "a.rb"), []byte("x"), 0o644)
	file := filepath.Join(t.TempDir(), "ai.json")

	if code, out, _ := aiApp(t, file, "", false, "scan", dir); code != 0 || !strings.Contains(out, "AI review: not set up") {
		t.Errorf("%d %s", code, out)
	}
	if code, _, e := aiApp(t, file, "", false, "scan", dir, "--ai", "on"); code != 2 || !strings.Contains(e, "sqrt setup --ai") {
		t.Errorf("%d %s", code, e)
	}
	// "cloud" makes the service count as one that is not on this computer.
	os.WriteFile(file, []byte(`{"kind":"compatible","address":"`+s.URL+`","model":"m-cloud"}`), 0o600)
	steps := []struct {
		name, stdin string
		talks       bool
		args        []string
		want        string
		sent        bool
	}{
		{"no terminal", "yes\n", false, nil, "add --ai on", false},
		{"another mode", "", false, []string{"--mode", "vet"}, "add --ai on", false},
		{"said no", "\n", true, nil, "chose not to send", false},
		{"switched off", "", true, []string{"--ai", "off"}, "switched off", false},
		{"on for this scan", "", false, []string{"--ai", "on"}, "it opened", true},
		{"said yes", "yes\n", true, nil, "it opened", true},
		{"remembered", "", false, nil, "it opened", true},
	}
	for _, tt := range steps {
		asked = 0
		code, out, e := aiApp(t, file, tt.stdin, tt.talks, append([]string{"scan", dir}, tt.args...)...)
		if code != 0 || !strings.Contains(out, tt.want) || (asked > 0) != tt.sent {
			t.Errorf("%s: code %d, %d requests\n%s%s", tt.name, code, asked, out, e)
		}
	}
	os.WriteFile(file, []byte(`{"kind":"compatible","address":"`+s.URL+`","model":"m","key_env":"SQRT_TEST_NOT_SET"}`), 0o600)
	if code, out, _ := aiApp(t, file, "", false, "scan", dir); code != 0 || !strings.Contains(out, "SQRT_TEST_NOT_SET is not set") {
		t.Errorf("%d %s", code, out)
	}
	if code, _, e := aiApp(t, file, "", false, "scan", dir, "--ai-tokens", "5"); code != 2 || !strings.Contains(e, "at least") {
		t.Errorf("%d %s", code, e)
	}
}

func TestPacksForAI(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`)
	}))
	defer s.Close()
	dir, out := t.TempDir(), t.TempDir()
	file := filepath.Join(out, "ai.json")
	os.WriteFile(file, []byte(`{"kind":"compatible","address":"`+s.URL+`","model":"m"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "a.rb"), []byte("x"), 0o644)
	book := "title: my question\nclasses: A1\nmode: own\n---\nlook"
	for _, base := range []string{dir, out} {
		os.MkdirAll(filepath.Join(base, "pack", "playbooks"), 0o755)
		os.WriteFile(filepath.Join(base, "pack", "playbooks", "mine.md"), []byte(book), 0o644)
	}
	if _, o, _ := aiApp(t, file, "", false, "scan", dir, "--pack", filepath.Join(out, "pack")); !strings.Contains(o, "my question") {
		t.Errorf("%s", o)
	}
	if _, o, _ := aiApp(t, file, "", false, "scan", dir, "--pack", filepath.Join(dir, "pack")); strings.Contains(o, "my question") || !strings.Contains(o, "inside the app") {
		t.Errorf("%s", o)
	}
	os.WriteFile(filepath.Join(out, "pack", "playbooks", "mine.md"), []byte("broken"), 0o644)
	if code, o, _ := aiApp(t, file, "", false, "scan", dir, "--pack", filepath.Join(out, "pack")); code != 0 || !strings.Contains(o, "mine.md") {
		t.Errorf("a faulty pack is named and the scan goes on: %d %s", code, o)
	}
}

func TestOfflineNeedsDataAndAFolder(t *testing.T) {
	var o, e bytes.Buffer
	ran := false
	a := app{sources: source.Default(), data: deps.Data{Dir: t.TempDir()}, checks: map[string]core.Check{"online": fakeCheck{status: model.Failed}},
		offline: func() map[string]core.Check { ran = true; return map[string]core.Check{"online": nil} }}
	if code := a.run(context.Background(), []string{"scan", t.TempDir(), "--offline"}, &o, &e); code != 2 || !strings.Contains(e.String(), "sqrt setup --offline") || ran {
		t.Errorf("%d %s", code, e.String())
	}
	if code := a.run(context.Background(), []string{"scan", "npm:express", "--offline"}, &o, &e); code != 2 || !strings.Contains(e.String(), "only for a folder") {
		t.Errorf("%d %s", code, e.String())
	}
}
