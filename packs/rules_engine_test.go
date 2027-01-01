//go:build engine

package packs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sqrt/internal/engine"
)

// Each rule must report exactly the marked lines of its own samples. Needs: sqrt setup.
func TestRulesFindExactlyTheMarkedLines(t *testing.T) {
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := engine.PinFor("opengrep", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	here, _ := os.Getwd()
	args := []string{"scan", "--json", "--taint-intrafile", "--x-ignore-semgrepignore-files", "--no-git-ignore"}
	for _, p := range []string{"javascript", "python"} {
		args = append(args, "--config", filepath.Join(here, p, "rules"))
	}
	out, err := engine.Manager{Dir: filepath.Join(cache, "sqrt", "engines")}.Run(context.Background(), pin, here, append(args, "javascript/tests", "python/tests")...)
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("exit %d, %v: %s", out.ExitCode, err, out.Stderr)
	}
	var r struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string
			Start   struct{ Line int }
		}
		Errors []struct{ Message string }
	}
	if err := json.Unmarshal(out.Stdout, &r); err != nil || len(r.Errors) > 0 {
		t.Fatalf("%v, errors %+v", err, r.Errors)
	}
	type at struct {
		file string
		line int
	}
	got := map[at]bool{}
	for _, x := range r.Results {
		rule := filepath.Base(filepath.Dir(x.Path))
		if strings.HasSuffix(x.CheckID, "-"+rule) { // other rules may also match a sample
			got[at{filepath.ToSlash(x.Path), x.Start.Line}] = true
		}
	}
	samples, _ := filepath.Glob("*/tests/*/*.*")
	if len(samples) < 24 {
		t.Fatalf("only %d samples", len(samples))
	}
	for _, f := range samples {
		b, _ := os.ReadFile(f)
		for i, l := range strings.Split(string(b), "\n") {
			want := strings.HasSuffix(l, " finds")
			if got[at{filepath.ToSlash(f), i + 1}] != want {
				t.Errorf("%s:%d: found %v, want %v: %s", f, i+1, !want, want, strings.TrimSpace(l))
			}
		}
	}
}
