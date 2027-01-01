//go:build live

// Package test runs the built program against real services.
// Advisory data changes: check a failure against osv.dev before changing code.
package test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sqrt/internal/check/deps"
	"sqrt/internal/core"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/source"
)

func scan(t *testing.T, args ...string) (model.ScanResult, int) {
	t.Helper()
	cmd := exec.Command("../bin/sqrt", append([]string{"scan", "--format", "json"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	var r model.ScanResult
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, stderr.String())
	}
	return r, cmd.ProcessState.ExitCode()
}

func mentions(r model.ScanResult, name string) bool {
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Evidence, name+" ") {
			return true
		}
	}
	return false
}

func TestSamples(t *testing.T) {
	t.Run("vulnerable", func(t *testing.T) {
		t.Parallel()
		if r, code := scan(t, "testdata/vulnerable"); !mentions(r, "lodash") || code != 1 {
			t.Errorf("exit %d, result %+v", code, r)
		}
	})
	t.Run("fixed", func(t *testing.T) {
		t.Parallel()
		if r, code := scan(t, "testdata/fixed"); len(r.Findings) != 0 || code != 0 {
			t.Errorf("exit %d, result %+v", code, r)
		}
	})
	t.Run("silenced, before use", func(t *testing.T) {
		t.Parallel()
		if r, code := scan(t, "testdata/silenced", "--mode", "vet"); !mentions(r, "lodash") || code != 1 {
			t.Errorf("exit %d, result %+v", code, r)
		}
	})
	t.Run("silenced, own app", func(t *testing.T) {
		t.Parallel()
		if r, _ := scan(t, "testdata/silenced", "--mode", "own"); mentions(r, "lodash") || r.Ignored == 0 {
			t.Errorf("result %+v", r)
		}
	})
}

func TestRemoteTargets(t *testing.T) {
	for target, flawed := range map[string]string{
		"npm:express@4.17.1": "qs", "pypi:requests@2.19.0": "urllib3", "pypi:six@1.16.0": "", "github.com/octocat/Hello-World": "",
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			r, _ := scan(t, target)
			if r.Incomplete || flawed != "" && !mentions(r, flawed) {
				t.Errorf("result %+v", r)
			}
		})
	}
}

// A package whose every script would leave a marker file.
func TestNeverRunsTargetCode(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	files := map[string]string{
		"package/package.json": fmt.Sprintf(`{"name":"trap","version":"1.0.0","scripts":{"preinstall":"touch %[1]s","install":"touch %[1]s","postinstall":"touch %[1]s","prepare":"touch %[1]s"}}`, marker),
		"package/setup.py":     fmt.Sprintf("open(%q, 'w')\n", marker),
	}
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	w := tar.NewWriter(gz)
	for name, body := range files {
		w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))})
		w.Write([]byte(body))
	}
	w.Close()
	gz.Close()
	sum := sha512.Sum512(tgz.Bytes())

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/trap/latest":
			fmt.Fprintf(w, `{"version":"1.0.0","dist":{"tarball":"%s/trap.tgz","integrity":"sha512-%s"}}`, srv.URL, base64.StdEncoding.EncodeToString(sum[:]))
		case "/trap.tgz":
			w.Write(tgz.Bytes())
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	g := guard.NewForTest(strings.TrimPrefix(srv.URL, "http://"))
	s, err := source.NPM{BaseURL: srv.URL}.Acquire(context.Background(), "npm:trap", g)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Cleanup()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	check := deps.Check{Engine: engine.Manager{Dir: filepath.Join(cache, "sqrt", "engines")}, Guard: g, DepsURL: srv.URL, KEVURL: srv.URL}
	r := core.Scan(context.Background(), s, model.Vet, map[string]core.Check{"dependencies": check})
	if len(r.Coverage) != 1 || r.Coverage[0].Detail != "dependency list not available yet" {
		t.Errorf("the scan did not reach the engine: %+v", r.Coverage)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the target's code was run")
	}
}
