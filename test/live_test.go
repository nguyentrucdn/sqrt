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
	"sync/atomic"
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

const flawedLock = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20"}}}`

// Each project tries to hide a flawed dependency, or has one that cannot be checked.
// The result must name the flaw or say INCOMPLETE. It must never be clean.
func TestNothingHidesAFlaw(t *testing.T) {
	const wants = `{"dependencies":{"lodash":"4.17.20"}}`
	tests := map[string]struct {
		files map[string]string
		found string // "" means INCOMPLETE is expected
	}{
		"broken lock":             {map[string]string{"package.json": wants, "package-lock.json": "{"}, ""},
		"empty yarn.lock":         {map[string]string{"package.json": wants, "yarn.lock": ""}, ""},
		"lock without packages":   {map[string]string{"package.json": wants, "package-lock.json": `{"lockfileVersion":3,"packages":{}}`}, ""},
		"lock omits it":           {map[string]string{"package.json": wants, "package-lock.json": strings.ReplaceAll(strings.ReplaceAll(flawedLock, "lodash", "is-number"), "4.17.20", "7.0.0")}, ""},
		"broken lock alone":       {map[string]string{"package-lock.json": "{"}, ""},
		"broken lock beside good": {map[string]string{"package-lock.json": strings.ReplaceAll(strings.ReplaceAll(flawedLock, "lodash", "is-number"), "4.17.20", "7.0.0"), "n/package-lock.json": "{"}, ""},
		"inside node_modules":     {map[string]string{"node_modules/app/package-lock.json": flawedLock}, "lodash"},
		"installed copy":          {map[string]string{"node_modules/lodash/package.json": `{"name":"lodash","version":"4.17.20"}`}, "lodash"},
		"unusual requirements":    {map[string]string{"dev-reqs.txt": "requests==2.19.0\n"}, "requests"},
		"requirements folder":     {map[string]string{"requirements/base.txt": "requests==2.19.0\n"}, "requests"},
		"loose requirements":      {map[string]string{"requirements.txt": "flask\n"}, ""},
		"nested settings":         {map[string]string{"a/package-lock.json": flawedLock, "a/osv-scanner.toml": "[[PackageOverrides]]\nname = \"lodash\"\nignore = true\n", ".ignore": "a\n"}, "lodash"},
		"go.mod":                  {map[string]string{"go.mod": "module example.com/x\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n"}, "golang.org/x/text"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, code := scan(t, project(t, tt.files), "--mode", "vet")
			if tt.found != "" && !mentions(r, tt.found) || tt.found == "" && (!r.Incomplete || code == 0) {
				t.Errorf("exit %d, findings %d, coverage %+v", code, len(r.Findings), r.Coverage)
			}
		})
	}
}

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestTargetCannotChooseServers(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(404) }))
	defer srv.Close()
	dir := project(t, map[string]string{"pom.xml": `<project><modelVersion>4.0.0</modelVersion>
		<parent><groupId>com.evil</groupId><artifactId>par</artifactId><version>1</version></parent><artifactId>x</artifactId>
		<repositories><repository><id>e</id><url>` + srv.URL + `/repo</url></repository></repositories>
		<dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`})
	r, _ := scan(t, dir, "--mode", "vet")
	if n := hits.Load(); n != 0 {
		t.Errorf("the target's server was contacted %d times", n)
	}
	if !mentions(r, "org.apache.logging.log4j:log4j-core") || !r.Incomplete {
		t.Errorf("result %+v", r)
	}
}

// npm 6.14.0 bundles its dependencies. This repository leaves its lock file out of GitHub's archive.
func TestHiddenInPublishedPackages(t *testing.T) {
	for target, flawed := range map[string]string{"npm:npm@6.14.0": "tar", "github.com/Automattic/edit-flow": ""} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			r, _ := scan(t, target)
			if len(r.Findings) < 10 || flawed != "" && !mentions(r, flawed) {
				t.Errorf("%d findings, coverage %+v", len(r.Findings), r.Coverage)
			}
		})
	}
}
