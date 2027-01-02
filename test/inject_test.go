//go:build apps

package test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/model"
)

// liveApp is a sample shop, and what sqrt test reports for its vulnerable version.
type liveApp struct {
	command []string
	// found lists what a run finds beyond the flaws that every sample has.
	found []string
	// missed lists planted flaws that sqrt does not find yet. If it does, the test fails,
	// so that this list and docs/accuracy.md are corrected.
	missed []string
}

// everywhere is found in each vulnerable sample by a run without changes.
var everywhere = []string{
	"A4 GET /profile CONFIRMED",
	"A7 GET /account CONFIRMED",
	"B1 GET /search CONFIRMED",
	"B2 GET /size CONFIRMED",
	"B4 GET /page LIKELY",
	"B6 GET /file CONFIRMED",
	"B7 GET /fetch CONFIRMED",
	"B12 GET /go CONFIRMED",
	"C2 GET /data",
	"C3 GET /.env CONFIRMED",
	"C3 GET /.git/config CONFIRMED",
}

// withChanges is found as well with --allow-changes.
var withChanges = []string{
	"A5 POST /settings/update CONFIRMED",
	"A6 POST /login LIKELY",
	"A10 flow checkout CONFIRMED",
	"H3 POST /webhook/pay CONFIRMED",
}

const (
	template = "B3 GET /greet CONFIRMED"
	secret   = "A5 GET /me LIKELY"
	trace    = "C6 GET /item LIKELY"
	headers  = "C2 GET /page" // missing browser-protection headers; on every app, fixed too
)

// token is a login that the samples accept for user ann. Its key is in their code.
func token() string {
	b64 := base64.RawURLEncoding.EncodeToString
	text := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64([]byte(`{"user":"ann"}`))
	m := hmac.New(sha256.New, []byte("sample-secret"))
	m.Write([]byte(text))
	return text + "." + b64(m.Sum(nil))
}

// website makes the folder that a sample serves. Its secrets are made up.
func website(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"notes.txt":   "just a note\n",
		".env":        "SHOP_MODE=test\nSHOP_KEY=made-up-for-this-test\n",
		".git/HEAD":   "ref: refs/heads/main\n",
		".git/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
	} {
		file := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// contents returns all that a sample can change: its memory and its folder.
func contents(t *testing.T, address, dir string) map[string]string {
	t.Helper()
	r, err := http.Get("http://" + address + "/test-state")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	state, err := io.ReadAll(r.Body)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("the state could not be read: %v %d", err, r.StatusCode)
	}
	all := map[string]string{"state": string(state)}
	err = filepath.WalkDir(dir, func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(file)
		all[file] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// attackApp runs sqrt test and returns its findings in order. Open CORS is listed without
// its confidence, which depends on the login.
func attackApp(t *testing.T, program, routes, address string, env []string, args ...string) ([]string, model.ScanResult) {
	t.Helper()
	cmd := exec.Command(program, append([]string{"test", "--app", routes, "--url", "http://" + address,
		"--confirm-test-server", "127.0.0.1", "--format", "json"}, args...)...)
	home := t.TempDir() // without Nuclei, which has its own test
	cmd.Env = append([]string{"HOME=" + home, "XDG_CACHE_HOME=" + home, "XDG_CONFIG_HOME=" + home}, env...)
	var messages strings.Builder
	cmd.Stderr = &messages
	out, err := cmd.Output()
	var r model.ScanResult
	if json.Unmarshal(out, &r) != nil {
		t.Errorf("%v %s\n%s", err, out, messages.String())
	}
	var found []string
	for _, f := range r.Findings {
		line := f.Class + " " + f.Location.File + " " + string(f.Confidence)
		if f.Class == "C2" {
			line = f.Class + " " + f.Location.File
		}
		found = append(found, line)
	}
	slices.Sort(found)
	return found, r
}

func compare(t *testing.T, run string, got, want []string) {
	t.Helper()
	want = slices.Sorted(slices.Values(want))
	for _, x := range want {
		if !slices.Contains(got, x) {
			t.Errorf("%s: not found: %s", run, x)
		}
	}
	for _, x := range got {
		if !slices.Contains(want, x) {
			t.Errorf("%s: not expected: %s", run, x)
		}
	}
}

// TestLiveOnRealApps runs the real program on a vulnerable and a fixed sample in each
// language: without changes, with them, with a cookie login, and on a page that fails.
func TestLiveOnRealApps(t *testing.T) {
	bin := t.TempDir()
	sqrt, goShop := filepath.Join(bin, "sqrt"), filepath.Join(bin, "shop")
	for out, from := range map[string]string{sqrt: "../cmd/sqrt", goShop: "./testdata/apps/go/live"} {
		if message, err := exec.Command("go", "build", "-o", out, from).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, message)
		}
	}
	const routes = "testdata/apps/live"
	apps := map[string]liveApp{
		"go": {
			command: []string{goShop},
			found:   []string{"C1 GET /debug/vars CONFIRMED", trace},
			missed:  []string{template, secret}, // Go templates cannot multiply, and the field is called passwordHash
		},
		"javascript": { // one login check serves several pages, so each of them can be opened
			command: []string{"node", "testdata/apps/javascript/live.js"},
			found:   []string{template, secret, trace, "A4 GET /data CONFIRMED", "A4 GET /me CONFIRMED"},
		},
		"python": { // every error shows its stack trace
			command: []string{"python3", "testdata/apps/python/live.py"},
			found:   []string{template, secret, trace, "C6 GET /search LIKELY", "C6 GET /fetch LIKELY"},
		},
		"java": {
			command: []string{"java", "testdata/apps/java/Live.java"},
			found:   []string{"C1 GET /actuator/env CONFIRMED", secret, trace},
		},
		"ruby": { // one login check, as in JavaScript. The field is called password_digest
			command: []string{"ruby", "testdata/apps/ruby/live.rb"},
			found:   []string{template, "A4 GET /data CONFIRMED", "A4 GET /me CONFIRMED"},
			missed:  []string{secret, trace},
		},
	}
	for name, app := range apps {
		for _, state := range []string{"1", "0"} {
			t.Run(name+" vulnerable="+state, func(t *testing.T) {
				t.Parallel()
				dir := website(t)
				address := startApp(t, app.command, "VULNERABLE="+state, "FILES="+dir)
				second := startApp(t, app.command, "VULNERABLE="+state, "FILES="+website(t)) // for the changes
				always, changes := []string{headers}, []string(nil)
				if state == "1" {
					always, changes = append(append(slices.Clone(everywhere), headers), app.found...), withChanges
				}
				if name == "javascript" && exec.Command("node", "-e", "require('node:sqlite')").Run() != nil {
					t.Log("B1 is not tested: this Node.js has no SQLite")
					always = slices.DeleteFunc(always, func(s string) bool { return strings.HasPrefix(s, "B1 ") })
				}
				// on picks what is expected of a run on one page
				on := func(page string) []string {
					return slices.DeleteFunc(slices.Clone(always), func(s string) bool { return !strings.Contains(s+" ", " "+page+" ") })
				}
				normal := slices.DeleteFunc(slices.Clone(always), func(s string) bool { return s == trace })
				if state == "1" {
					for _, x := range app.missed {
						t.Log("known to be missed: " + x)
					}
				}
				users := []string{"SQRT_A_TOKEN=" + token(), "SQRT_A_USER=ann", "SQRT_B_USER=ben"}
				complete := func(run string, r model.ScanResult) {
					if r.Incomplete {
						t.Errorf("%s: the run is incomplete: %+v", run, r.Coverage)
					}
				}

				var work sync.WaitGroup
				defer work.Wait()
				work.Go(func() {
					got, r := attackApp(t, sqrt, routes, second, users, "--allow-changes")
					compare(t, "with changes", got, append(slices.Clone(normal), changes...))
					complete("with changes", r)
					if state == "0" || name != "go" {
						return
					}
					// The changes are there already, so nothing can be judged.
					for _, only := range []string{"POST /settings/update", "flow checkout", "POST /webhook/pay"} {
						got, r := attackApp(t, sqrt, routes, second, users, "--allow-changes", "--only", only)
						compare(t, "second "+only, got, nil)
						if !r.Incomplete {
							t.Errorf("second %s: must be NOT TESTED: %+v", only, r.Coverage)
						}
					}
				})

				before := contents(t, address, dir)
				got, r := attackApp(t, sqrt, routes, address, users)
				compare(t, "default", got, normal)
				complete("default", r)
				if after := contents(t, address, dir); !maps.Equal(before, after) {
					t.Errorf("a default run changed data:\n%v\n%v", before, after)
				}

				cookie := []string{"SQRT_A_USER=ann", "SQRT_A_PASSWORD=ann-password"}
				want := on("GET /data")
				if state == "1" {
					want = append(want, "A7 login LIKELY")
				}
				got, r = attackApp(t, sqrt, routes, address, cookie, "--only", "GET /data")
				compare(t, "cookie login", got, want)
				for _, f := range r.Findings {
					if f.Class == "C2" && f.Confidence != model.Confirmed {
						t.Errorf("a browser sends this cookie from another site, so C2 is proved: %+v", f)
					}
				}

				// An app that fails on most requests makes sqrt stop early, so this page has its own run.
				got, _ = attackApp(t, sqrt, routes+"/errors", address, nil)
				got = slices.DeleteFunc(got, func(s string) bool { return !strings.Contains(s, "GET /item") }) // other checks may not be reached
				compare(t, "errors", got, on("GET /item"))
			})
		}
	}
}
