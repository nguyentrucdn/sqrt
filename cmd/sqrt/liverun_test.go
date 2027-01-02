package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/nuclei"
	"sqrt/internal/seal"
	"sqrt/internal/source"
)

// liveRun runs sqrt test on an app with a map. raw is the JSON report and the log.
func liveRun(t *testing.T, ctx context.Context, h http.HandlerFunc, routes string, run nucleiFunc, args ...string) (r model.ScanResult, raw string) {
	t.Helper()
	s := httptest.NewServer(h)
	defer s.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(routes), 0o644); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	a := app{sources: source.Default(), servers: filepath.Join(t.TempDir(), "servers.json"), nuclei: run}
	a.run(ctx, append([]string{"test", "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1", "--format", "json"}, args...), &o, &e)
	if err := json.Unmarshal(o.Bytes(), &r); err != nil {
		t.Fatalf("%v\n%s%s", err, o.String(), e.String())
	}
	return r, o.String() + e.String()
}

// why returns the reasons for a place, or those of whole parts that hold a word.
func why(r model.ScanResult, where, word string) string {
	var out []string
	for _, c := range r.Coverage {
		if c.Where == where && strings.Contains(c.Part+": "+c.Detail, word) {
			out = append(out, c.Detail)
		}
	}
	return strings.Join(out, " | ")
}

const twoRoutes = `{"routes": [
	{"method": "GET", "path": "/one/{id}", "who": "login", "example": "/one/7?key=SECRET", "inputs": [{"name": "q", "place": "query", "example": "tea"}]},
	{"method": "GET", "path": "/two", "who": "login", "inputs": [{"name": "a", "place": "query"}, {"name": "b", "place": "query"}]}]}`

func TestLimitsAreNamedOnce(t *testing.T) {
	t.Setenv("SQRT_A_TOKEN", "opaque")
	r, _ := liveRun(t, context.Background(), func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }, twoRoutes, nil)
	n := 0
	for _, c := range r.Coverage {
		if strings.Contains(c.Detail, "B10") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("B10 is named %d times", n)
	}
	for _, class := range []string{"A8", "B8", "B9", "H1", "C5", "source maps", "expired tokens", "after logout", "NoSQL"} {
		if got := why(r, "", "not built yet"); !strings.Contains(got, class) || strings.Contains(got, "|") || len(got) > 250 {
			t.Errorf("no %s in the one line: %s", class, got)
		}
	}
	if why(r, "", "JWT") == "" {
		t.Error("the report does not say that the token tests were left out")
	}
	if got := why(r, "GET /one/{id} (login tests)", ""); !strings.Contains(got, "same answer") {
		t.Errorf("%s", got)
	}
}

func TestEveryFindingCanBeRepeated(t *testing.T) {
	t.Setenv("SQRT_A_COOKIE", "sid=SECRET")
	page := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.git/HEAD":
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case strings.Contains(r.URL.RawQuery, "%27"):
			w.WriteHeader(500)
			fmt.Fprint(w, "Traceback (most recent call last):")
		case strings.HasPrefix(r.URL.Path, "/one/"), r.URL.Path == "/two":
			fmt.Fprint(w, "<html>"+r.URL.Query().Get("q")+r.URL.Query().Get("a")+r.URL.Query().Get("b"))
		default:
			w.WriteHeader(404)
		}
	}
	r, raw := liveRun(t, context.Background(), page, twoRoutes, nil)
	leaks := map[string]int{}
	ids := map[string]string{}
	for _, f := range r.Findings {
		ids[f.ID] = f.Repeat
		if f.ID == "error-leak" {
			leaks[f.Repeat]++
		}
		if f.Repeat == "" {
			t.Errorf("no command for %+v", f)
		}
	}
	if len(leaks) != 2 || leaks[`sqrt test ... --only "GET /one/{id}"`] != 1 || leaks[`sqrt test ... --only "GET /two"`] != 1 {
		t.Errorf("one leak for each route: %v", leaks)
	}
	if ids["missing-headers"] != `sqrt test ... --only "GET /one/{id}"` || !strings.Contains(ids["exposed-git"], "without --only") {
		t.Errorf("%v", ids)
	}
	if strings.Contains(raw, "SECRET") {
		t.Errorf("a secret in the report: %s", raw)
	}
	// The command works as it is written.
	again, _ := liveRun(t, context.Background(), page, twoRoutes, nil, "--only", "GET /one/{id}")
	if len(again.Findings) != 2 {
		t.Errorf("--only found %+v", again.Findings)
	}
}

func TestRepeatCommandIsSafeToPaste(t *testing.T) {
	for only, want := range map[string]string{
		"GET /a/{id}":      `sqrt test ... --only "GET /a/{id}"`,
		"GET /$(x)`y`":     "sqrt test ... --only 'GET /$(x)`y`'",
		`flow it's "x" $y`: `sqrt test ... --only 'flow it'\''s "x" $y'`,
	} {
		if got := repeat(only, false); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	if got := repeat("POST /a", true); got != `sqrt test ... --allow-changes --only "POST /a"` {
		t.Error(got)
	}
}

// Injection into a request that may change data is not built, with or without the option.
func TestInputsOfWritesAreNamed(t *testing.T) {
	const routes = `{"routes": [
		{"method": "GET", "path": "/", "who": "public", "inputs": [{"name": "q", "place": "query"}]},
		{"method": "POST", "path": "/orders", "who": "login", "inputs": [{"name": "item", "place": "json"}, {"name": "note", "place": "form"}]},
		{"method": "PUT", "path": "/bare", "who": "login"}]}`
	for _, args := range [][]string{nil, {"--allow-changes"}} {
		r, _ := liveRun(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" {
				t.Errorf("sent %s %s", r.Method, r.URL.Path)
			}
			fmt.Fprint(w, "ok")
		}, routes, nil, args...)
		for _, in := range []string{"item", "note"} {
			if got := why(r, "POST /orders ("+in+")", ""); !strings.Contains(got, "not built") || !strings.Contains(got, "reads_only") || strings.Contains(got, "or use --allow-changes") {
				t.Errorf("%v: %s: %q", args, in, got)
			}
		}
		if why(r, "PUT /bare", "") == "" {
			t.Errorf("%v: PUT /bare is not named", args)
		}
	}
}

// Nuclei asks for many addresses that are not there, so it comes last.
func TestNucleiRunsLast(t *testing.T) {
	t.Setenv("SQRT_A_USER", "ann")
	t.Setenv("SQRT_A_TOKEN", "t")
	t.Setenv("SQRT_B_USER", "ben")
	var nucleiRan, late atomic.Bool
	shop := &changeShop{role: "user", paid: "no", hook: "none"}
	liveRun(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
		if nucleiRan.Load() {
			late.Store(true)
		}
		shop.ServeHTTP(w, r)
	}, changeMap, func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		nucleiRan.Store(true)
		return nil, nil, nil
	}, "--allow-changes")
	if !nucleiRan.Load() || late.Load() || len(shop.logins) != 6 {
		t.Errorf("Nuclei ran: %v, requests after it: %v, logins %d", nucleiRan.Load(), late.Load(), len(shop.logins))
	}
}

// askAll asks for as many addresses as Nuclei does, and notes what was not judged.
func askAll(before func(i int)) nucleiFunc {
	return func(ctx context.Context, send guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		not := map[string]nuclei.Note{}
		for i := range nuclei.Total() {
			if before != nil {
				before(i)
			}
			r, err := send(ctx, "GET", fmt.Sprint("/known-file-", i), nil, nil, 100)
			if errors.Is(err, guard.ErrStopped) {
				not[fmt.Sprint("check", i)] = nuclei.Note{Reason: "the run was stopped before this"}
			} else if r.Status >= 500 {
				not[fmt.Sprint("check", i)] = nuclei.Note{Reason: "the app gave an error"}
			}
		}
		return nil, not, nil
	}
}

func TestAppWithErrorsForMissingPages(t *testing.T) {
	t.Setenv("SQRT_A_TOKEN", "")
	const routes = `{"routes": [{"method": "GET", "path": "/", "who": "public", "inputs": [{"name": "q", "place": "query"}]}]}`
	app := func(broken *atomic.Bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" || broken.Load() {
				w.WriteHeader(500)
			}
		}
	}
	var broken atomic.Bool
	r, _ := liveRun(t, context.Background(), app(&broken), routes, askAll(nil))
	if r.Incomplete || why(r, "/.env", "status 500") == "" || why(r, "", "the app gave an error") == "" {
		t.Errorf("%+v", r.Coverage)
	}
	for _, c := range r.Coverage {
		if c.Part == "exposed files" && c.Status == model.Completed {
			t.Errorf("nothing was judged, but: %+v", c)
		}
	}
	// The app breaks for real.
	r, _ = liveRun(t, context.Background(), app(&broken), routes, askAll(func(i int) { broken.Store(i > 2) }))
	if !r.Incomplete || why(r, "", "stopped early") == "" || why(r, "", "the run was stopped before this") == "" {
		t.Errorf("a broken app did not stop the run: %+v", r.Coverage)
	}
}

func TestExposedFilesLineIsHonest(t *testing.T) {
	all := map[string]nuclei.Note{}
	for i := range nuclei.Total() {
		all[fmt.Sprint(i)] = nuclei.Note{Reason: "busy"}
	}
	some := map[string]nuclei.Note{"a": {Reason: "busy"}}
	for name, c := range map[string]struct {
		not  map[string]nuclei.Note
		want model.Status
	}{"some": {some, model.Completed}, "none judged": {all, model.Skipped}} {
		r, _ := liveRun(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {}, `{"routes": []}`, func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
			return nil, c.not, nil
		})
		var got model.Status
		for _, x := range r.Coverage {
			if x.Part == "exposed files" {
				got = x.Status
			}
		}
		if got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What a part of the run printed must not reach the report: it may hold paths.
func TestNucleiErrorsAreNotQuoted(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"failed":   {errors.New("open /Users/SECRET/x"), "no usable result"},
		"checksum": {fmt.Errorf("/Users/SECRET: %w", engine.ErrChecksum), "sqrt setup --nuclei"},
		"slow":     {fmt.Errorf("SECRET: %w", context.DeadlineExceeded), "too long"},
		"no seal":  {fmt.Errorf("%w: %w: %w", seal.ErrUnavailable, seal.Reason("the self-test failed"), errors.New("open /Users/SECRET")), "could not be sealed"},
	} {
		_, out := liveRun(t, context.Background(), http.NotFound, `{"routes": []}`, failing(c.err))
		if !strings.Contains(out, c.want) || strings.Contains(out, "SECRET") {
			t.Errorf("%s: no %q in\n%s", name, c.want, out)
		}
		if name == "no seal" && canSeal && !strings.Contains(out, "the self-test failed") {
			t.Errorf("the reason is lost:\n%s", out)
		}
	}
}

// checkEnd checks that each route, input and group is named when a run ends early.
func checkEnd(t *testing.T, r model.ScanResult, reason string) {
	t.Helper()
	if !r.Incomplete {
		t.Error("the run looks complete")
	}
	for _, where := range []string{"GET /one/{id} (q)", "GET /one/{id} (id)", "GET /two (a)", "GET /two (b)", "GET /one/{id} (login tests)", "GET /two (login tests)", "/.env", "/actuator/env", "flow pay"} {
		if got := why(r, where, ""); !strings.Contains(got, reason) {
			t.Errorf("%s: %q", where, got)
		}
	}
	for _, part := range []string{"more exposed files", "browser protection", "A6"} {
		if got := why(r, "", part); !strings.Contains(got, reason) {
			t.Errorf("%s: %q", part, got)
		}
	}
}

func TestEarlyEndNamesEverything(t *testing.T) {
	t.Setenv("SQRT_A_TOKEN", "t")
	routes := strings.TrimSuffix(twoRoutes, "}") + `, "login": {"path": "/login", "format": "json", "fields": {"u": "{user}", "p": "{password}"}},
		"flows": [{"name": "pay", "steps": [{"method": "POST", "path": "/cart"}, {"method": "POST", "path": "/pay"}], "result": {"path": "/state", "text": "paid"}}]}`
	noNuclei := func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		t.Error("Nuclei ran after the end")
		return nil, nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, _ := liveRun(t, ctx, func(w http.ResponseWriter, r *http.Request) { cancel() }, routes, noNuclei, "--allow-changes")
	checkEnd(t, r, "interrupted")
	r, _ = liveRun(t, context.Background(), func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, routes, noNuclei, "--allow-changes")
	checkEnd(t, r, "stopped")
}
