package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/source"
)

// shopWithSQLi answers a search where the query is put straight into a "query".
func shopWithSQLi(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	// AND semantics: an always-false condition removes the normal result.
	if strings.Contains(q, "1'='2") || strings.Contains(q, "1=2") {
		fmt.Fprint(w, "none")
		return
	}
	fmt.Fprint(w, strings.Repeat("<li>a matching product row</li>", 3))
}

func runTest(t *testing.T, dir string, stdin string, talks bool, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	a := app{sources: source.Default(), servers: filepath.Join(t.TempDir(), "servers.json"), stdin: strings.NewReader(stdin), talks: talks}
	code := a.run(context.Background(), append([]string{"test"}, args...), &o, &e)
	return code, o.String(), e.String()
}

func TestTestCommandFindsSQLi(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(shopWithSQLi))
	defer s.Close()
	dir := t.TempDir()

	// With no map, the first run builds it and stops.
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("const app = require('express')()\napp.get('/search', handler)\n"), 0o644)
	code, _, e := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	if code != 0 || !strings.Contains(e, "run the test again") {
		t.Fatalf("build step: %d %s", code, e)
	}

	// Write a map with the search route and its query input.
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [{"method": "GET", "path": "/search", "who": "public", "inputs": [{"name": "q", "place": "query", "example": "tea"}]}]}`), 0o644)
	code, out, e := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	if code != 1 || !strings.Contains(out, "HIGH") || !strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "database") {
		t.Fatalf("expected a confirmed SQL finding: %d\n%s\n%s", code, out, e)
	}
	if !strings.Contains(e, "/search: 200") {
		t.Errorf("no request log: %s", e)
	}
}

func TestTestCommandSkipsWritingRoutes(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(shopWithSQLi))
	defer s.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [{"method": "POST", "path": "/orders", "who": "login", "inputs": [{"name": "q", "place": "query"}]}]}`), 0o644)
	code, out, _ := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	if !strings.Contains(out, "may change data") || strings.Contains(out, "CONFIRMED") {
		t.Errorf("a POST route must not be attacked by default: %d\n%s", code, out)
	}
}

func TestTestCommandNeedsApp(t *testing.T) {
	if code, _, e := runTest(t, "", "", false, "--url", "http://localhost:3000"); code != 2 || !strings.Contains(e, "--app") {
		t.Errorf("%d %s", code, e)
	}
}

// Opening some addresses changes something. The design says they are never opened.
func TestTestCommandLeavesActionsAlone(t *testing.T) {
	var mu sync.Mutex
	opened := map[string]int{}
	cookies := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		opened[r.URL.Path]++
		if r.URL.Path == "/list" && strings.Contains(r.Header.Get("Cookie"), "theme=") && strings.Contains(r.Header.Get("Cookie"), "sid=ann") {
			cookies++
		}
		if r.Header.Get("Cookie") == "" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, strings.Repeat("private page ", 20))
	}))
	defer s.Close()
	t.Setenv("SQRT_A_COOKIE", "sid=ann")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [
		{"method": "GET", "path": "/logout", "who": "login", "inputs": [{"name": "next", "place": "query"}]},
		{"method": "GET", "path": "/account/delete/{id}", "who": "owner", "example": "/account/delete/7"},
		{"method": "GET", "path": "/do/{what}", "who": "login", "example": "/do/cancel"},
		{"method": "GET", "path": "/list", "who": "login", "inputs": [{"name": "theme", "place": "cookie", "example": "dark"}]},
		{"method": "GET", "path": "/other", "who": "login", "inputs": [{"name": "q", "place": "query"}]}]}`), 0o644)
	_, out, _ := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	for p, n := range opened {
		if strings.Contains(p, "logout") || strings.Contains(p, "delete") || strings.Contains(p, "cancel") {
			t.Errorf("%s was opened %d times", p, n)
		}
	}
	if !strings.Contains(out, "opening it changes something:\n    GET /logout, GET /account/delete/{id}, GET /do/{what}\n") {
		t.Errorf("skipped routes must be named: %s", out)
	}
	if cookies == 0 {
		t.Error("testing a cookie lost the login cookie")
	}
	clear(opened)
	runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1", "--only", "GET /other")
	if opened["/list"] != 0 || opened["/.env"] != 0 || opened["/other"] == 0 {
		t.Errorf("--only opened %v", opened)
	}
}

// A shop whose update copies any field sent, so an added role takes effect.
func shopWithMassAssignment() (http.HandlerFunc, func()) {
	var mu sync.Mutex
	role := "user"
	reset := func() { mu.Lock(); role = "user"; mu.Unlock() }
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/profile":
			fmt.Fprintf(w, `{"name":"Ann","role":%q}`, role)
		case r.URL.Path == "/profile/update" && r.Method == "POST":
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			if v, ok := m["role"].(string); ok {
				role = v
			}
			fmt.Fprint(w, `{"ok":true}`)
		default:
			w.WriteHeader(404)
		}
	}, reset
}

func TestTestCommandChangeTests(t *testing.T) {
	handler, reset := shopWithMassAssignment()
	s := httptest.NewServer(handler)
	defer s.Close()
	t.Setenv("SQRT_A_TOKEN", "ann")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [{"method": "POST", "path": "/profile/update", "who": "login", "body": {"name": "Ann"}, "result": {"path": "/profile", "field": "role"}}]}`), 0o644)

	// A default run never sends the change request; the class is listed not tested.
	reset()
	_, out, _ := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	if strings.Contains(out, "CONFIRMED") {
		t.Errorf("a default run must not confirm a change: %s", out)
	}
	if !strings.Contains(out, "allow-changes") {
		t.Errorf("the change tests should be listed as not tested: %s", out)
	}

	// With --allow-changes the mass-assignment flaw is proven.
	reset()
	code, out, e := runTest(t, dir, "", false, "--app", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1", "--allow-changes")
	if code != 1 || !strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "fields it should not") {
		t.Fatalf("expected a confirmed mass-assignment finding: %d\n%s\n%s", code, out, e)
	}
}
