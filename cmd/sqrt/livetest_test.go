package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sqrt/internal/source"
)

// shopWithSQLi answers a search where the query is put straight into a "query".
func shopWithSQLi(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	switch {
	case strings.Contains(q, "1'='1") || strings.Contains(q, "1=1"):
		fmt.Fprint(w, strings.Repeat("<li>result</li>", 50))
	case strings.Contains(q, "1'='2") || strings.Contains(q, "1=2"):
		fmt.Fprint(w, "<p>no results</p>")
	default:
		fmt.Fprint(w, "<li>result</li>")
	}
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
