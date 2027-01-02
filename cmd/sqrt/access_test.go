package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAccessCommand(t *testing.T) {
	owner := map[string]string{"1": "ann", "2": "ben"}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/bills"), "/")
		switch {
		case user == "":
			w.WriteHeader(401)
		case id == "":
			for i, o := range owner {
				if o == user {
					fmt.Fprintf(w, `[{"id": %s}]`, i)
				}
			}
		case owner[id] == "":
			w.WriteHeader(404)
		default:
			fmt.Fprintf(w, `{"id": %s, "total": "%s0 euro", "for": %q}`, id, id, owner[id])
		}
	}))
	defer s.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("const app = require('express')()\napp.get('/bills', requireLogin, list)\napp.get('/bills/:id', requireLogin, show)\n"), 0o644)
	t.Setenv("SQRT_A_TOKEN", "ann")
	t.Setenv("SQRT_B_TOKEN", "")

	if code, _, e := aiApp(t, "", "", false, "access", dir); code != 0 || !strings.Contains(e, "Found 2 routes") {
		t.Fatalf("%d %s", code, e)
	}
	file := filepath.Join(dir, "sqrt-access.json")
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), `"list": "/bills"`) {
		t.Fatalf("%s %v", b, err)
	}
	if code, out, _ := aiApp(t, "", "", false, "access", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1"); code != 2 || !strings.Contains(out, "two ordinary test users") || !strings.Contains(out, "INCOMPLETE") {
		t.Errorf("%d %s", code, out)
	}
	t.Setenv("SQRT_B_TOKEN", "ben")
	code, out, e := aiApp(t, "", "", false, "access", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1")
	if code != 1 || !strings.Contains(out, "One user can open another user's data") || !strings.Contains(out, "LIKELY") || !strings.Contains(out, "app.js:3") || strings.Contains(out, "runtime behaviour") {
		t.Errorf("%d %s", code, out)
	}
	if !strings.Contains(e, "B      GET /bills/1: 200") || strings.Contains(e+out, "ben") {
		t.Errorf("the log shows requests, never tokens: %s", e)
	}
	os.WriteFile(file, []byte(strings.Replace(string(b), `"confirmed": false`, `"confirmed": true`, 1)), 0o644)
	if _, out, _ = aiApp(t, "", "", false, "access", dir, "--url", s.URL, "--confirm-test-server", "127.0.0.1"); !strings.Contains(out, "HIGH · CONFIRMED") {
		t.Errorf("%s", out)
	}
	if code, _, e := aiApp(t, "", "", false, "access", dir, "--url", "localhost:1"); code != 2 || !strings.Contains(e, "must look like") {
		t.Errorf("%d %s", code, e)
	}
}
