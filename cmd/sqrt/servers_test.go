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
	"regexp"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/guard"
	"sqrt/internal/source"
)

// bills is an app in which every user can open every bill.
func bills(w http.ResponseWriter, r *http.Request) {
	user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	id := map[string]string{"ann": "1", "ben": "2"}[user]
	switch {
	case user == "":
		w.WriteHeader(401)
	case r.URL.Path == "/bills":
		fmt.Fprintf(w, `[{"id": %s}]`, id)
	case r.URL.Path == "/bills/1" || r.URL.Path == "/bills/2":
		fmt.Fprintf(w, `{"id": %s, "total": "%s0 euro"}`, r.URL.Path[7:], r.URL.Path[7:])
	default:
		w.WriteHeader(404)
	}
}

func TestAccessOnServer(t *testing.T) {
	var mu sync.Mutex
	files := map[string]string{}
	var asked []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.URL.Path)
		if f, ok := files[r.URL.Path]; ok {
			fmt.Fprintln(w, f)
			return
		}
		bills(w, r)
	}))
	defer s.Close()
	address := strings.Replace(s.URL, "127.0.0.1", "example.com", 1)
	dir, settings := t.TempDir(), filepath.Join(t.TempDir(), "sqrt", "servers.json")
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"confirmed": true, "routes": [{"method": "GET", "path": "/bills/{id}", "who": "owner", "list": "/bills"}]}`), 0o644)
	t.Setenv("SQRT_A_TOKEN", "ann")
	t.Setenv("SQRT_B_TOKEN", "ben")
	run := func(stdin string, talks bool, args ...string) (int, string, string, int) {
		asked = nil
		var o, e bytes.Buffer
		a := app{sources: source.Default(), servers: settings, stdin: strings.NewReader(stdin), talks: talks,
			server: guard.ServerForTest(map[string]string{"example.com": "127.0.0.1"}, s.Certificate())}
		code := a.run(context.Background(), append([]string{"access", dir, "--url", address}, args...), &o, &e)
		return code, o.String(), e.String(), len(asked)
	}

	code, _, e, n := run("example.com\n", true)
	m := regexp.MustCompile(`(?m)^  address:  https://example\.com:\d+(/\.well-known/sqrt-\w+\.txt)\n  content:  (sqrt-proof \w+)$`).FindStringSubmatch(e)
	if code != 2 || n != 0 || m == nil {
		t.Fatalf("first run: %d, %d requests, %s", code, n, e)
	}
	if st, err := os.Stat(settings); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", st, err)
	}
	if code, _, e, n = run("example.com\n", true); code != 2 || n != 1 || !strings.Contains(e, m[2]) || !strings.Contains(e, "status 401") {
		t.Errorf("file missing: %d, %d requests, %s", code, n, e)
	}
	files[m[1]] = m[2]
	// Only the proof is asked for until the user has answered.
	for name, c := range map[string]struct {
		stdin string
		talks bool
		args  []string
	}{
		"yes is not the name": {"yes\n", true, nil},
		"nobody to ask":       {"", false, nil},
		"another name":        {"", false, []string{"--confirm-test-server", "other.com"}},
		"no to changes":       {"example.com\nno\n", true, []string{"--allow-writes"}},
	} {
		code, out, e, _ := run(c.stdin, c.talks, c.args...)
		for _, p := range asked {
			if !strings.HasPrefix(p, "/.well-known/") {
				t.Errorf("%s: asked for %s", name, p)
			}
		}
		if code != 2 || out != "" {
			t.Errorf("%s: %d %s %s", name, code, out, e)
		}
	}
	for _, c := range [][]string{{"example.com\n"}, {"Example.com\nyes\n", "--allow-writes"}, {"", "--confirm-test-server", "example.com"}} {
		code, out, e, _ := run(c[0], c[0] != "", c[1:]...)
		if code != 1 || !strings.Contains(out, "HIGH · CONFIRMED") || !strings.Contains(e, "B      GET /bills/1: 200") || strings.Contains(out+e, "ann") {
			t.Errorf("%q: %d %s %s", c, code, out, e)
		}
	}
	// A proof belongs to one address.
	address = strings.Replace(address, "https:", "http:", 1)
	if code, _, e, n = run("example.com\n", true); code != 2 || n != 0 || strings.Contains(e, m[2]) {
		t.Errorf("another scheme: %d %d %s", code, n, e)
	}
	var set serverSettings
	b, _ := os.ReadFile(settings)
	if json.Unmarshal(b, &set) != nil || len(set.Proofs) != 2 {
		t.Errorf("%s", b)
	}
}

func TestAccessAsksOnceAboutThisComputer(t *testing.T) {
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n++; bills(w, r) }))
	defer s.Close()
	dir, settings := t.TempDir(), filepath.Join(t.TempDir(), "servers.json")
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": [{"method": "GET", "path": "/bills/{id}", "who": "owner", "list": "/bills"}]}`), 0o644)
	t.Setenv("SQRT_A_TOKEN", "ann")
	t.Setenv("SQRT_B_TOKEN", "ben")
	run := func(stdin string, talks bool, args ...string) (int, string) {
		var o, e bytes.Buffer
		a := app{sources: source.Default(), servers: settings, stdin: strings.NewReader(stdin), talks: talks}
		return a.run(context.Background(), append([]string{"access", dir, "--url", s.URL}, args...), &o, &e), e.String()
	}
	if code, _ := run("no\n", true); code != 2 || n != 0 {
		t.Errorf("no means no: %d, %d requests", code, n)
	}
	if code, e := run("", false); code != 2 || n != 0 || !strings.Contains(e, "--confirm-test-server 127.0.0.1") {
		t.Errorf("nobody to ask: %d %s", code, e)
	}
	if code, e := run("yes\n", true); code != 1 || !strings.Contains(e, "ONLY test data") {
		t.Errorf("%d %s", code, e)
	}
	if code, e := run("", true); code != 1 || strings.Contains(e, "ONLY test data") {
		t.Errorf("asked again: %d %s", code, e)
	}
	n = 0
	if code, _ := run("no\n", true, "--allow-writes"); code != 2 || n != 0 {
		t.Errorf("changes need a yes each time: %d, %d requests", code, n)
	}
}

func TestPlainConnectionWarning(t *testing.T) {
	files := map[string]string{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := files[r.URL.Path]; ok {
			fmt.Fprint(w, f)
			return
		}
		bills(w, r)
	}))
	defer s.Close()
	address := strings.Replace(s.URL, "127.0.0.1", "staging.test", 1)
	dir, settings := t.TempDir(), filepath.Join(t.TempDir(), "servers.json")
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(`{"routes": []}`), 0o644)
	p := guard.NewProof()
	files[p.Path()] = p.Content()
	b, _ := json.Marshal(serverSettings{Proofs: map[string]guard.Proof{address: p}})
	os.WriteFile(settings, b, 0o600)
	var o, e bytes.Buffer
	a := app{sources: source.Default(), servers: settings, server: guard.ServerForTest(map[string]string{"staging.test": "127.0.0.1"}, nil)}
	a.run(context.Background(), []string{"access", dir, "--url", address, "--confirm-test-server", "staging.test"}, &o, &e)
	if !strings.Contains(e.String(), "others on the same network can read the test passwords") {
		t.Errorf("%s", e.String())
	}
}
