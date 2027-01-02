//go:build engine && darwin

package nuclei

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// program finds the pinned Nuclei. With SQRT_TEST_ENGINES set to a folder, it is
// downloaded there if needed. Otherwise it must already be where sqrt keeps engines.
func program(t *testing.T) string {
	t.Helper()
	pin, err := engine.Nuclei(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	m := engine.Manager{Dir: os.Getenv("SQRT_TEST_ENGINES"), Guard: guard.New()}
	if m.Dir != "" {
		if err := m.Install(context.Background(), pin); err != nil {
			t.Fatal(err)
		}
	} else {
		cache, err := os.UserCacheDir()
		if err != nil {
			t.Fatal(err)
		}
		m.Dir = filepath.Join(cache, "sqrt", "engines")
	}
	p, err := m.Program(pin)
	if err != nil {
		t.Fatalf("%v; or set SQRT_TEST_ENGINES to a folder", err)
	}
	return p
}

const springMappings = `{"contexts":{"app":{"mappings":{"details":{"method":"GET","produces":[]}}}}}`

// Real Nuclei, sealed, through the filter and the real sender.
func TestRealNuclei(t *testing.T) {
	bin := program(t)
	vulnerable := map[string]string{
		"/.hg/hgrc":            "[paths]\ndefault = ssh://hg@example.com/SECRET\n",
		"/config/database.yml": "production:\n  adapter: pg\n  database: x\n  password: <%= ENV[\"DB_PASSWORD\"] %>\n",
		"/actuator/mappings":   springMappings,
	}
	everything := vulnerable["/.hg/hgrc"] + vulnerable["/config/database.yml"] + springMappings
	for name, c := range map[string]struct {
		pages          map[string]string
		found, doubts  int
		status, madeUp int // for every page, or for every made-up address; 0 is the usual answer
	}{
		"vulnerable":            {vulnerable, 3, 0, 0, 0},
		"fixed":                 {nil, 0, 0, 0, 0},
		"answers every address": {map[string]string{"*": everything}, 0, 3, 0, 0},
		"too busy":              {vulnerable, 0, 30, 429, 0},
		"broken":                {vulnerable, 0, 30, 503, 0},
		"needs a login":         {vulnerable, 0, 30, 401, 0},
		"redirects to a login":  {vulnerable, 0, 30, 302, 0},
		"behind a firewall":     {vulnerable, 0, 30, 403, 0},
		"busy when compared":    {vulnerable, 0, 3, 0, 429},
		"everything, then busy": {map[string]string{"*": everything}, 0, 3, 0, 429},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			asked := map[string]int{}
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked[r.Method+" "+r.URL.Path]++
				mu.Unlock()
				if r.UserAgent() != "sqrt-scanner" || r.Header.Get("Cookie") != "" {
					t.Errorf("headers %v", r.Header)
				}
				http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
				status := c.status
				if strings.HasPrefix(r.URL.Path, "/sqrt-") {
					status = c.madeUp
				}
				if status == http.StatusFound {
					http.Redirect(w, r, "/login", status)
					return
				}
				if status != 0 {
					w.WriteHeader(status)
					return
				}
				body, ok := c.pages[r.URL.Path]
				if !ok {
					body = c.pages["*"]
				}
				if body == "" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(body))
			}))
			defer app.Close()
			client, err := guard.Local(app.URL)
			if err != nil {
				t.Fatal(err)
			}
			found, notTested, err := Run(context.Background(), bin, guard.QuickForTest(client).Send)
			if err != nil {
				t.Fatal(err)
			}
			if len(found) != c.found || len(notTested) != c.doubts {
				t.Errorf("found %+v, not tested %v", found, notTested)
			}
			for _, f := range found {
				if f.Confidence != model.Likely || c.pages[strings.TrimPrefix(f.Location.File, "GET ")] == "" || strings.Contains(f.Evidence, "SECRET") || f.Severity == model.High {
					t.Errorf("%+v", f)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if asked["GET /login"] > 0 || len(asked) < 30 && c.status < 429 { // the sender stops early at 429 and 5xx
				t.Errorf("asked %v", asked)
			}
			for what, n := range asked {
				if n != 1 || !strings.HasPrefix(what, "GET /") {
					t.Errorf("%s: %d times", what, n)
				}
			}
			t.Logf("%d requests, %d findings, %d not judged", len(asked), len(found), len(notTested))
		})
	}
}
