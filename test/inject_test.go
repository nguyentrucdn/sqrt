//go:build apps

package test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/attack"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// startGo builds and starts the Go sample shop, returning its address.
func startGo(t *testing.T, vulnerable string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "shop")
	if out, err := exec.Command("go", "build", "-o", bin, "./testdata/apps/go/main.go").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	address := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "PORT="+port, "VULNERABLE="+vulnerable)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			return address
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the app did not start")
	return ""
}

func hasClass(found []model.Finding, class string) bool {
	for _, f := range found {
		if f.Class == class {
			return true
		}
	}
	return false
}

// TestInjectionOnRealApp proves each injection probe against the running Go sample.
func TestInjectionOnRealApp(t *testing.T) {
	cases := []struct {
		class, path string
		in          access.Input
		value       string
	}{
		{"B1", "/search?q=tea", access.Input{Name: "q", Place: "query"}, "tea"},
		{"B4", "/page?html=hi", access.Input{Name: "html", Place: "query"}, "hi"},
		{"B6", "/file?name=notes.txt", access.Input{Name: "name", Place: "query"}, "notes.txt"},
		{"B12", "/go?next=/home", access.Input{Name: "next", Place: "query"}, "/home"},
		{"B7", "/fetch?url=http://example.invalid/", access.Input{Name: "url", Place: "query"}, ""},
	}
	for _, vulnerable := range []string{"1", "0"} {
		address := startGo(t, vulnerable)
		client, err := guard.Local("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		guard.QuickForTest(client)
		ctx := context.Background()
		listener, err := guard.Listen(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		send := func(ctx context.Context, r attack.Request) attack.Reply {
			start := time.Now()
			reply, err := client.Send(ctx, r.Method, r.Path, r.Headers, r.Body, 5<<20)
			return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Took: time.Since(start), Err: err}
		}
		for _, c := range cases {
			t.Run(c.class+" vulnerable="+vulnerable, func(t *testing.T) {
				base := attack.Request{Method: "GET", Path: c.path, Headers: map[string]string{}}
				found, _ := attack.Run(ctx, send, attack.Spot{Base: base, In: c.in, Value: c.value}, listener)
				got := hasClass(found, c.class)
				if want := vulnerable == "1"; got != want {
					t.Errorf("%s vulnerable=%s: found=%v, want %v (%+v)", c.class, vulnerable, got, want, found)
				}
			})
		}
	}
}

func validJWT() string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + e([]byte(`{"user":"ann"}`)) + ".good"
}

// TestSessionTestsOnRealApp proves the login, token and CORS checks against the Go sample.
func TestSessionTestsOnRealApp(t *testing.T) {
	cases := []struct {
		class string
		route access.Route
	}{
		{"A7", access.Route{Method: "GET", Path: "/account", Who: access.Login}},
		{"A4", access.Route{Method: "GET", Path: "/profile", Who: access.Login}},
		{"C2", access.Route{Method: "GET", Path: "/data", Who: access.Login}},
	}
	for _, vulnerable := range []string{"1", "0"} {
		address := startGo(t, vulnerable)
		client, err := guard.Local("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		guard.QuickForTest(client)
		ctx := context.Background()
		send := func(ctx context.Context, r attack.Request) attack.Reply {
			reply, err := client.Send(ctx, r.Method, r.Path, r.Headers, r.Body, 5<<20)
			return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Err: err}
		}
		auth := attack.Auth{Headers: map[string]string{"Authorization": "Bearer " + validJWT()}}
		for _, c := range cases {
			t.Run(c.class+" vulnerable="+vulnerable, func(t *testing.T) {
				found, _ := attack.RunAuth(ctx, send, auth, []access.Route{c.route})
				if got := hasClass(found, c.class); got != (vulnerable == "1") {
					t.Errorf("%s vulnerable=%s: found=%v (%+v)", c.class, vulnerable, got, found)
				}
			})
		}
	}
}

// TestExposureOnRealApp proves the exposed-file checks against the Go sample.
func TestExposureOnRealApp(t *testing.T) {
	for _, vulnerable := range []string{"1", "0"} {
		address := startGo(t, vulnerable)
		client, err := guard.Local("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		guard.QuickForTest(client)
		ctx := context.Background()
		send := func(ctx context.Context, r attack.Request) attack.Reply {
			reply, err := client.Send(ctx, r.Method, r.Path, r.Headers, r.Body, 5<<20)
			return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Err: err}
		}
		found, _ := attack.RunExposure(ctx, send)
		git, debug := hasClass(found, "C3"), hasClass(found, "C1")
		if want := vulnerable == "1"; git != want || debug != want {
			t.Errorf("vulnerable=%s: git=%v debug=%v (%+v)", vulnerable, git, debug, found)
		}
	}
}

// TestChangeTestsOnRealApp proves the change tests against the running Go sample. These
// send requests that can alter data, so they run only here, never in a default scan.
func TestChangeTestsOnRealApp(t *testing.T) {
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	login := &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"user": "{user}", "password": "{password}"}}
	for _, vulnerable := range []string{"1", "0"} {
		address := startGo(t, vulnerable)
		client, err := guard.Local("http://" + address)
		if err != nil {
			t.Fatal(err)
		}
		guard.QuickForTest(client)
		ctx := context.Background()
		send := func(ctx context.Context, r attack.Request) attack.Reply {
			reply, err := client.Send(ctx, r.Method, r.Path, r.Headers, r.Body, 5<<20)
			return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Err: err}
		}
		ch := attack.Changes{
			AuthA: map[string]string{"Authorization": "Bearer " + validJWT()},
			Login: login, UserA: "ann", UserB: "ben",
			Routes: []access.Route{
				{Method: "POST", Path: "/settings/update", Body: raw(`{"name":"Ann"}`), Result: &access.Check{Path: "/settings", Field: "role"}},
				{Method: "POST", Path: "/webhook/pay", Webhook: &access.Webhook{Path: "/webhook/pay", Body: raw(`{"amount":1}`), SignatureHeader: "X-Signature"}, Result: &access.Check{Path: "/webhook/status", Field: "status", Becomes: raw(`"received"`)}},
			},
			Flows: []access.Flow{{Name: "checkout", Steps: []access.Step{
				{Method: "POST", Path: "/cart/add", Body: raw(`{"item":"1"}`)},
				{Method: "POST", Path: "/checkout/pay"}},
				Result: access.Check{Path: "/checkout/status", Field: "status", Becomes: raw(`"paid"`)}}},
		}
		found, not, tested := attack.RunChanges(ctx, send, ch)
		if tested != 4 {
			t.Errorf("vulnerable=%s: %d of 4 tests reached a verdict: %v", vulnerable, tested, not)
		}
		want := vulnerable == "1"
		for _, class := range []string{"A5", "A10", "H3", "A6"} {
			if got := hasClass(found, class); got != want {
				t.Errorf("%s vulnerable=%s: found=%v, want %v (%+v)", class, vulnerable, got, want, found)
			}
		}
		// Without a reset, the vulnerable app already holds the changes.
		if want {
			again, not, _ := attack.RunChanges(ctx, send, ch)
			for class, at := range map[string]string{"A5": "POST /settings/update", "A10": "flow checkout", "H3": "POST /webhook/pay"} {
				if hasClass(again, class) || not[at] == "" {
					t.Errorf("%s: a second run must be NOT TESTED: %+v %v", class, again, not)
				}
			}
		}
	}
}
