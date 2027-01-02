package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/attack"
	"sqrt/internal/guard"
	"sqrt/internal/source"
)

func init() { attack.QuickForTest() } // the shops do not follow the clock

// changeShop has every flaw that the change tests look for, and writes down what it gets.
type changeShop struct {
	mu     sync.Mutex
	got    []string // METHOD /path
	logins []string // bodies
	role   string
	paid   string
	hook   string
	after  func(w http.ResponseWriter, call string) // called before each answer, if set
}

func (s *changeShop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, r.Method+" "+r.URL.Path)
	body, _ := io.ReadAll(r.Body)
	if s.after != nil {
		s.after(w, r.Method+" "+r.URL.Path)
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /state":
		fmt.Fprintf(w, `{"role":%q,"paid":%q,"hook":%q}`, s.role, s.paid, s.hook)
	case "POST /profile/update":
		var m map[string]any
		json.Unmarshal(body, &m)
		if v, ok := m["role"].(string); ok {
			s.role = v
		}
	case "POST /pay":
		s.paid = "yes"
	case "POST /hook":
		s.hook = "seen"
	case "POST /login":
		s.logins = append(s.logins, string(body))
		w.WriteHeader(401)
		fmt.Fprint(w, "wrong password")
	default:
		w.WriteHeader(404)
	}
}

const changeMap = `{
	"login": {"path": "/login", "format": "json", "fields": {"user": "{user}", "password": "{password}"}},
	"routes": [
		{"method": "POST", "path": "/profile/update?key=private", "who": "login", "body": {"name": "Ann"}, "result": {"path": "/state?key=private", "field": "role"}},
		{"method": "POST", "path": "/hook", "who": "public", "webhook": {"path": "/hook"}, "result": {"path": "/state", "field": "hook", "becomes": "seen"}},
		{"method": "DELETE", "path": "/orders", "who": "login", "reads_only": true, "inputs": [{"name": "q", "place": "query"}], "result": {"path": "/state", "field": "role"}}],
	"flows": [{"name": "checkout", "steps": [{"method": "POST", "path": "/cart"}, {"method": "POST", "path": "/pay"}], "result": {"path": "/state", "field": "paid", "becomes": "yes"}}]}`

// runShop runs sqrt test on a new shop. known says that the user answered the question
// about test data in an earlier run.
func runShop(t *testing.T, known bool, stdin string, talks bool, args ...string) (*changeShop, int, string, string) {
	t.Helper()
	shop := &changeShop{role: "user", paid: "no", hook: "none"}
	code, out, e := runOn(t, context.Background(), shop, changeMap, known, stdin, talks, args...)
	return shop, code, out, e
}

// runOn runs sqrt test on a shop that may have been tested before.
func runOn(t *testing.T, ctx context.Context, shop *changeShop, routes string, known bool, stdin string, talks bool, args ...string) (int, string, string) {
	t.Helper()
	s := httptest.NewServer(shop)
	defer s.Close()
	t.Setenv("SQRT_A_TOKEN", "ann-token")
	t.Setenv("SQRT_A_USER", "ann")
	t.Setenv("SQRT_B_USER", "ben")
	dir, settings := t.TempDir(), filepath.Join(t.TempDir(), "servers.json")
	os.WriteFile(filepath.Join(dir, "sqrt-access.json"), []byte(routes), 0o644)
	if known {
		b, _ := json.Marshal(serverSettings{TestData: []string{s.URL}})
		os.WriteFile(settings, b, 0o600)
	}
	var o, e bytes.Buffer
	a := app{sources: source.Default(), servers: settings, stdin: strings.NewReader(stdin), talks: talks}
	code := a.run(ctx, append([]string{"test", "--app", dir, "--url", s.URL}, args...), &o, &e)
	shop.mu.Lock()
	defer shop.mu.Unlock()
	return code, o.String(), e.String()
}

// Nothing may be sent before the second yes, and nobody can give it without a terminal.
func TestChangesNeedASecondYes(t *testing.T) {
	for name, c := range map[string]struct {
		known bool
		stdin string
		talks bool
	}{
		"no to changes":            {false, "yes\nno\n", true},
		"no to changes, known app": {true, "no\n", true},
		"no answer, known app":     {true, "", true},
		"no terminal":              {false, "yes\nyes\n", false},
		"no terminal, known app":   {true, "yes\n", false},
		"only the first was a yes": {false, "yes\n", true},
	} {
		shop, code, out, e := runShop(t, c.known, c.stdin, c.talks, "--allow-changes")
		if code != 2 || out != "" || len(shop.got) != 0 {
			t.Errorf("%s: code %d, the app received %v\n%s%s", name, code, shop.got, out, e)
		}
	}
	shop, code, _, e := runShop(t, true, "yes\n", true, "--allow-changes", "--only", "POST /hook")
	if code != 1 || !slices.Contains(shop.got, "POST /hook") {
		t.Errorf("a yes must be enough: %d %v %s", code, shop.got, e)
	}
	for _, want := range []string{"stay", "user A may gain extra rights", "forged webhooks", "user B may be locked out", "last step of each flow", "really sent", "a payment", "sent twice"} {
		if !strings.Contains(e, want) {
			t.Errorf("the question does not say %q: %s", want, e)
		}
	}
}

func TestChangeRun(t *testing.T) {
	shop, code, out, e := runShop(t, false, "", false, "--allow-changes", "--confirm-test-server", "127.0.0.1")
	if code != 1 || strings.Contains(out, "INCOMPLETE") {
		t.Errorf("only change tests is a whole run: %d\n%s\n%s", code, out, e)
	}
	for _, want := range []string{"fields it should not", "step can be skipped", "without a valid signature", "not rate-limited",
		"DELETE /orders: nothing is ever deleted", "4 change tests", "changes stay", "last step of the flow checkout was sent", "user A may have extra rights", "forged webhooks", "user B may be locked out"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report does not say %q", want)
		}
	}
	for _, bad := range []string{"may change data", "opening it changes something", "private", "ann-token", "sqrt-wrong-password"} {
		if strings.Contains(out+e, bad) {
			t.Errorf("the output has %q", bad)
		}
	}
	if t.Failed() {
		t.Logf("%s\n%s", out, e)
	}
	// What the app received, whatever the report says.
	if len(shop.logins) != 6 {
		t.Errorf("%d wrong passwords were sent, not 6", len(shop.logins))
	}
	for _, l := range shop.logins {
		if !strings.Contains(l, `"ben"`) || strings.Contains(l, `"ann"`) {
			t.Errorf("a wrong password for another account: %s", l)
		}
	}
	for i, g := range shop.got {
		if strings.HasPrefix(g, "DELETE") {
			t.Errorf("the app received %s", g)
		}
		if g == "POST /login" && slices.ContainsFunc(shop.got[i:], func(s string) bool { return s != g }) {
			t.Errorf("the attempt-limit test was not last: %v", shop.got)
		}
	}
}

func TestOnlyWithChanges(t *testing.T) {
	confirm := []string{"--confirm-test-server", "127.0.0.1", "--only"}
	shop, code, out, _ := runShop(t, false, "", false, append(confirm, "POST /profile/update", "--allow-changes")...)
	if code != 1 || !strings.Contains(out, "fields it should not") || strings.Contains(out, "INCOMPLETE") || strings.Contains(out, "not tested") {
		t.Errorf("%d %s", code, out)
	}
	// The closing note names only what this run sent.
	if !strings.Contains(out, "user A may have extra rights") || strings.Contains(out, "forged webhooks") || strings.Contains(out, "locked out") || strings.Contains(out, "flow checkout") {
		t.Errorf("the closing note is about other requests: %s", out)
	}
	for _, g := range shop.got {
		if strings.HasPrefix(g, "POST") && g != "POST /profile/update" {
			t.Errorf("--only sent %s", g)
		}
	}
	shop, code, out, _ = runShop(t, false, "", false, append(confirm, "flow checkout")...)
	if code != 2 || len(shop.got) != 0 || !strings.Contains(out, "--allow-changes") {
		t.Errorf("without --allow-changes: %d %v %s", code, shop.got, out)
	}
}

var noLogin = strings.Replace(changeMap, `"login": {"path": "/login", "format": "json", "fields": {"user": "{user}", "password": "{password}"}},`, "", 1)

var allChanges = []string{"--allow-changes", "--confirm-test-server", "127.0.0.1"}

// The first run leaves its changes in the shop, so the second one cannot see any.
func TestSecondRunWithoutAReset(t *testing.T) {
	// With and without the expected value.
	for _, routes := range []string{noLogin, strings.NewReplacer(`, "becomes": "seen"`, "", `, "becomes": "yes"`, "").Replace(noLogin)} {
		shop := &changeShop{role: "user", paid: "no", hook: "none"}
		if code, out, e := runOn(t, context.Background(), shop, routes, false, "", false, allChanges...); code != 1 || strings.Contains(out, "INCOMPLETE") || !strings.Contains(out, "3 change tests") {
			t.Fatalf("the first run: %d\n%s\n%s", code, out, e)
		}
		code, out, _ := runOn(t, context.Background(), shop, routes, false, "", false, allChanges...)
		if code != 2 || !strings.Contains(out, "INCOMPLETE") || strings.Count(strings.ToLower(out), "reset the test data") < 3 {
			t.Errorf("the second run looks clean or complete: %d\n%s", code, out)
		}
	}
	// If another test reached a verdict, the run is whole, but still names the rest.
	shop := &changeShop{role: "admin", paid: "yes", hook: "seen"}
	_, out, _ := runOn(t, context.Background(), shop, changeMap, false, "", false, allChanges...)
	if strings.Contains(out, "INCOMPLETE") || !strings.Contains(out, "not rate-limited") || !strings.Contains(out, "1 change test") || strings.Count(strings.ToLower(out), "reset the test data") < 3 {
		t.Errorf("a second run with the attempt limit: %s", out)
	}
}

// unfinished checks a run that ended while the flow was tested.
func unfinished(t *testing.T, shop *changeShop, code int, out, why string) {
	t.Helper()
	if code != 2 || !strings.Contains(out, "INCOMPLETE") || !strings.Contains(out, why) || !strings.Contains(out, "0 change tests") {
		t.Errorf("code %d, want %q:\n%s", code, why, out)
	}
	notTested := ""
	for line := range strings.Lines(out) { // places with the same reason share a line
		if strings.HasPrefix(line, "! not tested: ") || strings.HasPrefix(line, "    ") {
			notTested += line
		}
	}
	for _, at := range []string{"flow checkout", "POST /profile/update", "POST /hook", "A6: "} {
		if !strings.Contains(notTested, at) {
			t.Errorf("the report does not say that %s was not tested:\n%s", at, out)
		}
	}
	// Only the payment was sent, so the closing note is about nothing else.
	if !strings.Contains(out, "last step of the flow checkout was sent") || strings.Contains(out, "extra rights") || strings.Contains(out, "forged webhooks") || strings.Contains(out, "locked out") {
		t.Errorf("the closing note:\n%s", out)
	}
	for _, g := range shop.got {
		if strings.HasPrefix(g, "POST") && g != "POST /pay" {
			t.Errorf("the app received %s after the end", g)
		}
	}
}

func TestInterruptedChangeRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shop := &changeShop{role: "user", paid: "no", hook: "none"}
	shop.after = func(_ http.ResponseWriter, call string) {
		if call == "POST /pay" {
			cancel()
		}
	}
	code, out, _ := runOn(t, ctx, shop, changeMap, false, "", false, allChanges...)
	unfinished(t, shop, code, out, "interrupted")
}

// The sender stops when the app no longer answers.
func TestStoppedChangeRun(t *testing.T) {
	shop, down := &changeShop{role: "user", paid: "no", hook: "none"}, false
	shop.after = func(_ http.ResponseWriter, call string) {
		if down = down || call == "POST /pay"; down {
			panic(http.ErrAbortHandler)
		}
	}
	// More flows, which use up the failures that the sender accepts.
	flow := changeMap[strings.Index(changeMap, `{"name": "checkout"`):strings.LastIndex(changeMap, "]")]
	more := ""
	for i := range 10 {
		more += ", " + strings.Replace(flow, "checkout", fmt.Sprint("more", i), 1)
	}
	routes := strings.Replace(changeMap, flow, flow+more, 1)
	code, out, _ := runOn(t, context.Background(), shop, routes, false, "", false, allChanges...)
	unfinished(t, shop, code, out, "stopped early")
}

// The question about a test server must not promise that pages are only opened.
func TestServerQuestionIsHonest(t *testing.T) {
	s := httptest.NewServer(nil)
	defer s.Close()
	p := guard.NewProof()
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == p.Path() {
			fmt.Fprint(w, p.Content())
			return
		}
		w.WriteHeader(404)
	})
	address := strings.Replace(s.URL, "127.0.0.1", "staging.test", 1)
	at, err := guard.ParseAddress(address)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []options{{}, {changes: true}, {writes: true}} {
		settings := filepath.Join(t.TempDir(), "servers.json")
		b, _ := json.Marshal(serverSettings{Proofs: map[string]guard.Proof{address: p}})
		os.WriteFile(settings, b, 0o600)
		var e bytes.Buffer
		a := app{servers: settings, stdin: strings.NewReader("no\n"), talks: true, server: guard.ServerForTest(map[string]string{"staging.test": "127.0.0.1"}, nil)}
		if _, err := a.reach(context.Background(), at, o, &e); err == nil {
			t.Error("no means no")
		}
		if got, want := strings.Contains(e.String(), "only opens pages"), !o.changes && !o.writes; got != want || !strings.Contains(e.String(), "Is staging.test a TEST server") {
			t.Errorf("%+v: %s", o, e.String())
		}
	}
}

func TestHelpIsHonestAboutChanges(t *testing.T) {
	text := strings.Join(strings.Fields(usage), " ")
	for _, want := range []string{"also answers the question of --allow-changes", "changes stay", "user A may gain extra rights", "forged webhooks", "user B may be locked out", "last step of each flow", "really sent", "sent twice"} {
		if !strings.Contains(text, want) {
			t.Errorf("the help does not say %q", want)
		}
	}
}
