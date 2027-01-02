package attack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

func init() { steadyGap, lateGap = 0, 0 } // the fakes do not follow the clock

// try runs the change tests and also returns what was sent, as "METHOD /path".
func try(ctx context.Context, ch Changes, handle func(Request) Reply) (found []model.Finding, not map[string]string, tested int, sent []string) {
	found, not, tested = RunChanges(ctx, func(_ context.Context, r Request) Reply {
		sent = append(sent, r.Method+" "+r.Path)
		return handle(r)
	}, ch)
	return
}

func roleRoute() access.Route {
	return access.Route{Method: "POST", Path: "/update", Who: access.Login, Body: mustJSON(`{"name":"Ann"}`), Result: &access.Check{Path: "/me", Field: "role"}}
}

// profile answers /me from fields, and lets /update change them.
func profile(fields map[string]any) func(Request) Reply {
	return func(r Request) Reply {
		if r.Path == "/me" {
			b, _ := json.Marshal(fields)
			return reply(string(b))
		}
		json.Unmarshal(r.Body, &fields)
		return reply(`{}`)
	}
}

var checkout = access.Flow{Name: "checkout", Steps: []access.Step{{Method: "POST", Path: "/cart"}, {Method: "POST", Path: "/pay"}},
	Result: access.Check{Path: "/status", Field: "status"}}

// Item 1: a result page that cannot be read shows nothing.
func TestFailedReadsProveNothing(t *testing.T) {
	c := access.Check{Path: "/me", Field: "role"}
	good := reply(`{"role":"user"}`)
	for name, bad := range map[string]Reply{
		"429": {Status: 429, Body: []byte(`{"role":"x"}`)}, "500": {Status: 500}, "401": {Status: 401}, "302": {Status: 302},
		"stopped": {Err: errors.New("stopped")}, "no field": reply(`{}`), "not JSON": reply(`<p>role`),
	} {
		if changed(good, bad, c) || changed(bad, good, c) {
			t.Errorf("%s was called a change", name)
		}
		if name != "no field" && name != "not JSON" && changed(reply(""), Reply{Status: bad.Status, Err: bad.Err, Body: []byte("paid")}, access.Check{Text: "paid"}) {
			t.Errorf("%s was called a change of text", name)
		}
		// The same in a whole run, with the failure before or after the request.
		for _, after := range []bool{false, true} {
			paid := false
			found, not, tested, sent := try(context.Background(), Changes{Flows: []access.Flow{checkout}}, func(r Request) Reply {
				switch {
				case r.Path == "/pay":
					paid = true
				case paid == after:
					return bad
				}
				return reply(`{"status":"empty"}`)
			})
			if len(found) != 0 || tested != 0 || not["flow checkout"] == "" {
				t.Errorf("%s, after=%v: %q, %v, tested %d", name, after, ids(found), not, tested)
			}
			if !after && slices.Contains(sent, "POST /pay") {
				t.Errorf("%s: a change was sent though its result could not be seen", name)
			}
		}
	}
}

func TestInterruptedRunSaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	hook := access.Route{Method: "POST", Path: "/hook", Webhook: &access.Webhook{Path: "/hook"}, Result: &access.Check{Path: "/status", Field: "status"}}
	found, not, tested, sent := try(ctx, Changes{Flows: []access.Flow{checkout}, Routes: []access.Route{roleRoute(), hook}, UserA: "ann", UserB: "ben",
		Login: &access.LoginSteps{Path: "/login", Format: "json"}}, func(r Request) Reply {
		if r.Path == "/pay" {
			cancel()
			return Reply{Err: context.Canceled}
		}
		return reply(`{"status":"empty"}`)
	})
	if len(found) != 0 || tested != 0 || sent[len(sent)-1] == "POST /login" {
		t.Errorf("%q, tested %d, sent %v", ids(found), tested, sent)
	}
	for _, at := range []string{"flow checkout", "POST /update", "POST /hook", "A6"} {
		if !strings.Contains(not[at], "interrupted") {
			t.Errorf("%s: %q", at, not[at])
		}
	}
}

// Item 2: only a field that sqrt added, and that now holds the value sent, is proof.
func TestMassAssignmentNeedsItsOwnValue(t *testing.T) {
	good := roleRoute()
	with := func(body, field string) access.Route {
		r := good
		r.Body, r.Result = mustJSON(body), &access.Check{Path: "/me", Field: field}
		return r
	}
	text := good
	text.Result = &access.Check{Path: "/me", Text: "admin"}
	for name, c := range map[string]struct {
		r      access.Route
		fields map[string]any
	}{
		"a field of the form":     {with(`{"name":"Ann"}`, "name"), map[string]any{"name": "Old"}},
		"already in the body":     {with(`{"role":"editor"}`, "role"), map[string]any{"role": "user"}},
		"in the body, other case": {with(`{"Role":"editor"}`, "role"), map[string]any{"role": "user"}},
		"deeper in the body":      {with(`{"user":{"role":"editor"}}`, "role"), map[string]any{"role": "user"}},
		"already an admin":        {good, map[string]any{"role": "admin"}},
		"text":                    {text, map[string]any{"role": "user"}},
		"not an object":           {with(`[1]`, "role"), map[string]any{"role": "user"}},
		"no body":                 {access.Route{Method: "POST", Path: "/update", Result: good.Result}, map[string]any{"role": "user"}},
	} {
		found, not, tested, sent := try(context.Background(), Changes{Routes: []access.Route{c.r}}, profile(c.fields))
		if len(found) != 0 || tested != 0 || not["POST /update"] == "" || slices.Contains(sent, "POST /update") {
			t.Errorf("%s: %q, %v, tested %d, sent %v", name, ids(found), not, tested, sent)
		}
	}
	// The field moved, but not to the value sent.
	n := 0
	found, _, _, _ := try(context.Background(), Changes{Routes: []access.Route{good}}, func(r Request) Reply {
		if r.Method == "POST" {
			n++
		}
		return reply(fmt.Sprintf(`{"role":"user%d"}`, n))
	})
	if len(found) != 0 {
		t.Error("another value was taken for the one sent")
	}
	// The normal body, then one extra field, and nothing after the proof.
	for _, field := range []string{"role", "isAdmin", "is_admin", "admin"} {
		var bodies []string
		app := profile(map[string]any{"name": "Ann", field: "none"})
		found, _, tested, _ := try(context.Background(), Changes{Routes: []access.Route{with(`{"name":"Ann"}`, field)}}, func(r Request) Reply {
			if r.Method == "POST" {
				var m map[string]any
				json.Unmarshal(r.Body, &m)
				if bodies = append(bodies, string(r.Body)); len(m) != len(bodies) || (m[field] != nil) != (len(bodies) == 2) {
					t.Errorf("%s: sent %s", field, r.Body)
				}
			}
			return app(r)
		})
		if has(found, "A5") != model.Confirmed || tested != 1 || len(bodies) != 2 {
			t.Errorf("%s: %q, tested %d, sent %v", field, ids(found), tested, bodies)
		}
	}
}

// Item 3: a value that moves by itself, or that is there twice, proves nothing.
func TestUnsteadyResultsAreNotTested(t *testing.T) {
	n := 0
	for name, page := range map[string]func() string{
		"counter":   func() string { n++; return fmt.Sprintf(`{"status":%d}`, n) },
		"ambiguous": func() string { return `{"a":{"status":"open"},"b":{"status":"paid"}}` },
	} {
		found, not, tested, sent := try(context.Background(), Changes{Flows: []access.Flow{checkout}}, func(Request) Reply { return reply(page()) })
		if len(found) != 0 || tested != 0 || not["flow checkout"] == "" || slices.Contains(sent, "POST /pay") {
			t.Errorf("%s: %q, %v, tested %d, sent %v", name, ids(found), not, tested, sent)
		}
	}
	words := checkout
	words.Result = access.Check{Path: "/status", Text: "visit"}
	n = 0
	found, not, _, _ := try(context.Background(), Changes{Flows: []access.Flow{words}}, func(Request) Reply { n++; return reply(strings.Repeat("visit ", n)) })
	if len(found) != 0 || not["flow checkout"] == "" {
		t.Errorf("counted text: %q %v", ids(found), not)
	}
	// The same value twice is not ambiguous, and big numbers keep every digit.
	if !changed(reply(`[{"n":9007199254740992},{"n":9007199254740992}]`), reply(`{"n":9007199254740993}`), access.Check{Field: "n"}) {
		t.Error("a changed number was missed")
	}
}

// Item 4: sqrt must not do the skipped step itself.
func TestFlowsRunBeforeOtherChanges(t *testing.T) {
	app := func() func(Request) Reply {
		cart, status := false, "empty"
		return func(r Request) Reply {
			switch r.Path {
			case "/cart":
				cart = true
			case "/pay":
				if !cart {
					return Reply{Status: 409, Body: []byte("the cart is empty")}
				}
				status = "paid"
			}
			return reply(`{"role":"user","status":"` + status + `"}`)
		}
	}
	fill := access.Route{Method: "POST", Path: "/cart", Body: mustJSON(`{}`), Result: &access.Check{Path: "/me", Field: "role"}}
	found, _, tested, _ := try(context.Background(), Changes{Flows: []access.Flow{checkout}, Routes: []access.Route{fill}}, app())
	if len(found) != 0 || tested != 2 {
		t.Errorf("a safe flow: %q, tested %d", ids(found), tested)
	}

	one := checkout
	one.Steps = one.Steps[1:]
	onlyLogin := checkout
	onlyLogin.Steps = []access.Step{{Method: "POST", Path: "/login"}, {Method: "POST", Path: "/pay"}}
	reads := checkout
	reads.Steps = []access.Step{{Method: "POST", Path: "/cart"}, {Method: "GET", Path: "/pay"}}
	for name, ch := range map[string]Changes{
		"one step":          {Flows: []access.Flow{one}},
		"only the login":    {Flows: []access.Flow{onlyLogin}, Login: &access.LoginSteps{Path: "/login"}},
		"last step reads":   {Flows: []access.Flow{reads}},
		"step already sent": {Flows: []access.Flow{checkout}, Sent: map[string]bool{"POST /cart": true}},
	} {
		found, not, tested, sent := try(context.Background(), ch, app())
		if len(found) != 0 || tested != 0 || not["flow checkout"] == "" || slices.Contains(sent, "POST /pay") {
			t.Errorf("%s: %q, %v, tested %d, sent %v", name, ids(found), not, tested, sent)
		}
	}
}

func attempts(t *testing.T, ch Changes, handle func(n int, r Request) Reply) (found []model.Finding, why string, tested, posts int) {
	t.Helper()
	old := attemptGap
	attemptGap = 0
	defer func() { attemptGap = old }()
	if ch.Login == nil {
		ch.Login = &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"user": "{user}", "password": "{password}"}}
	}
	found, not, tested, _ := try(context.Background(), ch, func(r Request) Reply {
		if r.Method == "POST" {
			posts++
		}
		return handle(posts, r)
	})
	return found, not["A6"], tested, posts
}

func wrong(int, Request) Reply { return Reply{Status: 401, Body: []byte("wrong password")} }

// Item 5: user A's account is never used, and at most six passwords are sent.
func TestAttemptsNeverUseUserA(t *testing.T) {
	for _, c := range [][2]string{{"ann", "ann"}, {"ann", " ANN "}, {"Ann Lee", "annlee"}, {"", "ben"}, {"ann", ""}} {
		if found, why, tested, posts := attempts(t, Changes{UserA: c[0], UserB: c[1]}, wrong); len(found) != 0 || why == "" || tested != 0 || posts != 0 {
			t.Errorf("%q: %q, %q, tested %d, %d attempts", c, ids(found), why, tested, posts)
		}
	}
	if found, why, tested, posts := attempts(t, Changes{UserA: "ann", UserB: "ben"}, wrong); has(found, "A6") != model.Likely || why != "" || tested != 1 || posts != 6 {
		t.Errorf("%q, %q, tested %d, %d attempts", ids(found), why, tested, posts)
	}
}

// Item 6: only six refusals that are truly alike are a sign that nothing limits them.
func TestAttemptsAreCompared(t *testing.T) {
	both := Changes{UserA: "ann", UserB: "ben"}
	say := func(status int, body string) Reply { return Reply{Status: status, Body: []byte(body)} }
	alike := map[string]func(int, Request) Reply{
		"a new id each time": func(n int, _ Request) Reply { return say(401, fmt.Sprintf(`{"error":"wrong","id":"r%d7"}`, n*n)) },
		"a page with refusal": func(n int, _ Request) Reply {
			return say(200, fmt.Sprintf(`<input type="hidden" name="csrf" value="t%d">Invalid password. Please try again`, n*n))
		},
	}
	for name, h := range alike {
		if found, why, _, _ := attempts(t, both, h); has(found, "A6") != model.Likely {
			t.Errorf("%s: %q %q", name, ids(found), why)
		}
	}
	// A limit: tested, and nothing found.
	for name, h := range map[string]func(int, Request) Reply{
		"locked wording": func(n int, _ Request) Reply {
			if n > 3 {
				return say(401, "Your account is temporarily locked")
			}
			return say(401, "wrong password")
		},
		"429":        func(n int, _ Request) Reply { return say(map[bool]int{true: 429, false: 401}[n > 4], "no") },
		"count down": func(n int, _ Request) Reply { return say(401, fmt.Sprintf("falsch, noch %d", 9-n)) },
	} {
		if found, why, tested, _ := attempts(t, both, h); len(found) != 0 || why != "" || tested != 1 {
			t.Errorf("%s: %q, %q, tested %d", name, ids(found), why, tested)
		}
	}
	// Not a verdict.
	unclear := map[string]func(int, Request) Reply{
		"another body later": func(n int, _ Request) Reply {
			return say(401, map[bool]string{true: "please wait", false: "no"}[n > 3])
		},
		"slower": func(n int, _ Request) Reply {
			return Reply{Status: 401, Body: []byte("no"), Took: time.Duration(n) * time.Second}
		},
		"form token": func(int, Request) Reply { return say(401, "CSRF token missing") },
		"no answer":  func(int, Request) Reply { return Reply{Err: errors.New("stopped")} },
		"let in":     func(int, Request) Reply { return say(200, "welcome") },
		"limit text": func(int, Request) Reply { return say(401, "too many attempts") },
	}
	for _, s := range []int{400, 403, 404, 405, 422, 429, 500, 503} {
		unclear[fmt.Sprint(s)] = func(int, Request) Reply { return say(s, "no") }
	}
	for name, h := range unclear {
		found, why, tested, posts := attempts(t, both, h)
		if len(found) != 0 || why == "" || tested != 0 {
			t.Errorf("%s: %q, %q, tested %d", name, ids(found), why, tested)
		}
		if name != "another body later" && name != "slower" && posts != 1 {
			t.Errorf("%s: %d attempts after an answer that settles it", name, posts)
		}
	}
}

// Item 6: a form login gets back its hidden value and cookie, as in a normal login.
func TestAttemptsSendHiddenFields(t *testing.T) {
	ch := Changes{UserA: "ann", UserB: "ben", Login: &access.LoginSteps{Path: "/login", Format: "form", Fields: map[string]string{"user": "{user}", "password": "{password}"}}}
	gets, strange := 0, 0
	found, why, _, posts := attempts(t, ch, func(_ int, r Request) Reply {
		if r.Method == "GET" {
			gets++
			return Reply{Status: 200, Headers: map[string][]string{"Set-Cookie": {fmt.Sprintf("s=c%d; Path=/", gets)}},
				Body: []byte(fmt.Sprintf(`<input type="hidden" name="_csrf" value="t&amp;%d">`, gets))}
		}
		v, _ := url.ParseQuery(string(r.Body))
		if v.Get("_csrf") != fmt.Sprintf("t&%d", gets) || r.Headers["Cookie"] != fmt.Sprintf("s=c%d", gets) || v.Get("user") != "ben" {
			strange++
			return Reply{Status: 403}
		}
		return Reply{Status: 401, Body: []byte("wrong password")}
	})
	if has(found, "A6") != model.Likely || posts != 6 || strange != 0 {
		t.Errorf("%q, %q, %d attempts, %d without the hidden value or cookie", ids(found), why, posts, strange)
	}
}

// Item 8: a refused write says nothing about extra fields. A refused forgery is the
// right answer, and counts as tested.
func TestRefusalsAreExplained(t *testing.T) {
	refuse := func(status int, body string) func(Request) Reply {
		return func(r Request) Reply {
			if r.Method == "GET" {
				return reply(`{"role":"user","status":"empty"}`)
			}
			return Reply{Status: status, Body: []byte(body)}
		}
	}
	hook := access.Route{Method: "POST", Path: "/hook", Webhook: &access.Webhook{Path: "/hook", SignatureHeader: "X-Sig"}, Result: &access.Check{Path: "/status", Field: "status"}}
	a5, a10, h3 := Changes{Routes: []access.Route{roleRoute()}}, Changes{Flows: []access.Flow{checkout}}, Changes{Routes: []access.Route{hook}}
	for _, c := range []struct {
		name   string
		ch     Changes
		at     string
		status int
		body   string
		tested int
	}{
		{"A5 refused", a5, "POST /update", 403, "", 0}, {"A5 broken", a5, "POST /update", 500, "", 0}, {"A5 accepted", a5, "POST /update", 200, "", 1},
		{"A10 refused", a10, "flow checkout", 409, "cart is empty", 1}, {"A10 form token", a10, "flow checkout", 403, "invalid CSRF token", 0},
		{"A10 missing", a10, "flow checkout", 404, "", 0}, {"A10 broken", a10, "flow checkout", 500, "", 0},
		{"H3 refused", h3, "POST /hook", 401, "", 1}, {"H3 bad signature", h3, "POST /hook", 400, "no signature", 1},
		{"H3 bad body", h3, "POST /hook", 400, "amount is missing", 0}, {"H3 missing", h3, "POST /hook", 404, "", 0},
	} {
		found, not, tested, _ := try(context.Background(), c.ch, refuse(c.status, c.body))
		if len(found) != 0 || tested != c.tested || (not[c.at] == "") != (c.tested == 1) {
			t.Errorf("%s: %q, %v, tested %d", c.name, ids(found), not, tested)
		}
	}
	noExample := roleRoute()
	noExample.Path = "/users/{id}"
	if _, not, _, _ := try(context.Background(), Changes{Routes: []access.Route{noExample}}, refuse(200, "")); !strings.Contains(not["POST /users/{id}"], "example") {
		t.Errorf("%v", not)
	}
}

// Item 9: --only picks change tests too, by any name that the report gives them.
func TestOnlySelectsChangeTests(t *testing.T) {
	hook := access.Route{Method: "POST", Path: "/hook", Webhook: &access.Webhook{Path: "/hook"}, Result: &access.Check{Path: "/status", Field: "status"}}
	all := Changes{Routes: []access.Route{roleRoute(), hook}, Flows: []access.Flow{checkout}, UserA: "ann", UserB: "ben",
		Login: &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"u": "{user}", "p": "{password}"}}}
	for only, want := range map[string]string{"post /update": "POST /update", "POST /hook": "POST /hook", "flow checkout": "POST /pay", "POST /pay": "POST /pay", "POST /login": "POST /login", "GET /x": ""} {
		ch := all
		ch.Only = only
		old := attemptGap
		attemptGap = 0
		_, not, tested, sent := try(context.Background(), ch, func(r Request) Reply {
			if r.Path == "/login" {
				return wrong(0, r)
			}
			if r.Path == "/hook" || r.Path == "/pay" { // a clear refusal is a verdict
				return Reply{Status: 403}
			}
			return reply(`{"role":"user","status":"empty"}`)
		})
		attemptGap = old
		if len(not) != 0 || (tested == 1) != (want != "") || ch.Selected() != (want != "") {
			t.Errorf("%s: tested %d, %v", only, tested, not)
		}
		for _, s := range sent {
			if strings.HasPrefix(s, "POST") && s != want {
				t.Errorf("%s: sent %s", only, s)
			}
		}
	}
}

// Item 12: a query can hold private values.
func TestNoQueryInResults(t *testing.T) {
	q := "?key=private"
	r := roleRoute()
	r.Path += q
	hook := access.Route{Method: "POST", Path: "/hook" + q, Webhook: &access.Webhook{Path: "/hook" + q}, Result: &access.Check{Path: "/broken" + q, Field: "x"}}
	bare := access.Route{Method: "PUT", Path: "/bare" + q}
	f := checkout
	f.Steps = []access.Step{{Method: "POST", Path: "/cart" + q}, {Method: "POST", Path: "/pay" + q}}
	shop := profile(map[string]any{"role": "user"})
	found, not, _, _ := try(context.Background(), Changes{Routes: []access.Route{r, hook, bare}, Flows: []access.Flow{f}}, shop)
	injected, more := Run(context.Background(), (&app{handle: func(r Request) Reply { return html(200, attacked(r, "q")) }}).send,
		Spot{Base: Request{Method: "GET", Path: "/search?q=private"}, In: access.Input{Name: "q", Place: "query"}, Value: "private"}, nil)
	if has(found, "A5") == "" || len(injected) == 0 {
		t.Fatalf("nothing to check: %q %q", ids(found), ids(injected))
	}
	if all := fmt.Sprint(found, not, injected, more); strings.Contains(all, "private") || strings.Contains(all, "?key") {
		t.Errorf("a query was shown: %s", all)
	}
}

// DELETE is not sent, wherever it is written.
func TestChangesNeverDelete(t *testing.T) {
	r, hook, f := roleRoute(), roleRoute(), checkout
	r.Method, hook.Method, hook.Webhook = "DELETE", "DELETE", &access.Webhook{Path: "/hook"}
	f.Steps = []access.Step{{Method: "POST", Path: "/cart"}, {Method: "DELETE", Path: "/pay"}}
	// Everything else is in order, so only the method keeps these from being sent.
	_, not, _, sent := try(context.Background(), Changes{Routes: []access.Route{r, hook}, Flows: []access.Flow{f}}, func(Request) Reply { return reply(`{"role":"user","status":"open"}`) })
	if !strings.Contains(not["flow checkout"], "must be a POST, PUT or PATCH") {
		t.Errorf("the flow was not refused for its method: %v", not)
	}
	for _, s := range sent {
		if strings.HasPrefix(s, "DELETE") {
			t.Errorf("sent %s", s)
		}
	}
}
