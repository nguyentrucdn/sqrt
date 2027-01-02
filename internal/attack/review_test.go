package attack

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// An app whose login is a cookie, or a token. cors says which answers it shares.
func corsApp(cookies string) func(Request) Reply {
	return func(r Request) Reply {
		h := http.Header{"Content-Type": {"application/json"}}
		if o := r.Headers["Origin"]; o != "" {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Headers["Authorization"] != "Bearer t" && !(cookies != "" && strings.Contains(r.Headers["Cookie"], cookies)) {
			return Reply{Status: 401, Headers: h, Body: []byte("no")}
		}
		return Reply{Status: 200, Headers: h, Body: []byte(strings.Repeat("private ", 30))}
	}
}

// Only a cookie that a browser sends from another site proves that the site can read
// with the user's login.
func TestCORSNeedsACookieThatBrowsersSend(t *testing.T) {
	both := map[string]string{"Cookie": "sid=1; theme=dark"}
	for name, c := range map[string]struct {
		headers map[string]string
		set     []string
		sure    model.Confidence
		level   model.Level
	}{
		"sent from other sites":  {both, []string{"sid=1; Path=/; SameSite=None; Secure; HttpOnly"}, model.Confirmed, model.High},
		"in other letters":       {both, []string{"sid=1;samesite=none;SECURE"}, model.Confirmed, model.High},
		"settings not seen":      {both, nil, model.Likely, model.Medium},
		"no SameSite":            {both, []string{"sid=1; Secure", "theme=dark; SameSite=Lax"}, model.Likely, model.Medium},
		"Lax":                    {both, []string{"sid=1; Secure; SameSite=Lax", "theme=dark; SameSite=Lax"}, model.Likely, model.Low},
		"Strict":                 {both, []string{"sid=1; Secure; SameSite=Strict", "theme=dark; SameSite=Lax"}, model.Likely, model.Low},
		"None without Secure":    {both, []string{"sid=1; SameSite=None", "theme=dark; SameSite=Lax"}, model.Likely, model.Low},
		"kept for one site":      {both, []string{"sid=1; SameSite=None; Secure; Partitioned", "theme=dark; SameSite=Lax"}, model.Likely, model.Low},
		"set again with Lax":     {both, []string{"sid=1; SameSite=None; Secure", "sid=1; SameSite=Lax", "theme=dark; SameSite=Lax"}, model.Likely, model.Low},
		"only another cookie":    {both, []string{"sid=1; SameSite=Lax", "theme=dark; SameSite=None; Secure"}, model.Likely, model.Low},
		"a token":                {map[string]string{"Authorization": "Bearer t"}, nil, model.Likely, model.Low},
		"a token and a cookie":   {map[string]string{"Authorization": "Bearer t", "Cookie": "theme=dark"}, []string{"theme=dark; SameSite=None; Secure"}, model.Likely, model.Low},
		"a token that is unused": {map[string]string{"Authorization": "Bearer x", "Cookie": "sid=1"}, []string{"sid=1; SameSite=None; Secure"}, model.Confirmed, model.High},
	} {
		found := runAuth(t, Auth{Headers: c.headers, SetCookies: c.set}, meRoute, corsApp("sid=1"))
		n := 0
		for _, f := range found {
			if f.ID != "open-cors" {
				continue
			}
			n++
			if f.Confidence != c.sure || f.Severity != c.level {
				t.Errorf("%s: %s %s, want %s %s", name, f.Severity, f.Confidence, c.level, c.sure)
			}
		}
		if n != 1 {
			t.Errorf("%s: %d findings", name, n)
		}
	}
	// Seen only once.
	n := 0
	once := func(r Request) Reply {
		if r.Headers["Origin"] != "" {
			if n++; n > 1 {
				delete(r.Headers, "Origin")
			}
		}
		return corsApp("sid=1")(r)
	}
	if found := runAuth(t, Auth{Headers: both, SetCookies: []string{"sid=1; SameSite=None; Secure"}}, meRoute, once); has(found, "C2") == model.Confirmed {
		t.Errorf("confirmed after one answer: %q", ids(found))
	}
}

// The login tests say why they were left out.
func TestAuthSaysWhatItLeftOut(t *testing.T) {
	asked := 0
	handle := func(r Request) Reply { asked++; return html(200, "page") }
	a := &app{handle: handle}
	_, not := RunAuth(context.Background(), a.send, Auth{Headers: map[string]string{}}, meRoute)
	if !strings.Contains(not["GET /me"], "user A") || strings.Contains(not["GET /me"], "same answer") || asked != 0 {
		t.Errorf("no account: %v, %d requests", not, asked)
	}
	_, not = RunAuth(context.Background(), a.send, Auth{Headers: map[string]string{"Authorization": "Bearer opaque"}}, meRoute)
	if !strings.Contains(not["A7 token tests"], "JWT") {
		t.Errorf("opaque token: %v", not)
	}
	_, not = RunAuth(context.Background(), a.send, Auth{Headers: map[string]string{"Authorization": "Bearer " + jwt(`{"alg":"HS256"}`, `{}`, "c2ln")}}, meRoute)
	if not["A7 token tests"] != "" {
		t.Errorf("JWT: %v", not)
	}
	// A query in the map may hold private values.
	_, not = RunAuth(context.Background(), a.send, Auth{Headers: map[string]string{"Cookie": "a=b"}}, []access.Route{{Method: "GET", Path: "/me?key=private", Who: access.Login}})
	if strings.Contains(fmt.Sprint(not), "private") {
		t.Errorf("%v", not)
	}
}

// After a stop, every route and address is named with the true reason.
func TestStopIsNamed(t *testing.T) {
	routes := []access.Route{{Method: "GET", Path: "/a", Who: access.Login}, {Method: "GET", Path: "/b", Who: access.Login}, {Method: "GET", Path: "/c", Who: access.Login}}
	stopAfter := func(n int) Send {
		return func(_ context.Context, r Request) Reply {
			if n--; n < 0 {
				return Reply{Err: fmt.Errorf("%w: SECRET", guard.ErrStopped)}
			}
			if r.Headers["Cookie"] == "" {
				return html(401, "no")
			}
			return html(200, strings.Repeat("private ", 30))
		}
	}
	for _, n := range []int{0, 1, 5} {
		_, not := RunAuth(context.Background(), stopAfter(n), Auth{Headers: map[string]string{"Cookie": "sid=1"}}, routes)
		for _, r := range routes {
			if !strings.Contains(not[r.Name()], "the run was stopped") {
				t.Errorf("after %d: %s: %q", n, r.Name(), not[r.Name()])
			}
		}
		found, not := RunExposure(context.Background(), stopAfter(n))
		for i, e := range exposures {
			if i >= n && !strings.Contains(not[e.path], "the run was stopped") {
				t.Errorf("after %d: %s: %q", n, e.path, not[e.path])
			}
		}
		if len(found) != 0 || strings.Contains(fmt.Sprint(not), "SECRET") {
			t.Errorf("%v %v", found, not)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, not := RunExposure(ctx, stopAfter(0))
	_, not2 := RunAuth(ctx, stopAfter(0), Auth{Headers: map[string]string{"Cookie": "sid=1"}}, routes)
	if len(not) != len(exposures) || !strings.Contains(not["/.env"], "interrupted") || !strings.Contains(not2["GET /c"], "interrupted") {
		t.Errorf("%v %v", not, not2)
	}
	_, not, done := RunChanges(context.Background(), stopAfter(0), Changes{Routes: []access.Route{{Method: "POST", Path: "/w", Body: []byte(`{}`), Result: &access.Check{Path: "/r", Field: "role"}}}})
	if done != 0 || !strings.Contains(not["POST /w"], "the run was stopped") {
		t.Errorf("%v", not)
	}
}

func TestExposureTellsReasonsApart(t *testing.T) {
	for want, err := range map[string]error{"too large": guard.ErrTooLarge, "no answer": errors.New("SECRET")} {
		_, not := RunExposure(context.Background(), func(context.Context, Request) Reply { return Reply{Status: 200, Err: err} })
		if !strings.Contains(not["/.env"], want) {
			t.Errorf("%q: %v", want, not)
		}
	}
	// A firewall that starts to block after some answers.
	n := 0
	_, not := RunExposure(context.Background(), func(_ context.Context, r Request) Reply {
		if n++; n > 3 {
			return Reply{Status: 403}
		}
		return Reply{Status: 404}
	})
	for i, e := range exposures {
		if blocked := strings.Contains(not[e.path], "start"); blocked != (i >= 3) {
			t.Errorf("%s: %q", e.path, not[e.path])
		}
	}
	// A rule for one address, which is the last one.
	_, not = RunExposure(context.Background(), func(_ context.Context, r Request) Reply {
		if r.Path == exposures[len(exposures)-1].path {
			return Reply{Status: 403}
		}
		return Reply{Status: 404}
	})
	if len(not) != 0 {
		t.Errorf("one rule: %v", not)
	}
	// These addresses may be missing, and the sender must know that.
	RunExposure(context.Background(), func(_ context.Context, r Request) Reply {
		if !r.Guess {
			t.Errorf("%s is not marked as a guess", r.Path)
		}
		return Reply{Status: 404}
	})
}

// The proof is tried even if a database error shows first.
func TestDatabaseErrorDoesNotEndTheProof(t *testing.T) {
	rows := strings.Repeat("row ", 40)
	app := func(r Request) Reply {
		a := attacked(r, "q")
		switch {
		case strings.Count(a, "'")%2 == 1:
			return html(500, "You have an error in your SQL syntax")
		case strings.Contains(a, "1'='2"):
			return html(200, "")
		}
		return html(200, rows)
	}
	// A pair of quotes stays open in this app, as in '...VALUE' AND '1'='1'.
	vuln := func(r Request) Reply {
		if a := attacked(r, "q"); strings.Contains(a, "' AND '1'='") {
			if strings.HasSuffix(a, "2") {
				return html(200, "")
			}
			return html(200, rows)
		}
		return app(r)
	}
	if found, _ := run(t, q("q"), "tea", vuln); has(found, "B1") != model.Confirmed {
		t.Errorf("%q", ids(found))
	}
	// An error that is on the page anyway has nothing to do with the input.
	always := func(Request) Reply { return html(200, "How to fix an error in your SQL syntax") }
	if found, _ := run(t, q("q"), "tea", always); has(found, "B1") != "" {
		t.Errorf("%q", ids(found))
	}
}

func TestErrorAnswersOfOurTests(t *testing.T) {
	for body, want := range map[string]bool{
		"Traceback (most recent call last):\n  x":            true,
		`File "/srv/shop/views.py", line 12, in search`:      true,
		"Error: no\n    at list (/home/ann/shop/app.js:3:9)": true,
		"Warning in /var/www/html/shop.php on line 7":        true,
		`C:\inetpub\shop\Search.cs:line 40`:                  true,
		"Something went wrong. See /help/search":             false,
		"cannot load https://cdn.example/static/app.js:12":   false,
	} {
		broken := func(r Request) Reply {
			if strings.Contains(attacked(r, "q"), "'") {
				return html(500, body)
			}
			return html(200, "fine")
		}
		found, _ := run(t, q("q"), "tea", broken)
		n := 0
		for _, f := range found {
			if f.Class == "C6" {
				n++
				if f.Confidence != model.Likely || strings.Contains(f.Evidence, "shop") {
					t.Errorf("%+v", f)
				}
			}
		}
		if n != map[bool]int{true: 1}[want] {
			t.Errorf("%q: %d findings", body, n)
		}
	}
	// A page that always shows one, such as a lesson, was not caused by us.
	lesson := func(Request) Reply { return html(500, "goroutine 1 [running]: /home/x/a.go:3") }
	if found, _ := run(t, q("q"), "tea", lesson); has(found, "C6") != "" {
		t.Errorf("%q", ids(found))
	}
	// A page that only repeats the address.
	echo := func(r Request) Reply { return html(404, "no page /home/app/main.js:1") }
	a := &app{handle: echo}
	found, _ := Run(context.Background(), a.send, Spot{Base: Request{Method: "GET", Path: "/home/app/main.js:1"}, In: q("q")}, a)
	if has(found, "C6") != "" {
		t.Errorf("%q", ids(found))
	}
}

func TestRedirectTargetIsMasked(t *testing.T) {
	for _, before := range []string{"http:", "https:", ""} {
		to := func(r Request) Reply {
			if next := attacked(r, "next"); strings.HasPrefix(next, before+"//") {
				return Reply{Status: 302, Headers: http.Header{"Location": {"//user:SECRET@" + outside + "/a?token=SECRET"}}}
			}
			return html(200, "")
		}
		found, _ := run(t, q("next"), "/", to)
		if has(found, "B12") != model.Confirmed || strings.Contains(fmt.Sprint(found), "SECRET") {
			t.Errorf("%+v", found)
		}
	}
	// The login page of the app itself, which keeps the address for later.
	login := func(r Request) Reply {
		return Reply{Status: 302, Headers: http.Header{"Location": {"/login?next=" + attacked(r, "next")}}}
	}
	if found, _ := run(t, q("next"), "/", login); has(found, "B12") != "" {
		t.Errorf("a redirect inside the app: %q", ids(found))
	}
}

func TestBrowserHeaders(t *testing.T) {
	all := http.Header{"Content-Type": {"text/html; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"DENY"}, "Strict-Transport-Security": {"max-age=1"}}
	without := func(names ...string) http.Header {
		h := all.Clone()
		for _, n := range names {
			h.Del(n)
		}
		return h
	}
	csp := without("X-Frame-Options")
	csp["Content-Security-Policy"] = []string{"default-src 'self'", "img-src *; Frame-Ancestors 'none'"}
	js := without("X-Frame-Options")
	js.Set("Content-Type", "application/json")
	for name, c := range map[string]struct {
		h     http.Header
		https bool
		want  string // in the evidence; empty for no finding
		not   bool
	}{
		"all":           {all, true, "", false},
		"csp":           {csp, true, "", false},
		"none":          {http.Header{"Content-Type": {"text/html"}}, true, "nosniff, frame protection, HSTS", false},
		"no HSTS":       {without("Strict-Transport-Security"), true, "HSTS", false},
		"no HSTS, http": {without("Strict-Transport-Security"), false, "", false},
		"no page":       {js, true, "", true},
	} {
		page := func(_ context.Context, r Request) Reply {
			if r.Headers["Cookie"] != "sid=1" {
				t.Error("no login")
			}
			return Reply{Status: 200, Headers: c.h}
		}
		f, why := BrowserHeaders(context.Background(), page, map[string]string{"Cookie": "sid=1"}, []access.Route{{Method: "GET", Path: "/a?k=SECRET"}, {Method: "GET", Path: "/b"}}, c.https)
		if (f != nil) != (c.want != "") || (why != "") != c.not {
			t.Fatalf("%s: %+v %q", name, f, why)
		}
		if f != nil && (!strings.HasSuffix(f.Evidence, c.want) || f.Severity != model.Low || f.Confidence != model.Confirmed || f.Location.File != "GET /a" || strings.Contains(f.Evidence, "SECRET")) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// A header that is missing only once proves nothing.
	n := 0
	f, _ := BrowserHeaders(context.Background(), func(context.Context, Request) Reply {
		if n++; n == 1 {
			return Reply{Status: 200, Headers: without("X-Frame-Options")}
		}
		return Reply{Status: 200, Headers: all}
	}, nil, []access.Route{{Method: "GET", Path: "/a"}}, true)
	if f != nil {
		t.Errorf("%+v", f)
	}
	if _, why := BrowserHeaders(context.Background(), func(context.Context, Request) Reply { return Reply{Err: guard.ErrStopped} }, nil, []access.Route{{Method: "GET", Path: "/a"}}, true); !strings.Contains(why, "stopped") {
		t.Errorf("%q", why)
	}
}
