package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// serve tests one small app. Users are named in the Authorization header.
func serve(t *testing.T, o Options, app func(w http.ResponseWriter, r *http.Request, user string), routes ...access.Route) (*sink, []string) {
	t.Helper()
	var hits []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Method+" "+r.URL.Path)
		app(w, r, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}))
	defer s.Close()
	o.Client, _ = guard.Local(s.URL)
	guard.QuickForTest(o.Client)
	o.Map.Confirmed, o.Map.Routes = true, routes
	if o.A.empty() {
		o.A, o.B = Account{Token: "ann"}, Account{Token: "ben"}
	}
	out := &sink{}
	if err := Run(context.Background(), o, out); err != nil {
		t.Fatal(err)
	}
	return out, hits
}

var (
	order = access.Route{Method: "GET", Path: "/orders/{id}", Who: access.Owner, Example: "/orders/17"}
	me    = access.Route{Method: "GET", Path: "/me", Who: access.Login}
)

const layout = `<html><nav>Shop Home Orders Invoices Settings Help About Contact Terms Privacy</nav><main>%s</main><footer>Made by Example Shop in Hamburg since 1999</footer></html>`

func TestBrokenSessionsProveNothing(t *testing.T) {
	leaking := func(status int) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, user string) {
			switch {
			case user != "ann":
				w.WriteHeader(status) // ben's token has expired, or he asked too often
			case r.URL.Path == "/me" || r.URL.Path == "/orders/17":
				fmt.Fprintf(w, `{"id": 17, "what": "teapot", "user": %q}`, user)
			default:
				w.WriteHeader(404)
			}
		}
	}
	for _, status := range []int{401, 403, 302, 429, 500} {
		out, _ := serve(t, Options{}, leaking(status), order, me)
		if !strings.Contains(out.text(), "proves nothing") || !strings.Contains(out.text(), "tested 1 of 2") && status != 429 && status != 500 {
			t.Errorf("%d: %s", status, out.text())
		}
	}
	admin := access.Route{Method: "GET", Path: "/admin", Who: access.Admin}
	out, _ := serve(t, Options{}, func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(401) }, admin)
	if !strings.Contains(out.text(), "no route could be tested") {
		t.Errorf("%s", out.text())
	}
}

func TestHarmlessAppsAreNotReported(t *testing.T) {
	for name, tt := range map[string]struct {
		route access.Route
		app   func(http.ResponseWriter, *http.Request, string)
	}{
		"a refusal in the normal layout": {order, func(w http.ResponseWriter, r *http.Request, user string) {
			switch {
			case user == "":
				w.WriteHeader(401)
			case r.URL.Path == "/me":
				fmt.Fprint(w, user)
			case r.URL.Path != "/orders/17":
				w.WriteHeader(404)
			case user == "ann":
				fmt.Fprintf(w, layout, "Order 17: teapot, 20 euro")
			default:
				fmt.Fprintf(w, layout, "You do not have access to this order")
			}
		}},
		"a login form with status 200": {access.Route{Method: "GET", Path: "/dashboard", Who: access.Login}, func(w http.ResponseWriter, r *http.Request, user string) {
			switch {
			case r.URL.Path != "/dashboard":
				w.WriteHeader(404)
			case user == "":
				fmt.Fprintf(w, layout, "<form>Email Password</form>")
			default:
				fmt.Fprintf(w, layout, "Sales today: 12")
			}
		}},
		"the same wrapper for everyone": {me, func(w http.ResponseWriter, r *http.Request, user string) {
			if r.URL.Path != "/me" {
				w.WriteHeader(404)
				return
			}
			data := "null"
			if user != "" {
				data = `{"email": "` + user + `@example.com"}`
			}
			fmt.Fprintf(w, `{"status": "success", "code": 200, "message": "ok", "data": %s}`, data)
		}},
	} {
		if out, _ := serve(t, Options{}, tt.app, tt.route, me); len(out.findings) != 0 {
			t.Errorf("%s: %s %s", name, out.ids(), out.text())
		}
	}
}

func TestLeakBesideTheViewersOwnData(t *testing.T) {
	out, _ := serve(t, Options{}, func(w http.ResponseWriter, r *http.Request, user string) {
		switch {
		case user == "":
			w.WriteHeader(401)
		case r.URL.Path == "/me":
			fmt.Fprint(w, user)
		case r.URL.Path != "/orders/17":
			w.WriteHeader(404)
		default:
			fmt.Fprintf(w, `{"viewer": {"a": "%[1]s1", "b": "%[1]s2", "c": "%[1]s3", "d": "%[1]s4", "e": "%[1]s5", "f": "%[1]s6", "g": "%[1]s7"}, "order": {"id": 17, "diagnosis": "diabetes"}}`, user)
		}
	}, order, me)
	if out.ids() != "A1 GET /orders/{id} CONFIRMED" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
}

func TestChangesThatCannotBeJudged(t *testing.T) {
	change := access.Route{Method: "PATCH", Path: "/orders/{id}", Who: access.Owner, Example: "/orders/17", Body: json.RawMessage(`{"role": "admin"}`)}
	app := func(answer func(http.ResponseWriter)) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, user string) {
			switch {
			case user == "":
				w.WriteHeader(401)
			case r.Method == "PATCH":
				answer(w)
			default:
				fmt.Fprintf(w, `{"id": 17, "user": %q}`, user)
			}
		}
	}
	for want, answer := range map[string]func(http.ResponseWriter){
		"Look in the database": func(w http.ResponseWriter) { fmt.Fprint(w, "{}") },
		"status 403":           func(w http.ResponseWriter) { w.WriteHeader(403); fmt.Fprint(w, "CSRF token missing") },
		"status 422":           func(w http.ResponseWriter) { w.WriteHeader(422) },
	} {
		if out, _ := serve(t, Options{Writes: true}, app(answer), change, me); !strings.Contains(out.text(), want) {
			t.Errorf("%s: %s", want, out.text())
		}
	}
}

func TestActionsAreNeverOpened(t *testing.T) {
	var routes []access.Route
	for _, p := range []string{"/deleteAccount", "/account/delete.php", "/users/1/deactivate", "/logout", "/items/1/addToCart", "/sendMail"} {
		routes = append(routes, access.Route{Method: "GET", Path: p, Who: access.Login},
			access.Route{Method: "GET", Path: "/a/{id}", Who: access.Owner, List: p}, access.Route{Method: "GET", Path: "/b/{id}", Who: access.Owner, Example: p})
	}
	_, hits := serve(t, Options{}, func(http.ResponseWriter, *http.Request, string) {}, routes...)
	if slices.ContainsFunc(hits, func(h string) bool { return h != "GET /" }) {
		t.Errorf("%v", hits)
	}
	if risky("/orders/17/address") || risky("/settings") || risky("/updates") {
		t.Error("ordinary pages must be tested")
	}
}

func TestPagedLists(t *testing.T) {
	var mine, shared []string
	for i := range 250 {
		shared = append(shared, fmt.Sprintf(`{"id": %d}`, i+1))
	}
	mine = []string{`{"id": 249}`}
	app := func(next string) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, user string) {
			list := mine
			if user == "ben" {
				list = shared[:240]
				if next == "" {
					list = shared
				}
			}
			switch {
			case user == "":
				w.WriteHeader(401)
			case r.URL.Path == "/orders":
				fmt.Fprintf(w, `{"items": [%s]%s}`, strings.Join(list, ","), next)
			default:
				fmt.Fprintf(w, `{"id": 249, "note": "for the whole team"}`)
			}
		}
	}
	r := access.Route{Method: "GET", Path: "/orders/{id}", Who: access.Owner, List: "/orders"}
	for next, want := range map[string]string{"": "also shown to user B", `, "next_cursor": "abc"`: "more pages"} {
		if out, _ := serve(t, Options{}, app(next), r); len(out.findings) != 0 || !strings.Contains(out.text(), want) {
			t.Errorf("%q: %s", next, out.text())
		}
	}
}

func TestSessionStyles(t *testing.T) {
	logged := map[string]string{}
	app := func(w http.ResponseWriter, r *http.Request, _ string) {
		c, err := r.Cookie("PHPSESSID")
		if err != nil {
			c = &http.Cookie{Value: fmt.Sprint("s", len(logged))}
			logged[c.Value] = ""
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: c.Value})
		}
		switch {
		case r.URL.Path == "/login" && r.Method == "POST":
			logged[c.Value] = r.FormValue("u") // the same session ID goes on
		case r.URL.Path == "/login":
		case logged[c.Value] == "":
			w.WriteHeader(401)
		case r.URL.Path == "/me" || r.URL.Path == "/orders/17":
			fmt.Fprintf(w, `{"id": 17, "what": "teapot", "by": "ann"}`)
		default:
			w.WriteHeader(404)
		}
	}
	l := &access.LoginSteps{Path: "/login", Format: "form", Fields: map[string]string{"u": "{user}", "p": "{password}"}}
	out, _ := serve(t, Options{Map: access.Map{Login: l}, A: Account{User: "ann", Password: "1"}, B: Account{User: "ben", Password: "2"}}, app, order, me)
	if out.ids() != "A1 GET /orders/{id} CONFIRMED" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
	// An app may replace the cookie it was given.
	out, _ = serve(t, Options{A: Account{Cookie: "sid=ann0; theme=dark"}, B: Account{Cookie: "sid=ben0"}}, func(w http.ResponseWriter, r *http.Request, _ string) {
		c, err := r.Cookie("sid")
		if err != nil || strings.Count(r.Header.Get("Cookie"), "sid=") != 1 {
			w.WriteHeader(401)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: c.Value[:3] + "9"})
		if r.URL.Path == "/orders/17" {
			fmt.Fprint(w, `{"id": 17, "what": "teapot"}`)
		} else if r.URL.Path == "/me" {
			fmt.Fprint(w, c.Value[:3])
		}
	}, order, me)
	if out.ids() != "A1 GET /orders/{id} CONFIRMED" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
}

func TestStoppingKeepsWhatWasProven(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch user := r.Header.Get("Authorization"); {
		case r.URL.Path == "/slow/1":
			cancel()
		case user == "":
			w.WriteHeader(401)
		case r.URL.Path == "/orders/17" || r.URL.Path == "/me":
			fmt.Fprint(w, `{"id": 17, "what": "teapot"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	c, _ := guard.Local(s.URL)
	guard.QuickForTest(c)
	out := &sink{}
	slow := access.Route{Method: "GET", Path: "/slow/{id}", Who: access.Owner, Example: "/slow/1"}
	err := Run(ctx, Options{Client: c, Map: access.Map{Routes: []access.Route{order, slow, me}}, A: Account{Token: "a"}, B: Account{Token: "b"}}, out)
	if err != nil || len(out.findings) != 1 || !strings.Contains(out.text(), "stopped before all") {
		t.Errorf("%v %+v", err, out)
	}
}

func TestStrangePagesAreQuick(t *testing.T) {
	start := time.Now()
	for _, s := range []string{strings.Repeat("<script>", 1<<20), strings.Repeat("<", 1<<22), strings.Repeat("<!--", 1<<20), strings.Repeat("<svg><", 1<<20)} {
		read([]byte(s))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	if got := read([]byte(`<SCRIPT>bad()</SCRIPT><p>Good <b>words</b></p><style>x`)); !got["good"] || !got["words"] || got["bad"] || len(got) != 2 {
		t.Errorf("%v", got)
	}
	_ = model.Low
}

// A server that fails half way must not look like one that refused.
func TestStopsWhenTheAppBreaks(t *testing.T) {
	n := 0
	var many []access.Route
	for i := range 30 {
		many = append(many, access.Route{Method: "GET", Path: fmt.Sprintf("/orders%d/{id}", i), Who: access.Owner, Example: fmt.Sprintf("/orders%d/17", i)})
	}
	out, hits := serve(t, Options{}, func(w http.ResponseWriter, r *http.Request, user string) {
		if n++; n > 25 {
			w.WriteHeader(503)
		} else if user == "" {
			w.WriteHeader(401)
		} else if strings.HasSuffix(r.URL.Path, "/17") || r.URL.Path == "/me" {
			fmt.Fprint(w, `{"id": 17, "what": "teapot"}`)
		} else {
			w.WriteHeader(404)
		}
	}, append([]access.Route{me}, many...)...)
	if !strings.Contains(out.text(), "stopped before all routes were tested: the app failed") || len(hits) > 70 || len(out.findings) == 0 {
		t.Errorf("%d requests, %s", len(hits), out.text())
	}
}

// Error pages from a short outage must not be used for comparison.
func TestShortOutageIsNotALeak(t *testing.T) {
	for _, status := range []int{429, 500, 503} {
		n := 0
		out, _ := serve(t, Options{}, func(w http.ResponseWriter, r *http.Request, user string) {
			if n++; n > 2 && n <= 6 {
				w.WriteHeader(status)
				return
			}
			fmt.Fprint(w, "<html><body>Welcome to the shop, please wait while it loads</body></html>") // for everyone, at every address
		}, me)
		if len(out.findings) != 0 {
			t.Errorf("%d: %s", status, out.ids())
		}
	}
}

// Nor may they show that a user is logged in.
func TestOutageDoesNotProveALogin(t *testing.T) {
	n := 0
	out, _ := serve(t, Options{}, func(w http.ResponseWriter, r *http.Request, user string) {
		n++
		switch {
		case r.URL.Path == "/orders/17" && user == "ann":
			fmt.Fprint(w, `{"id": 17, "what": "teapot"}`)
		case r.URL.Path == "/orders/17":
			w.WriteHeader(403)
		case user == "": // strangers are turned away only by a rate limit
			w.WriteHeader(429)
		default:
			fmt.Fprint(w, "Welcome to the shop")
		}
	}, order, me)
	if strings.Contains(out.text(), "tested 2 of") || strings.Contains(out.text(), "tested 1 of") {
		t.Errorf("%s", out.text())
	}
}

// A query can hold private values, so neither the progress lines nor the report show it.
func TestNoQueryInTheLog(t *testing.T) {
	const q = "?key=private"
	app := func(w http.ResponseWriter, r *http.Request, user string) {
		switch {
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: r.FormValue("u")})
		case r.URL.Path == "/broken":
			w.WriteHeader(500)
		case r.URL.Path == "/empty":
			fmt.Fprint(w, `[]`)
		case r.URL.Path == "/orders/17":
			fmt.Fprint(w, `{"id": 17, "what": "teapot", "by": "ann"}`)
		default:
			w.WriteHeader(404)
		}
	}
	var log []string
	l := &access.LoginSteps{Path: "/login" + q, Format: "form", Fields: map[string]string{"u": "{user}", "p": "{password}"}}
	out, _ := serve(t, Options{Map: access.Map{Login: l}, A: Account{User: "ann", Password: "1"}, B: Account{User: "ben", Password: "2"}, Log: func(s string) { log = append(log, s) }}, app,
		access.Route{Method: "GET", Path: "/orders/{id}" + q, Example: "/orders/17" + q, Who: access.Owner},
		access.Route{Method: "GET", Path: "/a/{id}", List: "/broken" + q, Who: access.Owner},
		access.Route{Method: "GET", Path: "/b/{id}", List: "/empty" + q, Who: access.Owner},
		access.Route{Method: "GET", Path: "/bad%zz" + q, Who: access.Login})
	all := strings.Join(log, "\n") + out.text()
	for _, want := range []string{"GET /login: 200", "GET /orders/17: 200", "the list /broken", "found in /empty", "/bad%zz"} {
		if !strings.Contains(all, want) {
			t.Errorf("nothing says %q", want)
		}
	}
	if strings.Contains(all, "private") {
		t.Errorf("a query was shown:\n%s", all)
	}
}
