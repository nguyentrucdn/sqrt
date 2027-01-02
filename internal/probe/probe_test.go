package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(int)               {}
func (s *sink) ids() string {
	var out []string
	for _, f := range s.findings {
		out = append(out, f.Class+" "+strings.SplitN(f.Evidence, ":", 2)[0]+" "+string(f.Confidence))
	}
	slices.Sort(out)
	return strings.Join(out, "|")
}
func (s *sink) text() string { b, _ := json.Marshal(s.coverage); return string(b) }

var owners = map[string]string{"17": "alice", "18": "bob", "19": "alice"}

// shop is an app with one right and many wrong ways to answer.
func shop(hits *[]string) http.Handler {
	notes := map[string]string{"17": "buy milk", "18": "call mum", "19": "gym"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits = append(*hits, r.Method+" "+r.URL.Path)
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if c, err := r.Cookie("sid"); err == nil {
			user = c.Value
		}
		part := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		kind, id := part[0], ""
		if len(part) > 1 {
			id = part[1]
		}
		item := fmt.Sprintf(`{"id": %s, "note": %q, "owner": %q, "asked": %d}`, id, notes[id], owners[id], len(*hits))
		page := func(s string) {
			fmt.Fprintf(w, "<html><script>var x='secret'</script><h1>Shop</h1><p>Hello %s</p>%s</html>", user, s)
		}
		deny := func(code int) { http.Error(w, `{"error": "no such thing"}`, code) }
		switch {
		case kind == "login" && r.Method == "GET":
			http.SetCookie(w, &http.Cookie{Name: "csrf", Value: "c1"})
			io.WriteString(w, `<form><input type="hidden" name="_csrf" value="t&amp;1"><input name="email"></form>`)
		case kind == "login":
			c, _ := r.Cookie("csrf")
			if r.FormValue("_csrf") != "t&1" || c == nil || r.FormValue("password") != "pw-"+r.FormValue("email") {
				deny(422)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: r.FormValue("email")})
			http.Redirect(w, r, "/", 302)
		case kind == "token":
			var v map[string]string
			json.NewDecoder(r.Body).Decode(&v)
			fmt.Fprintf(w, `{"data": {"access": %q}}`, v["name"])
		case kind == "public":
			io.WriteString(w, `{"price": 5, "name": "tea"}`)
		case kind == "anyone" && id != "":
			io.WriteString(w, item)
		case user == "":
			if kind == "shell" { // a page that always answers 200
				page("Please log in")
				return
			}
			deny(401)
		case id == "" && slices.Contains([]string{"good", "bad", "soft", "anyone", "part", "edit", "safe-edit"}, kind):
			var out []string
			for _, i := range []string{"17", "18", "19"} {
				if owners[i] == user {
					out = append(out, `{"id": `+i+`}`)
				}
			}
			fmt.Fprintf(w, `{"items": [%s]}`, strings.Join(out, ","))
		case kind == "shared" && id == "":
			io.WriteString(w, `[{"id": 17}, {"id": 18}]`)
		case kind == "html" && id == "":
			for i, o := range map[string]string{"17": "alice", "18": "bob"} {
				if o == user {
					page(`<a href="/html/new">New</a> <a href="/html/` + i + `">note</a>`)
				}
			}
		case kind == "admin":
			page("All users: alice bob carol, revenue 12345")
		case kind == "panel" && user != "root":
			page("Ordinary people cannot use this")
		case kind == "panel":
			page("Revenue 99999 churn 7%")
		case kind == "me":
			fmt.Fprintf(w, `{"email": "%s@example.com"}`, user)
		case notes[id] == "":
			if kind == "html" {
				w.WriteHeader(404)
				page("Nothing here")
				return
			}
			deny(404)
		case r.Method == "PATCH":
			if kind == "edit" || owners[id] == user {
				var v map[string]string
				json.NewDecoder(r.Body).Decode(&v)
				notes[id] = v["note"]
			}
			io.WriteString(w, "{}")
		case kind == "html":
			page("Note: " + notes[id] + " written by " + owners[id] + " on Monday morning")
		case owners[id] == user || kind == "bad" || kind == "shared" || kind == "edit":
			io.WriteString(w, item)
		case kind == "soft":
			fmt.Fprintf(w, `{"id": %s, "error": "not yours"}`, id) // refuses with 200
		case kind == "part":
			fmt.Fprintf(w, `{"id": %s, "owner": %q, "x": 1}`, id, owners[id])
		default:
			deny(403)
		}
	})
}

func run(t *testing.T, o Options, routes ...access.Route) (*sink, []string) {
	t.Helper()
	var hits []string
	s := httptest.NewServer(shop(&hits))
	defer s.Close()
	c, err := guard.Local(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	o.Client = guard.QuickForTest(c)
	o.Map.Routes = routes
	if o.A.empty() {
		o.A, o.B = Account{Token: "alice"}, Account{Token: "bob"}
	}
	out := &sink{}
	if err := Run(context.Background(), o, out); err != nil {
		t.Fatal(err)
	}
	return out, hits
}

func owned(kind string) access.Route {
	return access.Route{Method: "GET", Path: "/" + kind + "/{id}", Who: access.Owner, List: "/" + kind}
}

func TestOwnership(t *testing.T) {
	for kind, want := range map[string]string{
		"bad": "A1 GET /bad/{id} LIKELY", "anyone": "A3 GET /anyone/{id} LIKELY", "html": "A1 GET /html/{id} LIKELY",
		"good": "", "soft": "", "shared": "", "part": "",
	} {
		out, _ := run(t, Options{}, owned(kind))
		if got := out.ids(); got != want {
			t.Errorf("%s: %q, want %q\n%s", kind, got, want, out.text())
		}
	}
	r := owned("anyone")
	r.List, r.Example = "", "/anyone/17"
	if out, _ := run(t, Options{Map: access.Map{Confirmed: true}}, r); out.ids() != "A3 GET /anyone/{id} CONFIRMED" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
	if out, _ := run(t, Options{}, owned("shared")); !strings.Contains(out.text(), "also shown to user B") {
		t.Errorf("%s", out.text())
	}
	if out, _ := run(t, Options{}, owned("part")); !strings.Contains(out.text(), "Is that intended") {
		t.Errorf("%s", out.text())
	}
}

func TestUsersAndAdmins(t *testing.T) {
	me := access.Route{Method: "GET", Path: "/me", Who: access.Login}
	open := access.Route{Method: "GET", Path: "/public", Who: access.Login}
	shell := access.Route{Method: "GET", Path: "/shell/17", Who: access.Login}
	if out, _ := run(t, Options{}, me, open, shell); out.ids() != "A3 GET /public LIKELY" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
	admin := access.Route{Method: "GET", Path: "/admin", Who: access.Admin}
	panel := access.Route{Method: "GET", Path: "/panel", Who: access.Admin}
	if out, _ := run(t, Options{Map: access.Map{Confirmed: true}, Admin: Account{Token: "root"}}, admin, panel); out.ids() != "A2 GET /admin CONFIRMED" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
	if out, _ := run(t, Options{Map: access.Map{Confirmed: true}}, admin); out.ids() != "A2 GET /admin LIKELY" {
		t.Errorf("%s %s", out.ids(), out.text())
	}
}

func TestChangesNeedPermission(t *testing.T) {
	r := access.Route{Method: "PATCH", Path: "/edit/{id}", Who: access.Owner, List: "/edit", Body: json.RawMessage(`{"note": "changed by B"}`)}
	safe := r
	safe.Path, safe.List = "/safe-edit/{id}", "/safe-edit"
	del := access.Route{Method: "DELETE", Path: "/edit/{id}", Who: access.Owner, List: "/edit"}
	out, hits := run(t, Options{}, r, del, access.Route{Method: "GET", Path: "/edit/17/delete", Who: access.Login})
	for _, h := range hits {
		if !strings.HasPrefix(h, "GET") || strings.Contains(h, "delete") {
			t.Errorf("sent %s", h)
		}
	}
	if len(out.findings) != 0 || !strings.Contains(out.text(), "--allow-writes") || !strings.Contains(out.text(), "no route could be tested") {
		t.Errorf("%s", out.text())
	}
	out, hits = run(t, Options{Writes: true}, r, safe, del)
	if out.ids() != "A1 PATCH /edit/{id} LIKELY" || slices.ContainsFunc(hits, func(h string) bool { return strings.HasPrefix(h, "DELETE") }) {
		t.Errorf("%s %v", out.ids(), hits)
	}
}

func TestLogins(t *testing.T) {
	a, b := Account{User: "alice", Password: "pw-alice"}, Account{User: "bob", Password: "pw-bob"}
	form := &access.LoginSteps{Path: "/login", Format: "form", Fields: map[string]string{"email": "{user}", "password": "{password}"}}
	token := &access.LoginSteps{Path: "/token", Format: "json", Fields: map[string]string{"name": "{user}", "password": "{password}"}, Token: "access"}
	for _, l := range []*access.LoginSteps{form, token} {
		var log []string
		out, _ := run(t, Options{Map: access.Map{Login: l}, A: a, B: b, Log: func(s string) { log = append(log, s) }}, owned("bad"), owned("good"))
		if out.ids() != "A1 GET /bad/{id} LIKELY" || len(log) == 0 || strings.Contains(strings.Join(log, ""), "pw-") {
			t.Errorf("%s %s %v", out.ids(), out.text(), log)
		}
	}
	if out, _ := run(t, Options{A: Account{Cookie: "sid=alice"}, B: Account{Cookie: "sid=bob"}}, owned("bad")); out.ids() != "A1 GET /bad/{id} LIKELY" {
		t.Errorf("%s", out.ids())
	}
	var hits []string
	s := httptest.NewServer(shop(&hits))
	defer s.Close()
	c, _ := guard.Local(s.URL)
	guard.QuickForTest(c)
	for name, o := range map[string]Options{
		"wrong password": {Map: access.Map{Login: form}, A: a, B: Account{User: "bob", Password: "pw-wrong"}},
		"no login steps": {A: a, B: b},
		"same user":      {A: a, B: a},
		"no users":       {},
	} {
		o.Client = c
		if err := Run(context.Background(), o, &sink{}); err == nil || strings.Contains(err.Error(), "pw-") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIDs(t *testing.T) {
	for body, want := range map[string]string{
		`[{"id": 9007199254740993}, {"id": "b c"}]`:                         "9007199254740993,b c",
		`{"data": {"orders": [{"orderId": "x1", "id": 5}]}, "total": 1}`:    "x1",
		`{"edges": [{"node": {"id": "n1"}}]}`:                               "n1",
		`<a href="/orders/7?x=1">a</a><a href='/orders/new'>b</a> /orders/`: "7",
		`[1, 2]`: "", ``: "",
	} {
		if got := strings.Join(ids([]byte(body), access.Route{Path: "/orders/{orderId}"}), ","); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}
