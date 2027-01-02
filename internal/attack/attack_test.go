package attack

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// app turns a handler into a Send, and records a fake callback.
type app struct {
	handle func(r Request) Reply
	hits   map[string]bool
}

func (a *app) send(_ context.Context, r Request) Reply { return a.handle(r) }
func (a *app) URL(id string) string                    { return "http://127.0.0.1:9/" + id }
func (a *app) Seen(id string) bool                     { return a.hits[id] }

func html(status int, body string) Reply {
	return Reply{Status: status, Body: []byte(body), Headers: http.Header{"Content-Type": {"text/html"}}}
}

func run(t *testing.T, in access.Input, value string, handle func(Request) Reply) ([]model.Finding, map[string]string) {
	t.Helper()
	a := &app{handle: handle, hits: map[string]bool{}}
	base := Request{Method: "GET", Path: "/item/17", Headers: map[string]string{}}
	return Run(context.Background(), a.send, Spot{Base: base, In: in, Value: value}, a)
}

func ids(found []model.Finding) string {
	var s []string
	for _, f := range found {
		s = append(s, f.Class+":"+string(f.Confidence))
	}
	return strings.Join(s, " ")
}

func q(name string) access.Input { return access.Input{Name: name, Place: "query"} }

func has(found []model.Finding, class string) model.Confidence {
	for _, f := range found {
		if f.Class == class {
			return f.Confidence
		}
	}
	return ""
}

// attacked returns the value of the query input, or "" .
func attacked(r Request, name string) string {
	_, raw, _ := strings.Cut(r.Path, "?")
	v, _ := parseQuery(raw)
	return v.Get(name)
}

func TestSQLInjection(t *testing.T) {
	// A vulnerable app: with AND, a true condition gives the normal answer and a false
	// one gives nothing, as a real boolean-blind injection does.
	rows := strings.Repeat("row ", 40)
	vuln := func(r Request) Reply {
		a := attacked(r, "q")
		switch {
		case strings.Contains(a, "1'='2") || strings.Contains(a, "1=2"):
			return html(200, "")
		default: // the normal term, and any always-true condition
			return html(200, rows)
		}
	}
	found, _ := run(t, q("q"), "tea", vuln)
	if has(found, "B1") != model.Confirmed {
		t.Errorf("vulnerable: %q", ids(found))
	}
	// A safe app ignores the punctuation and always answers the same.
	safe := func(r Request) Reply { return html(200, "row row") }
	if found, _ := run(t, q("q"), "tea", safe); has(found, "B1") != "" {
		t.Errorf("safe: %q", ids(found))
	}
	// An app that only errors gives LIKELY, not CONFIRMED.
	erroring := func(r Request) Reply {
		if strings.Contains(attacked(r, "q"), "'") {
			return html(200, "You have an error in your SQL syntax near ''")
		}
		return html(200, "row row")
	}
	if found, _ := run(t, q("q"), "tea", erroring); has(found, "B1") != model.Likely {
		t.Errorf("erroring: %q", ids(found))
	}
}

func TestCommandInjection(t *testing.T) {
	calc := regexp.MustCompile(`expr (\d+) \\\* (\d+)`)
	vuln := func(r Request) Reply {
		a := attacked(r, "q")
		if m := calc.FindStringSubmatch(a); m != nil {
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			return html(200, "result: "+strconv.Itoa(x*y))
		}
		return html(200, "ran nothing")
	}
	if found, _ := run(t, q("q"), "x", vuln); has(found, "B2") != model.Confirmed {
		t.Errorf("command: %q", ids(found))
	}
	// The payload itself contains 7 and 13, so an app that only echoes is not flagged.
	echo := func(r Request) Reply { return html(200, "you said "+attacked(r, "q")) }
	if found, _ := run(t, q("q"), "x", echo); has(found, "B2") != "" {
		t.Errorf("echo: %q", ids(found))
	}
}

func TestCommandDelay(t *testing.T) {
	vuln := func(r Request) Reply {
		a := attacked(r, "q")
		if i := strings.Index(a, "sleep "); i >= 0 {
			return Reply{Status: 200, Took: 3 * time.Second}
		}
		return Reply{Status: 200, Took: 5 * time.Millisecond}
	}
	if found, _ := run(t, q("q"), "x", vuln); has(found, "B2") != model.Confirmed {
		t.Errorf("delay: %q", ids(found))
	}
	// A slow app must not be read as a time-based injection.
	slow := func(r Request) Reply { return Reply{Status: 200, Took: 4 * time.Second} }
	if found, _ := run(t, q("q"), "x", slow); has(found, "B2") != "" {
		t.Errorf("slow app: %q", ids(found))
	}
}

func TestTemplateInjection(t *testing.T) {
	tmpl := regexp.MustCompile(`(\d+)\*(\d+)`)
	vuln := func(r Request) Reply {
		a := attacked(r, "q")
		a = tmpl.ReplaceAllStringFunc(a, func(e string) string {
			m := tmpl.FindStringSubmatch(e)
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			return strconv.Itoa(x * y)
		})
		// strip the surrounding template punctuation so the raw syntax is gone
		a = strings.NewReplacer("${", "", "}", "", "{{", "", "}}", "", "<%=", "", "%>", "", "#{", "").Replace(a)
		return html(200, "Hello "+a)
	}
	if found, _ := run(t, q("q"), "x", vuln); has(found, "B3") != model.Confirmed {
		t.Errorf("template: %q", ids(found))
	}
}

func TestReflectedXSS(t *testing.T) {
	reflect := func(r Request) Reply { return html(200, "You searched for "+attacked(r, "q")) }
	if found, _ := run(t, q("q"), "x", reflect); has(found, "B4") != model.Likely {
		t.Errorf("reflected: %q", ids(found))
	}
	escaped := func(r Request) Reply {
		return html(200, "You searched for "+strings.ReplaceAll(attacked(r, "q"), "<", "&lt;"))
	}
	if found, _ := run(t, q("q"), "x", escaped); has(found, "B4") != "" {
		t.Errorf("escaped: %q", ids(found))
	}
	asJSON := func(r Request) Reply {
		return Reply{Status: 200, Body: []byte(attacked(r, "q")), Headers: http.Header{"Content-Type": {"application/json"}}}
	}
	if found, _ := run(t, q("q"), "x", asJSON); has(found, "B4") != "" {
		t.Errorf("json is not a browser: %q", ids(found))
	}
}

func TestPathTraversal(t *testing.T) {
	vuln := func(r Request) Reply {
		a := attacked(r, "file")
		if strings.Contains(a, "etc/passwd") || strings.Contains(a, "etc%2fpasswd") {
			return html(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
		}
		return html(200, "a file")
	}
	if found, _ := run(t, access.Input{Name: "file", Place: "query"}, "notes.txt", vuln); has(found, "B6") != model.Confirmed {
		t.Errorf("traversal: %q", ids(found))
	}
}

func TestServerSideRequest(t *testing.T) {
	var a *app
	handle := func(r Request) Reply {
		u := attacked(r, "url")
		if strings.HasPrefix(u, "http://127.0.0.1:9/") {
			a.hits[strings.TrimPrefix(u, "http://127.0.0.1:9/")] = true // the app fetched it
		}
		return html(200, "done")
	}
	a = &app{handle: handle, hits: map[string]bool{}}
	base := Request{Method: "GET", Path: "/fetch", Headers: map[string]string{}}
	found, _ := Run(context.Background(), a.send, Spot{Base: base, In: access.Input{Name: "url", Place: "query"}}, a)
	if has(found, "B7") != model.Confirmed {
		t.Errorf("ssrf: %q", ids(found))
	}
	// With no callback (a remote server), B7 is not tested, not a finding.
	found2, not := Run(context.Background(), a.send, Spot{Base: base, In: access.Input{Name: "url", Place: "query"}}, nil)
	if len(found2) != 0 || not["B7"] == "" {
		t.Errorf("remote: %q %v", ids(found2), not)
	}
}

// B10 header injection cannot be sent through the real client, so it is reported as not tested.
func TestHeaderInjectionNotTested(t *testing.T) {
	plain := func(r Request) Reply { return html(200, "ok") }
	found, not := run(t, access.Input{Name: "X-Region", Place: "header"}, "eu", plain)
	if has(found, "B10") != "" || not["B10"] == "" {
		t.Errorf("B10 should be not-tested: %q %v", ids(found), not)
	}
}

func TestOpenRedirect(t *testing.T) {
	vuln := func(r Request) Reply {
		to := attacked(r, "next")
		return Reply{Status: 302, Headers: http.Header{"Location": {to}}}
	}
	if found, _ := run(t, access.Input{Name: "next", Place: "query"}, "/home", vuln); has(found, "B12") != model.Confirmed {
		t.Errorf("redirect: %q", ids(found))
	}
	// A redirect that stays on the site is fine.
	safe := func(r Request) Reply { return Reply{Status: 302, Headers: http.Header{"Location": {"/home"}}} }
	if found, _ := run(t, access.Input{Name: "next", Place: "query"}, "/home", safe); has(found, "B12") != "" {
		t.Errorf("safe redirect: %q", ids(found))
	}
}

func TestSetPlacesInput(t *testing.T) {
	base := Request{Method: "POST", Path: "/a/17?q=old", Headers: map[string]string{"Cookie": "sid=1; theme=dark"}, Body: []byte(`{"q":"old","keep":1}`)}
	for _, c := range []struct {
		place, name, want string
	}{
		{"query", "q", "/a/17?q=NEW"},
		{"path", "", "/a/NEW?q=old"},
		{"cookie", "theme", "sid=1; theme=NEW"},
	} {
		s := Spot{Base: base, In: access.Input{Name: c.name, Place: c.place}, Value: "17"}
		r := s.set("NEW")
		got := r.Path
		if c.place == "cookie" {
			got = r.Headers["Cookie"]
		}
		if c.place == "query" && got != c.want {
			t.Errorf("%s: %q", c.place, got)
		}
		if c.place == "path" && got != c.want {
			t.Errorf("%s: %q", c.place, got)
		}
		if c.place == "cookie" && !strings.Contains(got, "theme=NEW") {
			t.Errorf("%s: %q", c.place, got)
		}
	}
	s := Spot{Base: base, In: access.Input{Name: "q", Place: "json"}}
	if r := s.set("NEW"); !strings.Contains(string(r.Body), `"q":"NEW"`) || !strings.Contains(string(r.Body), `"keep":1`) {
		t.Errorf("json: %s", r.Body)
	}
}

// A safe app whose page merely contains "91" must not be called command/template injection.
func TestNoFalseCommandOrTemplate(t *testing.T) {
	static := func(r Request) Reply { return html(200, "Order #1991, total 91.00 EUR, since 2019") }
	found, _ := run(t, q("q"), "x", static)
	if has(found, "B2") != "" || has(found, "B3") != "" {
		t.Errorf("static 91 page flagged: %q", ids(found))
	}
}

// SQL injection is CONFIRMED only when the true condition looks like the normal page
// and the false one diverges. An app that just answers differently is not enough.
func TestSQLNeedsBaseline(t *testing.T) {
	// true condition returns a big page unlike the normal one: not proof of SQLi.
	odd := func(r Request) Reply {
		a := attacked(r, "q")
		switch {
		case strings.Contains(a, "1'='1") || strings.Contains(a, "1=1"):
			return html(200, strings.Repeat("x", 800))
		case strings.Contains(a, "1'='2") || strings.Contains(a, "1=2"):
			return html(200, "")
		default:
			return html(200, "row row")
		}
	}
	if found, _ := run(t, q("q"), "tea", odd); has(found, "B1") != "" {
		t.Errorf("true unlike normal must not confirm: %q", ids(found))
	}
}

// A slow app whose time does not grow with the payload is not a time-based injection.
func TestSlowAppIsNotTimed(t *testing.T) {
	calls := 0
	varying := func(r Request) Reply {
		calls++
		d := 2600 * time.Millisecond
		if calls%4 == 0 {
			d = 10 * time.Millisecond // one quick answer among slow ones
		}
		return Reply{Status: 200, Took: d}
	}
	if found, _ := run(t, q("q"), "x", varying); has(found, "B2") != "" {
		t.Errorf("slow app flagged as timed: %q", ids(found))
	}
}
