package access

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The paths and names of the change tests are sent as written, so a mistake must be
// found before anything is sent.
func TestChangeFieldsAreChecked(t *testing.T) {
	check := func(name string, m Map, want string) {
		t.Helper()
		err := m.Check()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	route := func(hook *Webhook, c Check) Map {
		return Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Webhook: hook, Result: &c}}}
	}
	flow := func(c Check, paths ...string) Map {
		f := Flow{Name: "f", Result: c}
		for _, p := range paths {
			f.Steps = append(f.Steps, Step{Method: "POST", Path: p})
		}
		return Map{Flows: []Flow{f}}
	}
	role := Check{Path: "/me", Field: "role"}
	check("good flow", flow(role, "/a", "/b"), "")
	check("one step", flow(role, "/a"), "two steps")
	check("names in a step", flow(role, "/a", "/b/{id}"), "{names}")
	check("names in a flow result", flow(Check{Path: "/me/{id}", Field: "role"}, "/a", "/b"), "{names}")
	check("names in a result", route(nil, Check{Path: "/me/{id}", Field: "role"}), "{names}")
	check("names in a webhook", route(&Webhook{Path: "/hook/{id}"}, role), "{names}")
	check("allowed with text", route(nil, Check{Path: "/me", Text: "paid", Allowed: 2}), "")
	check("allowed with a field", route(nil, Check{Path: "/me", Field: "count", Allowed: 2}), "allowed")
	for _, h := range []string{"", "X-Signature", "Stripe-Signature", "Authorization"} {
		check("header "+h, route(&Webhook{Path: "/hook", SignatureHeader: h}, role), "")
	}
	for _, h := range []string{"X Signature", "X-Sig:", "X-Sig\r\nCookie", "Host", "content-length", "Transfer-Encoding", "é"} {
		check("header "+h, route(&Webhook{Path: "/hook", SignatureHeader: h}, role), "signature_header")
	}
}

func TestHelpExplainsFlows(t *testing.T) {
	if all := strings.Join(help, "\n"); !strings.Contains(all, "clean state") || !strings.Contains(all, "two steps") {
		t.Error("the help must say that a flow starts from a clean state and needs two steps")
	}
}

// An expected value must be one that a page can show, and needs a field to look in.
func TestBecomesIsChecked(t *testing.T) {
	for becomes, want := range map[string]string{
		`"paid"`: "", `true`: "", `3`: "",
		`""`: "becomes", `" "`: "becomes", `null`: "becomes", `{"a": 1}`: "becomes", `["paid"]`: "becomes",
	} {
		file := filepath.Join(t.TempDir(), FileName)
		os.WriteFile(file, []byte(`{"routes": [{"method": "POST", "path": "/a", "who": "login", "result": {"path": "/b", "field": "status", "becomes": `+becomes+`}}]}`), 0o644)
		m, _, err := Load(file)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", becomes, err, want)
		}
		if want != "" {
			continue
		}
		if err := m.Save(file); err != nil {
			t.Error(err)
		}
		if again, _, err := Load(file); err != nil || string(again.Routes[0].Result.Becomes) != becomes {
			t.Errorf("%s was not kept: %v", becomes, err)
		}
	}
	m := Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Result: &Check{Path: "/b", Text: "paid", Becomes: []byte(`"paid"`)}}}}
	if err := m.Check(); err == nil || !strings.Contains(err.Error(), "becomes") {
		t.Errorf("becomes with text: %v", err)
	}
}

func TestHelpExplainsChangeTests(t *testing.T) {
	all := strings.Join(help, "\n")
	for _, want := range []string{"becomes", "LIKELY", "sends the request twice", "really sent", "second run"} {
		if !strings.Contains(all, want) {
			t.Errorf("the help does not say %q", want)
		}
	}
}

// A hidden field that changes the request method could turn a login into a delete.
func TestLoginNeverChangesTheMethod(t *testing.T) {
	l := LoginSteps{Path: "/login", Format: "form", Fields: map[string]string{"u": "{user}", "p": "{password}"}}
	for _, name := range []string{"_method", "_METHOD", "X-HTTP-Method-Override", "x-http-method", "X-Method-Override", "http_method", "methodOverride", "method_override", "__method", "form[_method]"} {
		body, _ := l.Body([]byte(`<input type="hidden" name="`+name+`" value="DELETE"><input type="hidden" name="csrf" value="t">`), "ann", "pw")
		v, _ := url.ParseQuery(string(body))
		if v.Has(name) || v.Get("csrf") != "t" || v.Get("u") != "ann" {
			t.Errorf("%s: sent %s", name, body)
		}
	}
	// A plain "method" is dropped only if it names a request method.
	for value, want := range map[string]bool{"delete": false, "PUT": false, "password": true} {
		body, _ := l.Body([]byte(`<input type="hidden" name="method" value="`+value+`">`), "ann", "pw")
		if v, _ := url.ParseQuery(string(body)); v.Has("method") != want {
			t.Errorf("method=%s: sent %s", value, body)
		}
	}
}

// Some frameworks turn a POST into a DELETE when a field says so. Nothing is ever deleted.
func TestMapCannotAskForADeletion(t *testing.T) {
	const bad = `{"item": [{"_Method": "delete"}]}`
	for name, c := range map[string]struct {
		m  Map
		ok bool
	}{
		"route body":    {Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Body: []byte(bad)}}}, false},
		"route path":    {Map{Routes: []Route{{Method: "POST", Path: "/a?_method=DELETE", Who: Login}}}, false},
		"route example": {Map{Routes: []Route{{Method: "POST", Path: "/{id}", Example: "/1?x=1&%5Fmethod=Delete", Who: Login}}}, false},
		"list":          {Map{Routes: []Route{{Method: "GET", Path: "/a", List: "/a?_method=delete", Who: Login}}}, false},
		"result":        {Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Result: &Check{Path: "/a?_method=delete", Field: "x"}}}}, false},
		"webhook body":  {Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Webhook: &Webhook{Path: "/h", Body: []byte(bad)}}}}, false},
		"webhook path":  {Map{Routes: []Route{{Method: "POST", Path: "/a", Who: Login, Webhook: &Webhook{Path: "/h?_method=delete"}}}}, false},
		"step body":     {Map{Flows: []Flow{{Name: "f", Steps: []Step{{Method: "GET", Path: "/a"}, {Method: "POST", Path: "/b", Body: []byte(bad)}}, Result: Check{Path: "/r", Text: "x"}}}}, false},
		"step path":     {Map{Flows: []Flow{{Name: "f", Steps: []Step{{Method: "GET", Path: "/a"}, {Method: "POST", Path: "/b?_method=delete"}}, Result: Check{Path: "/r", Text: "x"}}}}, false},
		"login path":    {Map{Login: &LoginSteps{Path: "/login?_method=delete", Format: "json", Fields: map[string]string{"u": "{user}", "p": "{password}"}}}, false},
		"login field":   {Map{Login: &LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"u": "{user}", "p": "{password}", "_method": "DELETE"}}}, false},
		"other values":  {Map{Routes: []Route{{Method: "POST", Path: "/a?_method=PUT&q=delete", Who: Login, Body: []byte(`{"_method": "patch", "method": "card", "note": "delete"}`)}}}, true},
	} {
		err := c.m.Check()
		if c.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), "deleted") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
