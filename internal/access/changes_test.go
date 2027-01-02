package access

import (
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
