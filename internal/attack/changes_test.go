package attack

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

func reply(body string) Reply { return Reply{Status: 200, Body: []byte(body)} }

func TestChangedField(t *testing.T) {
	c := access.Check{Path: "/profile", Field: "role"}
	before := reply(`{"name":"Ann","role":"user"}`)
	after := reply(`{"name":"Ann","role":"admin"}`)
	if !changed(before, after, c) {
		t.Error("a changed field was not noticed")
	}
	if changed(before, before, c) {
		t.Error("an unchanged field was called a change")
	}
	// A nested field is found too.
	c2 := access.Check{Path: "/x", Field: "status"}
	if !changed(reply(`{"order":{"status":"open"}}`), reply(`{"order":{"status":"paid"}}`), c2) {
		t.Error("a nested field change was missed")
	}
}

func TestChangedText(t *testing.T) {
	c := access.Check{Path: "/status", Text: "paid"}
	if !changed(reply(`{"status":"empty"}`), reply(`{"status":"paid"}`), c) {
		t.Error("text that appeared was not noticed")
	}
	if changed(reply(`already paid`), reply(`already paid`), c) {
		t.Error("text present before and after is not a change")
	}
	// Allowed tolerates that many extra occurrences (for the race test).
	c.Allowed = 1
	if changed(reply(``), reply(`paid`), c) {
		t.Error("one change within the allowance should not count")
	}
	if !changed(reply(``), reply(`paid paid`), c) {
		t.Error("more than the allowance should count")
	}
}

func runChanges(t *testing.T, ch Changes, handle func(Request) Reply) []model.Finding {
	t.Helper()
	a := &app{handle: handle, hits: map[string]bool{}}
	found, _, _ := RunChanges(context.Background(), a.send, ch)
	return found
}

func TestMassAssignment(t *testing.T) {
	route := access.Route{Method: "POST", Path: "/profile/update", Who: access.Login,
		Body: mustJSON(`{"name":"Ann"}`), Result: &access.Check{Path: "/profile", Field: "role"}}
	ch := Changes{Routes: []access.Route{route}}

	// Vulnerable: the update copies any field sent, so an added role takes effect.
	role := "user"
	vuln := func(r Request) Reply {
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.Path, "/profile"):
			return reply(`{"name":"Ann","role":"` + role + `"}`)
		case r.Method == "POST" && r.Path == "/profile/update":
			var m map[string]any
			json.Unmarshal(r.Body, &m)
			if v, ok := m["role"].(string); ok {
				role = v
			}
			return reply(`{"ok":true}`)
		}
		return Reply{Status: 404}
	}
	if found := runChanges(t, ch, vuln); has(found, "A5") != model.Confirmed {
		t.Errorf("vulnerable A5: %q", ids(found))
	}

	// Safe: only the name is accepted, the added role is ignored.
	role = "user"
	safe := func(r Request) Reply {
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.Path, "/profile"):
			return reply(`{"name":"Ann","role":"` + role + `"}`)
		case r.Method == "POST" && r.Path == "/profile/update":
			return reply(`{"ok":true}`)
		}
		return Reply{Status: 404}
	}
	if found := runChanges(t, ch, safe); has(found, "A5") != "" {
		t.Errorf("safe A5: %q", ids(found))
	}
}

func TestSkippedStep(t *testing.T) {
	flow := access.Flow{Name: "checkout", Steps: []access.Step{
		{Method: "POST", Path: "/cart/add", Body: mustJSON(`{"item":"1"}`)},
		{Method: "POST", Path: "/checkout/pay"},
	}, Result: access.Check{Path: "/checkout/status", Field: "status", Becomes: mustJSON(`"paid"`)}}
	ch := Changes{Flows: []access.Flow{flow}}

	// Vulnerable: paying works even though the cart step was skipped.
	status := "empty"
	vuln := func(r Request) Reply {
		switch {
		case r.Path == "/checkout/status":
			return reply(`{"status":"` + status + `"}`)
		case r.Path == "/checkout/pay":
			status = "paid"
			return reply(`{"ok":true}`)
		}
		return reply(`{}`)
	}
	if found := runChanges(t, ch, vuln); has(found, "A10") != model.Confirmed {
		t.Errorf("vulnerable A10: %q", ids(found))
	}

	// Safe: paying requires the cart step, which was skipped, so nothing happens.
	status = "empty"
	cart := false
	safe := func(r Request) Reply {
		switch {
		case r.Path == "/checkout/status":
			return reply(`{"status":"` + status + `"}`)
		case r.Path == "/cart/add":
			cart = true
			return reply(`{"ok":true}`)
		case r.Path == "/checkout/pay":
			if cart {
				status = "paid"
			}
			return reply(`{"ok":true}`)
		}
		return reply(`{}`)
	}
	if found := runChanges(t, ch, safe); has(found, "A10") != "" {
		t.Errorf("safe A10: %q", ids(found))
	}
}

func TestForgedWebhook(t *testing.T) {
	route := access.Route{Method: "POST", Path: "/webhook/pay", Who: access.Public,
		Webhook: &access.Webhook{Path: "/webhook/pay", Body: mustJSON(`{"amount":1}`), SignatureHeader: "X-Signature"},
		Result:  &access.Check{Path: "/webhook/status", Field: "status", Becomes: mustJSON(`"received"`)}}
	ch := Changes{Routes: []access.Route{route}}

	// Vulnerable: the webhook is processed without a valid signature.
	status := "none"
	vuln := func(r Request) Reply {
		switch r.Path {
		case "/webhook/status":
			return reply(`{"status":"` + status + `"}`)
		case "/webhook/pay":
			status = "received"
			return reply(`{"ok":true}`)
		}
		return reply(`{}`)
	}
	if found := runChanges(t, ch, vuln); has(found, "H3") != model.Confirmed {
		t.Errorf("vulnerable H3: %q", ids(found))
	}

	// Safe: only the correct signature is accepted, which sqrt does not have.
	status = "none"
	safe := func(r Request) Reply {
		switch r.Path {
		case "/webhook/status":
			return reply(`{"status":"` + status + `"}`)
		case "/webhook/pay":
			if r.Headers["X-Signature"] == "the-real-secret" {
				status = "received"
			}
			return reply(`{"ok":true}`)
		}
		return reply(`{}`)
	}
	if found := runChanges(t, ch, safe); has(found, "H3") != "" {
		t.Errorf("safe H3: %q", ids(found))
	}
}

func TestAttemptLimit(t *testing.T) {
	old := attemptGap
	attemptGap = 0
	defer func() { attemptGap = old }()
	login := &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"user": "{user}", "password": "{password}"}}
	ch := Changes{Login: login, UserA: "ann", UserB: "ben"}

	// Vulnerable: every wrong password is refused the same way, with no lockout.
	vuln := func(r Request) Reply {
		if strings.Contains(string(r.Body), `"ann"`) {
			t.Error("the attempt-limit test must never use user A")
		}
		return Reply{Status: 401, Body: []byte("wrong")}
	}
	if found := runChanges(t, ch, vuln); has(found, "A6") != model.Likely {
		t.Errorf("vulnerable A6: %q", ids(found))
	}

	// Safe: after a few tries the account is locked, so the answers change.
	tries := 0
	safe := func(r Request) Reply {
		tries++
		if tries > 3 {
			return Reply{Status: 429, Body: []byte("too many")}
		}
		return Reply{Status: 401, Body: []byte("wrong")}
	}
	if found := runChanges(t, ch, safe); has(found, "A6") != "" {
		t.Errorf("safe A6: %q", ids(found))
	}
}

// The attempt-limit test must be the last thing the run does.
func TestA6RunsLast(t *testing.T) {
	old := attemptGap
	attemptGap = 0
	defer func() { attemptGap = old }()
	var order []string
	handle := func(r Request) Reply {
		if r.Method != "GET" {
			order = append(order, r.Path)
		}
		switch {
		case strings.HasPrefix(r.Path, "/profile"):
			return reply(`{"role":"user"}`)
		case strings.Contains(r.Path, "status"):
			return reply(`{"status":"none"}`)
		}
		return reply(`{}`)
	}
	ch := Changes{
		Routes: []access.Route{
			{Method: "POST", Path: "/profile/update", Body: mustJSON(`{"name":"Ann"}`), Result: &access.Check{Path: "/profile", Field: "role"}},
			{Method: "POST", Path: "/webhook/pay", Webhook: &access.Webhook{Path: "/webhook/pay"}, Result: &access.Check{Path: "/webhook/status", Field: "status"}},
		},
		Flows: []access.Flow{{Name: "f", Steps: []access.Step{{Method: "POST", Path: "/checkout/pay"}}, Result: access.Check{Path: "/checkout/status", Field: "status"}}},
		Login: &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"user": "{user}", "password": "{password}"}},
		UserA: "ann", UserB: "ben",
	}
	RunChanges(context.Background(), (&app{handle: handle}).send, ch)
	firstLogin := -1
	for i, p := range order {
		if p == "/login" {
			firstLogin = i
			break
		}
	}
	if firstLogin < 0 {
		t.Fatalf("no login attempts: %v", order)
	}
	for _, p := range order[firstLogin:] {
		if p != "/login" {
			t.Errorf("a change request ran after the attempt-limit test: %v", order)
		}
	}
}

func mustJSON(s string) json.RawMessage { return json.RawMessage(s) }
