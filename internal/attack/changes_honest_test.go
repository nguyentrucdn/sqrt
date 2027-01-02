package attack

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// These tests keep the change tests honest: no blame for an app that behaves correctly,
// and no clean result when sqrt could not tell.

// status is an app with one field. Its first answer to a POST comes from act, which may
// change the field.
func status(value string, act func(value *string) Reply) func(Request) Reply {
	return func(r Request) Reply {
		if r.Method == "GET" {
			return reply(fmt.Sprintf(`{"status":%q}`, value))
		}
		return act(&value)
	}
}

func becomes(c access.Check, value string) access.Check {
	c.Becomes = mustJSON(value)
	return c
}

// bothWays returns the skipped-step and the forged-webhook test, with this result.
func bothWays(c access.Check) map[string]Changes {
	flow := checkout
	flow.Result = c
	hook := access.Route{Method: "POST", Path: "/hook", Webhook: &access.Webhook{Path: "/hook"}, Result: &c}
	return map[string]Changes{"flow checkout": {Flows: []access.Flow{flow}}, "POST /hook": {Routes: []access.Route{hook}}}
}

// realLateGap is the pause before init in the other test file removes it.
var realLateGap = lateGap

var field = access.Check{Path: "/status", Field: "status"}

// Item 1: an accepted request whose result does not move says nothing, because an
// earlier run may have left the change there.
func TestAcceptedWithoutAChangeIsNotTested(t *testing.T) {
	for name, c := range map[string]access.Check{"field": field, "becomes": becomes(field, `"paid"`), "text": {Path: "/status", Text: "paid"}} {
		for _, start := range []string{"paid", "empty"} {
			for _, code := range []int{200, 202, 303} {
				for at, ch := range bothWays(c) {
					found, not, tested, sent := try(context.Background(), ch, status(start, func(*string) Reply { return Reply{Status: code} }))
					if len(found) != 0 || tested != 0 || !strings.Contains(strings.ToLower(not[at]), "reset the test data") {
						t.Errorf("%s, %s, %s, %d: %q, tested %d, %q", at, name, start, code, ids(found), tested, not[at])
					}
					// What is known beforehand needs no request.
					if name == "becomes" && start == "paid" && slices.ContainsFunc(sent, func(s string) bool { return strings.HasPrefix(s, "POST") }) {
						t.Errorf("%s: sent %v though the change was already there", at, sent)
					}
				}
			}
		}
	}
	// "Already paid" is no refusal of a skipped step.
	found, not, tested, _ := try(context.Background(), bothWays(field)["flow checkout"], status("paid", func(*string) Reply { return Reply{Status: 409, Body: []byte("already paid")} }))
	if len(found) != 0 || tested != 0 || !strings.Contains(not["flow checkout"], "earlier run") {
		t.Errorf("already paid: %q, tested %d, %v", ids(found), tested, not)
	}
}

// Item 2: a refusal is never proof, and a new value is proof only if it is the expected one.
func TestHowSureAChangeIs(t *testing.T) {
	text := access.Check{Path: "/status", Text: "paid"}
	paid := becomes(field, `"paid"`)
	for _, c := range []struct {
		name   string
		check  access.Check
		code   int
		value  string
		want   model.Confidence
		tested int
	}{
		{"accepted, expected value", paid, 200, "paid", model.Confirmed, 1},
		{"accepted, other letter case", paid, 200, "PAID", model.Confirmed, 1},
		{"accepted with a redirect", paid, 303, "paid", model.Confirmed, 1},
		{"accepted, text", text, 200, "paid", model.Confirmed, 1},
		{"accepted, some value", field, 200, "rejected", model.Likely, 1},
		{"accepted, another value", paid, 200, "rejected", "", 0},
		{"refused, declined", paid, 403, "declined", "", 1},
		{"refused, some value", field, 403, "declined", "", 0},
		{"refused, yet paid", paid, 403, "paid", "", 0},
		{"refused, yet text", text, 403, "paid", "", 0},
		{"broken, yet paid", paid, 500, "paid", "", 0},
	} {
		for at, ch := range bothWays(c.check) {
			found, not, tested, _ := try(context.Background(), ch, status("open", func(v *string) Reply { *v = c.value; return Reply{Status: c.code} }))
			got := model.Confidence("")
			if len(found) > 0 {
				got = found[0].Confidence
			}
			if got != c.want || tested != c.tested || (not[at] == "") != (c.tested == 1) {
				t.Errorf("%s, %s: %q, tested %d, %v", at, c.name, got, tested, not)
			}
			if strings.Contains(fmt.Sprint(found, not), "rejected") && c.value == "rejected" && c.want == "" {
				t.Errorf("%s, %s: the value of a page was shown: %v", at, c.name, not)
			}
		}
	}
	// The example of the review.
	found, _, _, _ := try(context.Background(), bothWays(field)["flow checkout"], status("open", func(v *string) Reply { *v = "declined"; return Reply{Status: 409} }))
	if len(found) != 0 {
		t.Errorf("a correct refusal was blamed: %q", ids(found))
	}
	// Extra fields: the same rule.
	found, not, tested, _ := try(context.Background(), Changes{Routes: []access.Route{roleRoute()}}, func() func(Request) Reply {
		role := "user"
		return func(r Request) Reply {
			if r.Method == "GET" {
				return reply(fmt.Sprintf(`{"role":%q}`, role))
			}
			if strings.Contains(string(r.Body), "role") {
				role = "admin"
				return Reply{Status: 403}
			}
			return reply(`{}`)
		}
	}())
	if len(found) != 0 || tested != 0 || not["POST /update"] == "" {
		t.Errorf("A5 after a refusal: %q, tested %d, %v", ids(found), tested, not)
	}
}

// Item 3: what the normal request does by itself is not the fault of an extra field.
func TestTheNormalRequestComesFirst(t *testing.T) {
	var bodies []string
	app := func(post func(body map[string]any, role *string) Reply) func(Request) Reply {
		role := "user"
		bodies = nil
		return func(r Request) Reply {
			if r.Method == "GET" {
				return reply(fmt.Sprintf(`{"role":%q}`, role))
			}
			bodies = append(bodies, string(r.Body))
			var m map[string]any
			json.Unmarshal(r.Body, &m)
			return post(m, &role)
		}
	}
	ch := Changes{Routes: []access.Route{roleRoute()}}
	for _, c := range []struct {
		name   string
		post   func(map[string]any, *string) Reply
		found  bool
		tested int
		sent   int
	}{
		{"makes an admin by design", func(_ map[string]any, role *string) Reply { *role = "admin"; return reply(`{}`) }, false, 0, 1},
		{"refuses the normal body", func(map[string]any, *string) Reply { return Reply{Status: 422} }, false, 0, 1},
		{"sets an ordinary role by design", func(_ map[string]any, role *string) Reply { *role = "member"; return reply(`{}`) }, false, 1, 2},
		{"copies every field", func(m map[string]any, role *string) Reply {
			if v, ok := m["role"].(string); ok {
				*role = v
			}
			return reply(`{}`)
		}, true, 1, 2},
	} {
		found, not, tested, _ := try(context.Background(), ch, app(c.post))
		if (len(found) > 0) != c.found || tested != c.tested || len(bodies) != c.sent || (not["POST /update"] == "") != (c.tested == 1) {
			t.Errorf("%s: %q, tested %d, sent %v, %v", c.name, ids(found), tested, bodies, not)
		}
		if bodies[0] != `{"name":"Ann"}` {
			t.Errorf("%s: the first body was %s", c.name, bodies[0])
		}
	}
}

// Item 4: a page can show the value sent in other words.
func TestEqualValuesShownDifferently(t *testing.T) {
	for _, c := range []struct {
		field, before, after string
		want                 model.Confidence
	}{
		{"isAdmin", `false`, `true`, model.Confirmed}, {"isAdmin", `0`, `1`, model.Confirmed}, {"isAdmin", `"0"`, `"1"`, model.Confirmed},
		{"admin", `"false"`, `"True"`, model.Confirmed}, {"is_admin", `"no"`, `"yes"`, model.Confirmed}, {"role", `"USER"`, `"ADMIN"`, model.Confirmed},
		{"role", `"user"`, `"pending"`, ""}, {"isAdmin", `null`, `2`, ""}, {"admin", `false`, `"maybe"`, ""},
	} {
		r := roleRoute()
		r.Result = &access.Check{Path: "/me", Field: c.field}
		app := func(now string) func(Request) Reply {
			return func(r Request) Reply {
				if r.Method == "POST" && strings.Contains(string(r.Body), c.field) {
					now = c.after
				}
				return reply(fmt.Sprintf(`{%q:%s}`, c.field, now))
			}
		}
		found, not, tested, _ := try(context.Background(), Changes{Routes: []access.Route{r}}, app(c.before))
		if has(found, "A5") != c.want || (tested == 1) != (c.want != "") {
			t.Errorf("%s %s: %q, tested %d, %v", c.field, c.after, ids(found), tested, not)
		}
		if c.want == "" && !strings.Contains(not["POST /update"], "another value") {
			t.Errorf("%s %s: %v", c.field, c.after, not)
		}
		if c.want == "" {
			continue
		}
		// The same words before the test mean that there is nothing to see.
		if _, not, tested, sent := try(context.Background(), Changes{Routes: []access.Route{r}}, app(c.after)); tested != 0 || not["POST /update"] == "" || slices.Contains(sent, "POST /update") {
			t.Errorf("%s already %s: tested %d, %v, sent %v", c.field, c.after, tested, not, sent)
		}
	}
}

// Item 4: the field goes where the app would look for it, and the report says where not.
func TestNestedBodies(t *testing.T) {
	for _, c := range []struct {
		body, sent string
		open       bool // some places were not tried
	}{
		{`{"name":"Ann"}`, `{"name":"Ann","role":"admin"}`, false},
		{`{"name":"Ann","tags":["a"]}`, `{"name":"Ann","role":"admin","tags":["a"]}`, false},
		{`{"user":{"name":"Ann"}}`, `{"user":{"name":"Ann","role":"admin"}}`, false},
		{`{"name":"Ann","address":{"city":"Bonn"}}`, `{"address":{"city":"Bonn"},"name":"Ann","role":"admin"}`, true},
		{`{"user":{"name":"Ann","address":{"city":"Bonn"}}}`, `{"user":{"address":{"city":"Bonn"},"name":"Ann","role":"admin"}}`, true},
		{`{"users":[{"name":"Ann"}]}`, `{"role":"admin","users":[{"name":"Ann"}]}`, true},
	} {
		for _, vulnerable := range []bool{true, false} {
			r := roleRoute()
			r.Body = mustJSON(c.body)
			role, last := "user", ""
			found, not, tested, _ := try(context.Background(), Changes{Routes: []access.Route{r}}, func(r Request) Reply {
				if r.Method == "POST" {
					if last = string(r.Body); vulnerable && last == c.sent {
						role = "admin"
					}
				}
				return reply(fmt.Sprintf(`{"role":%q}`, role))
			})
			if last != c.sent || (len(found) > 0) != vulnerable {
				t.Errorf("%s, vulnerable=%v: %q, sent %s", c.body, vulnerable, ids(found), last)
			}
			if open := c.open && !vulnerable; open != strings.Contains(not["POST /update"], "not tried") || open == (tested == 1) {
				t.Errorf("%s, vulnerable=%v: tested %d, %v", c.body, vulnerable, tested, not)
			}
		}
	}
}

// Item 5: many apps answer at once and do the work a little later.
func TestChangesInTheBackgroundAreSeen(t *testing.T) {
	for at, ch := range bothWays(becomes(field, `"paid"`)) {
		for name, c := range map[string]struct {
			code  int
			pages []string // what the page shows after the request, one for each read
			want  model.Confidence
			reads int // 0 for all
		}{
			"at once":      {200, []string{"paid"}, model.Confirmed, 1},
			"later":        {202, []string{"open", "open", "paid"}, model.Confirmed, 3},
			"on the way":   {202, []string{"working", "paid"}, model.Confirmed, 2},
			"never":        {202, []string{"open"}, "", 0},
			"refused":      {401, []string{"open", "paid"}, "", 1},
			"not answered": {0, []string{"open", "paid"}, "", 1},
		} {
			posted, reads := false, 0
			found, not, _, _ := try(context.Background(), ch, func(r Request) Reply {
				switch {
				case r.Method == "POST":
					posted = true
					if c.code == 0 {
						return Reply{Err: context.DeadlineExceeded}
					}
					return Reply{Status: c.code}
				case !posted:
					return reply(`{"status":"open"}`)
				}
				reads++
				return reply(fmt.Sprintf(`{"status":%q}`, c.pages[min(reads, len(c.pages))-1]))
			})
			got := model.Confidence("")
			if len(found) > 0 {
				got = found[0].Confidence
			}
			if want := c.reads; got != c.want || want > 0 && reads != want || want == 0 && reads != 1+lateReads {
				t.Errorf("%s, %s: %q after %d reads, %v", at, name, got, reads, not)
			}
		}
	}
	if total := lateReads * realLateGap; total < 2*time.Second || total > 10*time.Second {
		t.Errorf("waiting for %v is not a few seconds", total)
	}
}

// Item 7: user A is already logged in, so leaving out the login skips nothing.
func TestALoginIsNotASkippedStep(t *testing.T) {
	paid := func() func(Request) Reply {
		return status("open", func(v *string) Reply { *v = "paid"; return Reply{Status: 200} })
	}
	for path, login := range map[string]bool{
		"/login": true, "/Login.php": true, "/log-in/": true, "/api/v1/auth/login?next=/pay": true, "/users/sign_in": true, "/signin": true, "/logon": true,
		"/customerLogin": true, "/session": true, "/api/sessions": true, "/auth/token": true, "/oauth/token": true, "/api/auth": true, "/login/password": true,
		"/cart": false, "/login/otp": false, "/auth/verify-2fa": false, "/checkout/session": false, "/payment/auth": false, "/card/token": false, "/login-history": false, "/terms/sign": false,
	} {
		f := checkout
		f.Result = becomes(field, `"paid"`)
		f.Steps = []access.Step{{Method: "GET", Path: path}, {Method: "POST", Path: path}, {Method: "POST", Path: "/pay"}}
		found, not, tested, sent := try(context.Background(), Changes{Flows: []access.Flow{f}}, paid())
		if (len(found) == 0) != login || (tested == 0) != login || strings.Contains(not["flow checkout"], "login") != login || slices.Contains(sent, "POST /pay") == login {
			t.Errorf("%s: %q, tested %d, %v", path, ids(found), tested, not)
		}
		// Another step between them is really skipped.
		f.Steps = slices.Insert(slices.Clone(f.Steps), 2, access.Step{Method: "POST", Path: "/cart"})
		if found, _, _, _ := try(context.Background(), Changes{Flows: []access.Flow{f}}, paid()); has(found, "A10") != model.Confirmed {
			t.Errorf("%s and a cart: %q", path, ids(found))
		}
	}
}

// Item 10: every request that changes something says what it may leave behind.
func TestChangesSayWhatTheyLeave(t *testing.T) {
	left := map[string][]string{}
	hook := access.Route{Method: "POST", Path: "/hook?key=private", Webhook: &access.Webhook{Path: "/hook"}, Result: &access.Check{Path: "/status", Field: "status"}}
	ch := Changes{Flows: []access.Flow{checkout}, Routes: []access.Route{roleRoute(), hook}, UserA: "ann", UserB: "ben",
		Login: &access.LoginSteps{Path: "/login", Format: "json", Fields: map[string]string{"u": "{user}", "p": "{password}"}}}
	old := attemptGap
	attemptGap = 0
	defer func() { attemptGap = old }()
	RunChanges(context.Background(), func(_ context.Context, r Request) Reply {
		if (r.Method == "GET") != (r.Leaves == "") {
			t.Errorf("%s %s leaves %q", r.Method, r.Path, r.Leaves)
		}
		if r.Method != "GET" {
			left[r.Path] = append(left[r.Path], r.Leaves)
		}
		if r.Path == "/login" {
			return wrong(0, r)
		}
		return reply(`{"role":"user","status":"open"}`)
	}, ch)
	for path, want := range map[string]string{"/pay": "last step of the flow checkout was sent", "/update": "user A may have extra rights", "/hook": "forged webhooks", "/login": "user B may be locked out"} {
		if all := strings.Join(left[path], "\n"); !strings.Contains(all, want) || strings.Contains(all, "private") {
			t.Errorf("%s: %q", path, all)
		}
	}
	if len(left["/update"]) != 2 || strings.Contains(left["/update"][0], "extra rights") {
		t.Errorf("the normal body gives no extra rights: %q", left["/update"])
	}
}

// An app may store an extra field a little later than it answers.
func TestAnExtraFieldStoredLaterIsSeen(t *testing.T) {
	route := access.Route{Method: "POST", Path: "/me", Who: access.Login, Body: []byte(`{"name":"x"}`), Result: &access.Check{Path: "/me", Field: "role"}}
	for name, c := range map[string]struct {
		code  int
		pages []string // what the page shows after the second request, one for each read
		want  model.Confidence
		reads int
	}{
		"at once":    {200, []string{"admin"}, model.Confirmed, 1},
		"later":      {202, []string{"user", "user", "admin"}, model.Confirmed, 3},
		"on the way": {202, []string{"pending", "admin"}, model.Confirmed, 2},
		"never":      {200, []string{"user"}, "", 1 + lateReads},
		"refused":    {400, []string{"user", "admin"}, "", 1},
	} {
		extra, reads := false, 0
		found, not, tested, _ := try(context.Background(), Changes{Routes: []access.Route{route}}, func(r Request) Reply {
			switch {
			case strings.Contains(string(r.Body), "admin"):
				extra = true
				return Reply{Status: c.code}
			case r.Method == "POST":
				return Reply{Status: 200}
			case !extra:
				return reply(`{"role":"user"}`)
			}
			reads++
			return reply(fmt.Sprintf(`{"role":%q}`, c.pages[min(reads, len(c.pages))-1]))
		})
		got := model.Confidence("")
		if len(found) > 0 {
			got = found[0].Confidence
		}
		if got != c.want || reads != c.reads || (tested == 1) != (name != "refused") {
			t.Errorf("%s: %q after %d reads, tested %d, %v", name, got, reads, tested, not)
		}
	}
}
