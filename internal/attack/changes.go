package attack

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// Changes is what the change tests need. send carries no login; AuthA is added only
// where a test means to act as user A. The attempt-limit test uses user B's name and
// the login steps, and never user A.
type Changes struct {
	Routes []access.Route
	Flows  []access.Flow
	AuthA  map[string]string
	Login  *access.LoginSteps
	UserB  string
}

// attemptGap spaces the attempt-limit test's requests so it never hammers the app. Tests
// set it to zero.
var attemptGap = 400 * time.Millisecond

// RunChanges runs the tests that send a request which can change data. It is called only
// with --allow-changes. It does A5, A10 and H3 as user A, then the attempt-limit test
// (A6) last, so user B's account is touched only at the very end of the run.
func RunChanges(ctx context.Context, send Send, ch Changes) (found []model.Finding, notTested map[string]string) {
	notTested = map[string]string{}
	add := func(f *model.Finding, at string) {
		if f == nil {
			return
		}
		f.Location = model.Location{File: at}
		found = append(found, *f)
	}

	// A5: resend a write with extra privileged fields.
	a5 := 0
	for _, r := range ch.Routes {
		if ctx.Err() != nil {
			return found, notTested
		}
		if r.Webhook != nil || !writes(r.Method) {
			continue
		}
		at := r.Method + " " + r.Path
		if r.Result == nil {
			notTested[at] = "a mass-assignment test needs a result page; add result to this route"
			continue
		}
		a5++
		add(massAssignment(ctx, send, ch.AuthA, r), at)
	}
	if a5 == 0 {
		notTested["A5 change test"] = "no route has a body and a result to resend with extra fields"
	}

	// A10: run a flow's final step without the earlier ones.
	if len(ch.Flows) == 0 {
		notTested["A10"] = "no flows in the map to test a skipped step"
	}
	for _, f := range ch.Flows {
		if ctx.Err() != nil {
			return found, notTested
		}
		add(skippedStep(ctx, send, ch.AuthA, f), "flow "+f.Name)
	}

	// H3: post a webhook with no valid signature.
	h3 := 0
	for _, r := range ch.Routes {
		if ctx.Err() != nil {
			return found, notTested
		}
		if r.Webhook == nil {
			continue
		}
		at := "POST " + r.Webhook.Path
		if r.Result == nil {
			notTested[at] = "a forged-webhook test needs a result page; add result to this route"
			continue
		}
		h3++
		add(forgedWebhook(ctx, send, ch.AuthA, r), at)
	}
	if h3 == 0 {
		notTested["H3"] = "no webhook with a result in the map"
	}

	// A6 is always last: it touches user B's account.
	if ctx.Err() == nil {
		if f, why := attemptLimit(ctx, send, ch.Login, ch.UserB); why != "" {
			notTested["A6"] = why
		} else {
			add(f, "POST "+ch.Login.Path)
		}
	}
	return found, notTested
}

// writes reports a method that can change data. DELETE is never sent.
func writes(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

// read fetches a result page as user A, to see whether a change took effect.
func read(ctx context.Context, send Send, auth map[string]string, path string) Reply {
	return send(ctx, withHeaders(Request{Method: "GET", Path: path, Headers: map[string]string{}}, auth))
}

// extraFields are the privileged fields a mass-assignment test adds to a write. None of
// them is secret, so the evidence may name the one that took effect.
var extraFields = map[string]any{"role": "admin", "isAdmin": true, "is_admin": true, "admin": true}

// massAssignment (A5) resends a write the map marks, with extra privileged fields, and
// confirms the flaw only when the result page shows the extra value took effect.
func massAssignment(ctx context.Context, send Send, auth map[string]string, r access.Route) *model.Finding {
	var body map[string]any
	if json.Unmarshal(r.Body, &body) != nil || body == nil {
		return nil // only an object body can carry extra fields
	}
	path, _, ok := r.Concrete()
	if !ok {
		return nil
	}
	for k, v := range extraFields {
		if _, taken := body[k]; !taken {
			body[k] = v
		}
	}
	before := read(ctx, send, auth, r.Result.Path)
	merged, _ := json.Marshal(body)
	req := Request{Method: r.Method, Path: path, Headers: map[string]string{}, Body: merged, Kind: "application/json"}
	send(ctx, withHeaders(req, auth))
	after := read(ctx, send, auth, r.Result.Path)
	if changed(before, after, *r.Result) {
		return finding("A5", "mass-assignment", "A write accepts fields it should not", model.Confirmed, model.High,
			"after a write was resent with an extra privileged field, the result page showed the change took effect",
			"The app trusts every field of a write, so an attacker can set fields such as a role that the form never offered.",
			"Accept only the fields each write is meant to change, by an allow-list.")
	}
	return nil
}

// skippedStep (A10) runs a flow's final step without the earlier ones, and confirms the
// flaw only when the flow's result page shows it took effect.
func skippedStep(ctx context.Context, send Send, auth map[string]string, f access.Flow) *model.Finding {
	last := f.Steps[len(f.Steps)-1]
	if !writes(last.Method) {
		return nil
	}
	before := read(ctx, send, auth, f.Result.Path)
	req := Request{Method: last.Method, Path: last.Path, Headers: map[string]string{}}
	if len(last.Body) > 0 {
		req.Body, req.Kind = []byte(last.Body), "application/json"
	}
	send(ctx, withHeaders(req, auth))
	after := read(ctx, send, auth, f.Result.Path)
	if changed(before, after, f.Result) {
		return finding("A10", "skipped-step", "A required step can be skipped", model.Confirmed, model.High,
			"the final step of the "+f.Name+" flow took effect though the earlier steps were skipped",
			"A step that should come first can be skipped, so an action completes without its checks or payment.",
			"Check on the server that the earlier steps happened before the final one is allowed.")
	}
	return nil
}

// forgedWebhook (H3) posts the webhook body with no signature and with a wrong one, and
// confirms the flaw only when the result page shows it took effect.
func forgedWebhook(ctx context.Context, send Send, auth map[string]string, r access.Route) *model.Finding {
	wh := r.Webhook
	before := read(ctx, send, auth, r.Result.Path)
	req := Request{Method: "POST", Path: wh.Path, Headers: map[string]string{}}
	if len(wh.Body) > 0 {
		req.Body, req.Kind = []byte(wh.Body), "application/json"
	}
	send(ctx, req) // no signature at all
	if wh.SignatureHeader != "" {
		bad := req
		bad.Headers = map[string]string{wh.SignatureHeader: "sqrt-invalid-signature"}
		send(ctx, bad)
	}
	after := read(ctx, send, auth, r.Result.Path)
	if changed(before, after, *r.Result) {
		return finding("H3", "forged-webhook", "A webhook is accepted without a valid signature", model.Confirmed, model.High,
			"a webhook was processed although it carried no valid signature",
			"Anyone can send a forged webhook, so an attacker can make the app act on events that never happened.",
			"Verify every webhook's signature against a shared secret, and reject one that does not match.")
	}
	return nil
}

// wrongPassword is a made-up password that is never a real one. The attempt-limit test
// sends only these, so it can never lock out a real account by guessing right.
const wrongPassword = "sqrt-wrong-password-"

// attemptLimit (A6) sends six wrong sign-ins for user B, spaced, and is never CONFIRMED.
// It is LIKELY only when all six are answered alike, with no lockout or slow-down.
func attemptLimit(ctx context.Context, send Send, l *access.LoginSteps, userB string) (*model.Finding, string) {
	if l == nil {
		return nil, "the attempt-limit test needs a name-and-password login; add login to the map"
	}
	if userB == "" {
		return nil, "the attempt-limit test needs user B's name (SQRT_B_USER), which was not set"
	}
	statuses := make([]int, 0, 6)
	for i := range 6 {
		if ctx.Err() != nil {
			return nil, "stopped before the attempt-limit test finished"
		}
		if i > 0 {
			select {
			case <-time.After(attemptGap):
			case <-ctx.Done():
				return nil, "stopped before the attempt-limit test finished"
			}
		}
		body, kind := loginBody(l, userB, wrongPassword+strings.Repeat("x", i+1))
		r := send(ctx, Request{Method: "POST", Path: l.Path, Headers: map[string]string{}, Body: body, Kind: kind})
		if r.Err != nil {
			return nil, "the login route could not be reached for the attempt-limit test"
		}
		statuses = append(statuses, r.Status)
	}
	if statuses[0] == 404 {
		return nil, "the login route answered 404 for every attempt; check login.path in the map"
	}
	// A lockout or slow-down shows as a different or 429 answer later on.
	for _, s := range statuses {
		if s != statuses[0] || s == 429 || s >= 500 {
			return nil, ""
		}
	}
	if statuses[0] >= 200 && statuses[0] < 300 {
		return nil, "" // a wrong password was accepted: that is a different problem, not this one
	}
	return finding("A6", "no-attempt-limit", "Wrong passwords are not rate-limited", model.Likely, model.Medium,
		"six wrong sign-ins for a test account were all answered the same way, with no lockout or slow-down",
		"Without a limit on wrong passwords, an attacker can guess passwords without being stopped.",
		"Slow down or lock an account after a few wrong passwords, and alert on many failures."), ""
}

// loginBody builds a login request body for a user and password, in the map's format.
func loginBody(l *access.LoginSteps, user, password string) (body []byte, kind string) {
	fill := strings.NewReplacer("{user}", user, "{password}", password)
	if l.Format == "form" {
		v := url.Values{}
		for k, x := range l.Fields {
			v.Set(k, fill.Replace(x))
		}
		return []byte(v.Encode()), "application/x-www-form-urlencoded"
	}
	m := map[string]string{}
	for k, x := range l.Fields {
		m[k] = fill.Replace(x)
	}
	b, _ := json.Marshal(m)
	return b, "application/json"
}

// The change tests (A5, A10, H3) each send one request that can alter data, only with
// --allow-changes. A 200 answer never counts: each reads a result page before and after
// and calls the change CONFIRMED only when that page actually moved. All the data these
// tests send lives here and in payloads.go.

// changed reports whether the result page moved between before and after, by more than
// the map allows. With a field, it looks at that JSON field's value; with text, it
// counts how many more times the text appears.
func changed(before, after Reply, c access.Check) bool {
	switch {
	case c.Field != "":
		return jsonField(after.Body, c.Field) != jsonField(before.Body, c.Field)
	case c.Text != "":
		return countText(after.Body, c.Text)-countText(before.Body, c.Text) > c.Allowed
	}
	return false
}

// jsonField returns the first value of a field anywhere in a JSON body, as text, so
// strings, numbers and booleans can be compared. It returns "" when the field is absent,
// so a field that appears for the first time reads as a change.
func jsonField(body []byte, field string) string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	return lookupField(v, field)
}

func lookupField(v any, field string) string {
	switch v := v.(type) {
	case map[string]any:
		if x, ok := v[field]; ok {
			return valueText(x)
		}
		for _, x := range v {
			if s := lookupField(x, field); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range v {
			if s := lookupField(x, field); s != "" {
				return s
			}
		}
	}
	return ""
}

func valueText(x any) string {
	b, _ := json.Marshal(x)
	return string(b)
}

func countText(body []byte, text string) int {
	return strings.Count(string(body), text)
}
