package attack

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// The change tests (A5, A6, A10, H3) send requests that can alter data, only with
// --allow-changes. A 200 answer never counts: A5, A10 and H3 read a result page before
// and after, and call a change CONFIRMED only when that page then shows what was expected
// and the app did not refuse. Each test returns a finding, or why it could not reach a
// verdict. Neither means that it found nothing.

// Changes is what the change tests need. The Send that goes with it must not add a
// login: AuthA is added only where a test means to act as user A.
type Changes struct {
	Routes []access.Route
	Flows  []access.Flow
	AuthA  map[string]string
	Login  *access.LoginSteps
	UserA  string          // only to be sure that it is not user B
	UserB  string          // the attempt-limit test uses this account, and never user A's
	Only   string          // from --only; empty for all
	Sent   map[string]bool // what was already sent in this run, as "METHOD /path"
}

// attemptGap spaces the attempt-limit test's requests so it never hammers the app.
// steadyGap lets a clock on a result page move on. lateGap is the pause between readings
// of a result page while the app may still be working. Tests set them to zero.
var (
	attemptGap = 400 * time.Millisecond
	steadyGap  = 1100 * time.Millisecond
	lateGap    = 500 * time.Millisecond
)

// lateReads is how often a result page is read again after the app accepted a request.
const lateReads = 8

// maxAttempts is how many wrong passwords user B's account gets in one run.
const maxAttempts = 6

// picked reports that --only names one of these, or that it was not used.
func (ch Changes) picked(names ...string) bool {
	only := access.WithoutQuery(ch.Only)
	return only == "" || slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, only) })
}

func (ch Changes) pickedFlow(f access.Flow) bool {
	last := ""
	if n := len(f.Steps); n > 0 {
		last = f.Steps[n-1].Method + " " + access.WithoutQuery(f.Steps[n-1].Path)
	}
	return ch.picked(flowName(f), last)
}

func (ch Changes) pickedRoute(r access.Route) bool {
	return Covers(r) && ch.picked(r.Name(), changeName(r))
}

func (ch Changes) pickedLogin() bool {
	return ch.Login == nil && ch.Only == "" || ch.Login != nil && ch.picked("POST "+access.WithoutQuery(ch.Login.Path))
}

// Selected reports that there is a change test for --only to run.
func (ch Changes) Selected() bool {
	return slices.ContainsFunc(ch.Routes, ch.pickedRoute) || slices.ContainsFunc(ch.Flows, ch.pickedFlow) || ch.pickedLogin()
}

func flowName(f access.Flow) string { return "flow " + access.WithoutQuery(f.Name) }

// changeName is how the report names the change test of a route.
func changeName(r access.Route) string {
	if r.Webhook != nil {
		return "POST " + access.WithoutQuery(r.Webhook.Path)
	}
	return r.Name()
}

// Covers reports a route that RunChanges tests, or explains why it cannot.
func Covers(r access.Route) bool {
	switch {
	case strings.EqualFold(r.Method, "DELETE"):
		return false
	case r.Webhook != nil:
		return true
	}
	return writes(r.Method) && (!r.ReadsOnly || r.Result != nil)
}

// writes reports a method that can change data. DELETE is never sent.
func writes(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

// RunChanges runs the tests that send a request which can change data. It is called only
// with --allow-changes. Skipped steps (A10) come first, so that sqrt does not perform the
// skipped step itself. The attempt-limit test (A6) comes last, so user B's account is
// touched only at the very end. tested counts the tests that reached a verdict.
func RunChanges(ctx context.Context, send Send, ch Changes) (found []model.Finding, notTested map[string]string, tested int) {
	notTested = map[string]string{}
	send, ended := watch(send)
	sent := map[string]bool{}
	maps.Copy(sent, ch.Sent)
	tell := func(ctx context.Context, r Request) Reply {
		sent[r.Method+" "+access.WithoutQuery(r.Path)] = true
		return send(ctx, r)
	}
	run := func(name, at string, test func() (*model.Finding, string)) {
		var f *model.Finding
		why := ""
		if ctx.Err() == nil && ended() == "" {
			f, why = test()
		}
		if f == nil && ctx.Err() != nil {
			why = interrupted
		} else if f == nil && ended() != "" {
			why = ended()
		}
		switch {
		case f != nil:
			f.Location = model.Location{File: at}
			found = append(found, *f)
			tested++
		case why == "":
			tested++
		case notTested[name] != "" && notTested[name] != why:
			notTested[name] += "; " + why
		default:
			notTested[name] = why
		}
	}

	for _, f := range ch.Flows {
		if ch.pickedFlow(f) {
			run(flowName(f), flowName(f), func() (*model.Finding, string) { return skippedStep(ctx, tell, ch, f, sent) })
		}
	}
	a5, h3 := 0, 0
	for _, r := range ch.Routes {
		if r.Webhook == nil && ch.pickedRoute(r) {
			a5++
			run(r.Name(), r.Name(), func() (*model.Finding, string) { return massAssignment(ctx, tell, ch.AuthA, r) })
		}
	}
	for _, r := range ch.Routes {
		if r.Webhook != nil && ch.pickedRoute(r) {
			h3++
			run(changeName(r), changeName(r), func() (*model.Finding, string) { return forgedWebhook(ctx, tell, ch.AuthA, r) })
		}
	}
	if ch.Only == "" {
		if len(ch.Flows) == 0 {
			notTested["A10"] = "no flows in the map to test a skipped step"
		}
		if a5 == 0 {
			notTested["A5 change test"] = "no route in the map that writes data, to resend with an extra field"
		}
		if h3 == 0 {
			notTested["H3"] = "no webhook in the map"
		}
	}
	if ch.pickedLogin() {
		at := ""
		if ch.Login != nil {
			at = "POST " + access.WithoutQuery(ch.Login.Path)
		}
		run("A6", at, func() (*model.Finding, string) { return attemptLimit(ctx, tell, ch) })
	}
	return found, notTested, tested
}

// read fetches a result page as user A, to see whether a change took effect.
func read(ctx context.Context, send Send, auth map[string]string, path string) Reply {
	return send(ctx, withHeaders(Request{Method: "GET", Path: path, Headers: map[string]string{}}, auth))
}

// pause waits, and reports false if the run was interrupted.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

// baseline reads a result page twice. A value that moves by itself, such as a counter
// or a clock, could not show that a request changed it.
func baseline(ctx context.Context, send Send, auth map[string]string, c access.Check) (Reply, string) {
	first := read(ctx, send, auth, c.Path)
	if why := unreadable(first, c); why != "" {
		return first, why
	}
	if !pause(ctx, steadyGap) {
		return first, "the run was interrupted"
	}
	second := read(ctx, send, auth, c.Path)
	if why := unreadable(second, c); why != "" {
		return second, why
	}
	if looked(first, c) != looked(second, c) {
		return second, "the result page changes by itself, so a change would prove nothing. Choose a steadier field or text"
	}
	return second, ""
}

// unreadable says why an answer does not show the result, or nothing if it does.
func unreadable(r Reply, c access.Check) string {
	switch {
	case r.Err != nil:
		return "the result page gave no answer"
	case r.Status < 200 || r.Status > 299:
		return fmt.Sprintf("the result page could not be read (status %d)", r.Status)
	case c.Field == "":
		return ""
	}
	v, ok := parse(r.Body)
	if !ok {
		return "the result page is not JSON, so it has no fields. Use text instead of field"
	}
	switch len(fieldValues(v, c.Field)) {
	case 0:
		return fmt.Sprintf("the result page has no field %q", c.Field)
	case 1:
		return ""
	}
	return fmt.Sprintf("the result page has several fields %q with different values, so it is ambiguous", c.Field)
}

// looked returns what a readable result page shows: the field's value, or how often the
// text appears.
func looked(r Reply, c access.Check) string {
	if c.Field == "" {
		return strconv.Itoa(strings.Count(bodyText(r), c.Text))
	}
	v, _ := parse(r.Body)
	return strings.Join(fieldValues(v, c.Field), "\n")
}

// changed reports whether the result page moved between before and after: another value
// of the field, or the text more often than allowed. A page that could not be read
// proves nothing.
func changed(before, after Reply, c access.Check) bool {
	switch {
	case unreadable(before, c) != "" || unreadable(after, c) != "":
		return false
	case c.Field != "":
		return looked(after, c) != looked(before, c)
	case c.Text != "":
		return strings.Count(bodyText(after), c.Text)-strings.Count(bodyText(before), c.Text) > c.Allowed
	}
	return false
}

// same reports that a page shows a value, perhaps in other words: true as 1 or "yes", a
// number as text, or a text in other letters. Both are JSON text.
func same(shown, want string) bool {
	word := func(s string) string {
		switch v, _ := parse([]byte(s)); v := v.(type) {
		case string:
			return strings.TrimSpace(v)
		case json.Number, bool:
			return fmt.Sprint(v)
		}
		return ""
	}
	got := word(shown)
	switch want {
	case "true":
		return slices.Contains([]string{"true", "1", "yes"}, strings.ToLower(got))
	case "false":
		return slices.Contains([]string{"false", "0", "no"}, strings.ToLower(got))
	}
	return got != "" && strings.EqualFold(got, word(want))
}

// expected reports that a page already shows the value that the map expects.
func expected(r Reply, c access.Check) bool {
	return len(c.Becomes) > 0 && unreadable(r, c) == "" && same(looked(r, c), string(c.Becomes))
}

// took reports that a result page shows the change: the expected value, if the map names
// one, and otherwise any change.
func took(before, after Reply, c access.Check) bool {
	if len(c.Becomes) > 0 {
		return expected(after, c)
	}
	return changed(before, after, c)
}

// fresh is a baseline that does not hold the expected value yet.
func fresh(ctx context.Context, send Send, auth map[string]string, c access.Check) (Reply, string) {
	before, why := baseline(ctx, send, auth, c)
	if why == "" && expected(before, c) {
		why = fmt.Sprintf("the field %q already has the value in becomes, so a change could not be seen. Reset the test data", c.Field)
	}
	return before, why
}

// agreed reports an answer that does not turn the request down.
func agreed(r Reply) bool { return r.Status < 400 && refused(r) == "" }

// settle reads the result page after a request. If the app accepted it, the work may be
// done a little later, so the page is read again until the change shows or time is up.
func settle(ctx context.Context, send Send, auth map[string]string, c access.Check, before, answer Reply) Reply {
	after := read(ctx, send, auth, c.Path)
	for i := 0; i < lateReads && agreed(answer) && !took(before, after, c) && pause(ctx, lateGap); i++ {
		after = read(ctx, send, auth, c.Path)
	}
	return after
}

var doneBefore = regexp.MustCompile(`(?i)\balready\b|\bduplicate`)

// judge says how sure it is that a request took effect, or why it cannot tell. Neither
// means that the app clearly refused. right is as in refused.
func judge(before, answer, after Reply, c access.Check, right ...int) (model.Confidence, string) {
	if why := unreadable(after, c); why != "" {
		return "", why
	}
	moved, open := took(before, after, c), c.Field != "" && len(c.Becomes) == 0
	if !agreed(answer) { // never proof, whatever the page shows
		why := refused(answer, right...)
		switch {
		case moved && why == "":
			why = fmt.Sprintf("the app refused the request (status %d), yet the result page changed. Check by hand whether it took effect", answer.Status)
			if open {
				why += ", or add becomes to the result"
			}
		case moved:
			why += ". Yet the result page changed, so check by hand whether it took effect"
		case why == "" && doneBefore.MatchString(bodyText(answer)):
			why = "the app answered that this was done already, perhaps in an earlier run. Reset the test data"
		}
		return "", why
	}
	switch {
	case moved && open:
		return model.Likely, ""
	case moved:
		return model.Confirmed, ""
	case changed(before, after, c):
		return "", fmt.Sprintf("the field %q changed, but not to the value in becomes, so it is not clear what the app did. Reset the test data", c.Field)
	}
	return "", "the app accepted the request, but no change was seen. The data may already hold it from an earlier run, so reset the test data"
}

// unsure is added to the evidence when any change of a field had to do.
const unsure = ". Its new value could also mean a refusal, so add becomes to the result to be sure"

// parse reads one JSON value, and keeps every digit of a number.
func parse(body []byte) (v any, ok bool) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil, false
	}
	_, err := d.Token()
	return v, err == io.EOF
}

// fieldValues returns the different values that a field has anywhere in a JSON value, as
// JSON text and in a fixed order.
func fieldValues(v any, field string) []string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if x, ok := v[field]; ok {
				b, _ := json.Marshal(x)
				out = append(out, string(b))
			}
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	slices.Sort(out)
	return slices.Compact(out)
}

// names reports that a JSON value uses a field name anywhere. Many apps ignore case.
func names(v any, field string) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if strings.EqualFold(k, field) || names(x, field) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(x any) bool { return names(x, field) })
	}
	return false
}

var (
	loginPage   = regexp.MustCompile(`(?i)log-?in|sign-?in`)
	formTrouble = regexp.MustCompile(`(?i)csrf|xsrf|forgery|authenticity.?token`)
)

// refused says why an answer to a request with changes leaves its test open, or nothing.
// right lists the statuses with which a safe app turns down just this request.
func refused(r Reply, right ...int) string {
	switch {
	case r.Err != nil:
		return "the app gave no answer to the request"
	case r.Status >= 200 && r.Status < 300:
		return ""
	case r.Status >= 300 && r.Status < 400:
		if loginPage.MatchString(access.WithoutQuery(hget(r.Headers, "Location"))) {
			return "the app sent the request to its login page"
		}
		return ""
	case slices.Contains(right, r.Status) && !formTrouble.MatchString(bodyText(r)):
		return ""
	}
	return fmt.Sprintf("the app refused the request (status %d), perhaps for another reason, such as a missing form token or field", r.Status)
}

// extraFields are the privileged fields a mass-assignment test can add to a write. None
// of them is secret, so the evidence may name the one that took effect.
var extraFields = map[string]any{"role": "admin", "isAdmin": true, "is_admin": true, "admin": true}

// massAssignment (A5) sends a write as it is, and then with one privileged field that its
// body does not have. It confirms the flaw only when the result page shows the value sent
// after the second request, and not after the first. Only the field that the result page
// shows can be proved, so no other field is sent.
func massAssignment(ctx context.Context, send Send, auth map[string]string, r access.Route) (*model.Finding, string) {
	if r.Result == nil {
		return nil, "a test with extra fields needs a result page; add result to this route"
	}
	field := r.Result.Field
	value, ours := extraFields[field]
	if !ours {
		return nil, "a test with extra fields needs a result whose field is one that sqrt adds: " + strings.Join(slices.Sorted(maps.Keys(extraFields)), ", ")
	}
	b, _ := json.Marshal(value)
	want := string(b)
	if len(r.Result.Becomes) > 0 && !same(string(r.Result.Becomes), want) {
		return nil, fmt.Sprintf("sqrt sends %s = %s, so becomes must be that value, or be left out", field, want)
	}
	if len(r.Body) == 0 {
		return nil, "a test with extra fields needs the normal body; add body to this route"
	}
	v, _ := parse(r.Body)
	body, ok := v.(map[string]any)
	if !ok {
		return nil, "the body is not a JSON object, so no field can be added"
	}
	if names(body, field) {
		return nil, fmt.Sprintf("the body already has the field %q, so a change would prove nothing. Take it out of the body", field)
	}
	path, _, ok := r.Concrete()
	if !ok {
		return nil, "set example to a full path, so its parameters can be filled"
	}
	first := read(ctx, send, auth, r.Result.Path) // before anything is changed
	if why := unreadable(first, *r.Result); why != "" {
		return nil, why
	}
	if same(looked(first, *r.Result), want) {
		return nil, fmt.Sprintf("user A already has %s = %s, so a change could not be seen. Reset the test data", field, want)
	}
	write := func(body []byte, leaves string) Reply {
		return send(ctx, withHeaders(Request{Method: r.Method, Path: path, Headers: map[string]string{}, Body: body, Kind: "application/json", Leaves: leaves}, auth))
	}
	if why := refused(write(r.Body, r.Name()+" was sent with its normal body")); why != "" {
		return nil, "the normal body was sent first, without an extra field: " + why
	}
	before, why := baseline(ctx, send, auth, *r.Result)
	if why != "" {
		return nil, why
	}
	if same(looked(before, *r.Result), want) {
		return nil, fmt.Sprintf("the normal request already sets %s = %s, so an extra field would prove nothing", field, want)
	}
	inner, rest := inside(body)
	inner[field] = value
	merged, _ := json.Marshal(body)
	answer := write(merged, "user A may have extra rights")
	why = refused(answer)
	wanted := *r.Result
	wanted.Becomes = b
	after := settle(ctx, send, auth, wanted, before, answer)
	if why := unreadable(after, *r.Result); why != "" {
		return nil, why
	}
	shows := same(looked(after, *r.Result), want)
	switch {
	case shows && why == "":
		return finding("A5", "mass-assignment", "A write accepts fields it should not", model.Confirmed, model.High,
			fmt.Sprintf("after a write was resent with the extra field %s = %s, the result page showed that value", field, want),
			"The app trusts every field of a write, so an attacker can set fields such as a role that the form never offered.",
			"Accept only the fields each write is meant to change, by an allow-list."), ""
	case shows:
		return nil, why + fmt.Sprintf(". Yet user A now has %s = %s, so check by hand whether it took effect", field, want)
	case why == "" && changed(before, after, *r.Result):
		return nil, fmt.Sprintf("the field %q changed to another value than the one sent, so it is not clear what the app did", field)
	case why == "" && rest:
		return nil, fmt.Sprintf("the extra field %q had no effect where it was added, but it was not tried inside the other objects of the body", field)
	}
	return nil, why
}

// inside finds where an extra field belongs: in the object that a body wraps, such as
// {"user": {...}}, or else in the body itself. rest reports objects further inside.
func inside(body map[string]any) (at map[string]any, rest bool) {
	at = body
	if len(body) == 1 {
		for _, v := range body {
			if m, ok := v.(map[string]any); ok {
				at = m
			}
		}
	}
	var holds func(any) bool
	holds = func(v any) bool {
		if list, ok := v.([]any); ok {
			return slices.ContainsFunc(list, holds)
		}
		_, ok := v.(map[string]any)
		return ok
	}
	return at, slices.ContainsFunc(slices.Collect(maps.Values(at)), holds)
}

// loginStep matches paths that only log someone in. A second factor is a step of its own.
var loginStep = regexp.MustCompile(`(?i)(^|/)([a-z]+[-_.]?)?(log|sign)[-_]?[io]n(\.[a-z]+)?(/(password|credentials|submit|callback))?/?$|` +
	`^(/api)?(/v\d+)?(/(auth|oauth2?|identity|users?|accounts?))?/(auth|authenticate|authentication|oauth2?|sso|sessions?|tokens?)/?$`)

// skippedStep (A10) runs a flow's final step without the earlier ones, and confirms the
// flaw only when the flow's result page shows it took effect. sent holds what sqrt
// itself has requested in this run.
func skippedStep(ctx context.Context, send Send, ch Changes, f access.Flow, sent map[string]bool) (*model.Finding, string) {
	if len(f.Steps) < 2 {
		return nil, "a flow needs at least two steps, so that one can be skipped"
	}
	last := f.Steps[len(f.Steps)-1]
	if !writes(last.Method) {
		return nil, "the last step must be a POST, PUT or PATCH"
	}
	var skipped []string
	for _, s := range f.Steps[:len(f.Steps)-1] {
		path := access.WithoutQuery(s.Path)
		if !loginStep.MatchString(path) && (ch.Login == nil || path != access.WithoutQuery(ch.Login.Path)) {
			skipped = append(skipped, s.Method+" "+path)
		}
	}
	if len(skipped) == 0 {
		return nil, "only a login comes before the last step, and user A is already logged in, so no step would be skipped. Add the step between them"
	}
	before, why := fresh(ctx, send, ch.AuthA, f.Result)
	if why != "" {
		return nil, why
	}
	for _, s := range skipped { // after the baseline, which may be a step itself
		if sent[s] {
			return nil, fmt.Sprintf("sqrt already sent %s in this run, so that step was not skipped. Reset the test data and use --only %q", s, flowName(f))
		}
	}
	req := Request{Method: last.Method, Path: last.Path, Headers: map[string]string{},
		Leaves: "the last step of the " + flowName(f) + " was sent, and may have taken effect"}
	if len(last.Body) > 0 {
		req.Body, req.Kind = []byte(last.Body), "application/json"
	}
	answer := send(ctx, withHeaders(req, ch.AuthA))
	after := settle(ctx, send, ch.AuthA, f.Result, before, answer)
	sure, why := judge(before, answer, after, f.Result, 402, 403, 409, 412, 428)
	if sure == "" {
		return nil, why
	}
	evidence := "the final step of the " + flowName(f) + " took effect though the earlier steps were skipped"
	if sure != model.Confirmed {
		evidence = "the app accepted the final step of the " + flowName(f) + " though the earlier steps were skipped, and the result page changed" + unsure
	}
	return finding("A10", "skipped-step", "A required step can be skipped", sure, model.High, evidence,
		"A step that should come first can be skipped, so an action completes without its checks or payment.",
		"Check on the server that the earlier steps happened before the final one is allowed."), ""
}

// forgedWebhook (H3) posts the webhook body with no signature, then with a wrong one,
// and reports the flaw only when the result page shows that one took effect.
func forgedWebhook(ctx context.Context, send Send, auth map[string]string, r access.Route) (*model.Finding, string) {
	if r.Result == nil {
		return nil, "a forged-webhook test needs a result page; add result to this route"
	}
	before, why := fresh(ctx, send, auth, *r.Result)
	if why != "" {
		return nil, why
	}
	req := Request{Method: "POST", Path: r.Webhook.Path, Headers: map[string]string{}, Leaves: "forged webhooks may have been processed"}
	if len(r.Webhook.Body) > 0 {
		req.Body, req.Kind = []byte(r.Webhook.Body), "application/json"
	}
	try := []Request{req}
	if h := r.Webhook.SignatureHeader; h != "" {
		try = append(try, withHeaders(req, map[string]string{h: "sqrt-invalid-signature"}))
	}
	open, carried := "", "no signature"
	for i, q := range try {
		answer := send(ctx, q)
		after := settle(ctx, send, auth, *r.Result, before, answer)
		right := []int{401, 403}
		if strings.Contains(strings.ToLower(bodyText(answer)), "signature") {
			right = append(right, 400)
		}
		sure, why := judge(before, answer, after, *r.Result, right...)
		if sure != "" {
			evidence := "a webhook took effect although it carried " + carried
			if sure != model.Confirmed {
				evidence = "the app accepted a webhook that carried " + carried + ", and the result page changed" + unsure
			}
			return finding("H3", "forged-webhook", "A webhook is accepted without a valid signature", sure, model.High, evidence,
				"Anyone can send a forged webhook, so an attacker can make the app act on events that never happened.",
				"Verify every webhook's signature against a shared secret, and reject one that does not match."), ""
		}
		if open = cmp.Or(open, why); unreadable(after, *r.Result) != "" || took(before, after, *r.Result) {
			break // the next one could not be judged
		}
		before = after
		if i == 0 {
			if carried = "a wrong signature"; agreed(answer) { // the first may only have been slow
				carried = "no signature or a wrong one"
			}
		}
	}
	return nil, open
}

// wrongPassword is a made-up password that is never a real one. The attempt-limit test
// sends only these, so it can never get in by guessing right.
const wrongPassword = "sqrt-wrong-password-"

var (
	passwordRefused = regexp.MustCompile(`(?i)invalid|incorrect|wrong|correct|(do(es)?n.?t|do(es)? not|no) match|failed|denied|unknown`)
	lockout         = regexp.MustCompile(`(?i)too many|rate.?limit|(temporarily|account|user)[^<>]{0,30}(lock|block|suspend|disabled)|lock(ed)?[ -]?out|try again (later|in|after)|(attempts?|tries) (left|remain)|remaining (attempts|tries)|\d+ (more )?(attempts?|tries)|captcha|slow down`)
	inputTag        = regexp.MustCompile(`(?is)<(input|meta)\b[^>]*>`)
)

// limits reports an answer that says it will take no more passwords, or not many.
func limits(r Reply) bool {
	return r.Status == 429 || r.Status == 423 || hget(r.Headers, "Retry-After") != "" || lockout.Match(r.Body)
}

// refusedPassword reports an answer that looks like "wrong password", and not like a
// broken request or a page for someone who got in.
func refusedPassword(r Reply) bool {
	text := inputTag.ReplaceAll(r.Body, nil) // a login form holds a form token, which is fine
	if formTrouble.Match(text) {
		return false
	}
	return r.Status == 401 || r.Status >= 200 && r.Status < 300 && passwordRefused.Match(text)
}

// sameName compares account names as loosely as an app might.
func sameName(a, b string) bool {
	tight := func(s string) string { return strings.Join(strings.Fields(s), "") }
	return strings.EqualFold(tight(a), tight(b))
}

// attemptLimit (A6) sends a few wrong passwords for user B, spaced, and is never
// CONFIRMED. It is LIKELY only when all are refused alike, with no lockout or slow-down.
func attemptLimit(ctx context.Context, send Send, ch Changes) (*model.Finding, string) {
	l := ch.Login
	switch {
	case l == nil:
		return nil, "the attempt-limit test needs a name-and-password login; add login to the map"
	case strings.TrimSpace(ch.UserB) == "":
		return nil, "the attempt-limit test needs user B's name (SQRT_B_USER), which was not set"
	case strings.TrimSpace(ch.UserA) == "":
		return nil, "the accounts cannot be compared, because user A's name is not known. Set SQRT_A_USER too, so that user A is never locked out"
	case sameName(ch.UserA, ch.UserB):
		return nil, "users A and B have the same name, and user A must not be locked out. Use two accounts"
	}
	var got []Reply
	for i := range maxAttempts {
		if i > 0 && !pause(ctx, attemptGap) {
			return nil, "the run was interrupted"
		}
		r := attempt(ctx, send, *l, ch.UserB, wrongPassword+strings.Repeat("x", i+1))
		switch {
		case r.Err != nil:
			return nil, "the login route gave no answer"
		case limits(r) && i == 0:
			return nil, fmt.Sprintf("the first answer (status %d) already spoke of a limit, so nothing could be compared", r.Status)
		case limits(r):
			return nil, "" // as it should be
		case !refusedPassword(r) && i == 0:
			return nil, fmt.Sprintf("the answer to a wrong password (status %d) does not look like a refused password; check login in the map", r.Status)
		case i > 0 && (!refusedPassword(r) || r.Status != got[0].Status):
			return nil, fmt.Sprintf("the answers changed after %d wrong passwords (to status %d). That may be a limit", i, r.Status)
		}
		got = append(got, r)
	}
	switch same, countdown := alike(got); {
	case countdown:
		return nil, ""
	case !same:
		return nil, "the answers to wrong passwords differed. That may be a limit"
	}
	quick := min(got[0].Took, got[1].Took, got[2].Took)
	if got[len(got)-1].Took > 2*quick+300*time.Millisecond {
		return nil, "the answers to wrong passwords became slower. That may be a limit"
	}
	return finding("A6", "no-attempt-limit", "Wrong passwords are not rate-limited", model.Likely, model.Medium,
		fmt.Sprintf("%d wrong passwords for user B were all refused in the same way, with no lockout or slow-down", len(got)),
		"Without a limit on wrong passwords, an attacker can guess passwords without being stopped.",
		"Slow down or lock an account after a few wrong passwords, and alert on many failures."), ""
}

// attempt sends one login, as a browser that has just opened the login page.
func attempt(ctx context.Context, send Send, l access.LoginSteps, user, password string) Reply {
	h := map[string]string{}
	var page Reply
	if l.Format == "form" {
		if page = send(ctx, Request{Method: "GET", Path: l.Path, Headers: map[string]string{}}); page.Err != nil {
			return page
		}
		for k, lines := range page.Headers {
			if !strings.EqualFold(k, "Set-Cookie") {
				continue
			}
			for _, c := range lines {
				pair, _, _ := strings.Cut(c, ";")
				if n, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
					h["Cookie"] = setCookie(h["Cookie"], n, v)
				}
			}
		}
	}
	body, kind := l.Body(page.Body, user, password)
	return send(ctx, Request{Method: "POST", Path: l.Path, Headers: h, Body: body, Kind: kind, Leaves: "user B may be locked out"})
}

// alike compares answers word by word. A word that is new in every answer, such as a
// form token or a time, says nothing, unless it is a number that counts down.
func alike(got []Reply) (same, countdown bool) {
	words := make([][]string, len(got))
	for i, r := range got {
		words[i] = strings.FieldsFunc(bodyText(r), func(c rune) bool { return strings.ContainsRune(" \t\r\n\"'<>(){}[],;", c) })
		if len(words[i]) != len(words[0]) {
			return false, false
		}
	}
	same = true
	for at := range words[0] {
		seen := map[string]bool{}
		down := true
		for i := range words {
			w := words[i][at]
			seen[w] = true
			if i > 0 {
				n, err := strconv.Atoi(strings.Trim(w, ".:!"))
				before, err2 := strconv.Atoi(strings.Trim(words[i-1][at], ".:!"))
				down = down && err == nil && err2 == nil && n == before-1
			}
		}
		if down {
			return false, true
		}
		if len(seen) != 1 && len(seen) != len(words) {
			same = false
		}
	}
	return same, false
}
