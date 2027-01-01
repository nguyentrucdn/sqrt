// Package probe tests whether one user of a running app can reach another user's data.
// It judges by content: an app can answer "200 OK" and still refuse.
package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

const (
	nobody = "nobody"

	leaked = 0.6 // share of the private content that proves a leak
	partly = 0.2
)

// Options says what to test and how.
type Options struct {
	Map    access.Map
	Client *guard.LocalClient
	A, B   Account
	Admin  Account // optional
	Writes bool
	Log    func(string) // may be nil
}

type test struct {
	Options
	client                 *guard.LocalClient
	log                    func(string)
	out                    model.Sink
	sent                   int
	a, b, admin, anonymous *session
	tested, open           int
}

var risky = regexp.MustCompile(`(?i)(^|[/_-])(log-?out|sign-?out|delete|remove|destroy|cancel|reset|revoke|disable|unsubscribe|confirm|approve|pay|purge|clear|run|execute|send|toggle|trigger)([/_-]|$)`)

// skip explains why a route was not tested. It is not an error.
type skip string

func (s skip) Error() string { return string(s) }

// Run tests every route it can and names the rest.
func Run(ctx context.Context, o Options, out model.Sink) error {
	t := &test{Options: o, client: o.Client, log: o.Log, out: out}
	if t.log == nil {
		t.log = func(string) {}
	}
	if o.A.empty() || o.B.empty() {
		return errors.New("two ordinary test users are needed: user A and user B")
	}
	if o.A == o.B {
		return errors.New("user A and user B are the same account")
	}
	t.anonymous = &session{who: nobody}
	var err error
	if t.a, err = t.login(ctx, "A", o.A, o.Map.Login); err != nil {
		return err
	}
	if t.b, err = t.login(ctx, "B", o.B, o.Map.Login); err != nil {
		return err
	}
	if !o.Admin.empty() {
		if t.admin, err = t.login(ctx, "admin", o.Admin, o.Map.Login); err != nil {
			return err
		}
	}
	for _, r := range o.Map.Routes {
		err := t.route(ctx, r)
		var s skip
		switch {
		case ctx.Err() != nil:
			return errors.New("stopped")
		case errors.As(err, &s):
			t.note(r, string(s))
		case err != nil:
			t.note(r, err.Error())
		default:
			t.tested++
		}
	}
	out.AddCoverage(model.Coverage{Part: "access test", Status: model.Completed, Required: true,
		Detail: fmt.Sprintf("tested %d of %d routes with %d requests; %d gave data to the wrong person", t.tested, len(o.Map.Routes), t.sent, t.open)})
	if t.tested == 0 {
		out.AddCoverage(model.Coverage{Part: "access test", Status: model.Failed, Required: true, Detail: "no route could be tested"})
	}
	return nil
}

func (t *test) note(r access.Route, why string) {
	t.out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped, Detail: r.Method + " " + r.Path + ": " + why})
}

func (t *test) route(ctx context.Context, r access.Route) error {
	switch {
	case r.Who == access.Unknown:
		return skip("say who may use it in " + access.FileName)
	case r.Who == access.Public:
		return skip("marked as public")
	case r.Method != "GET" && r.Method != "HEAD":
		return t.change(ctx, r)
	case risky.MatchString(r.Path):
		return skip("its name suggests that opening it changes something")
	case r.Who == access.Owner:
		return t.owner(ctx, r)
	case r.Who == access.Admin:
		return t.onlyAdmin(ctx, r)
	}
	return t.onlyUsers(ctx, r)
}

func fine(status int) bool { return status >= 200 && status < 300 }

// get returns the words of an answer, or nil if the app refused.
func (t *test) get(ctx context.Context, s *session, path string) (words, guard.LocalReply, error) {
	r, err := t.send(ctx, s, "GET", path, "", nil)
	if err != nil || !fine(r.Status) {
		return nil, r, err
	}
	return read(r.Body), r, nil
}

// item finds something that belongs to A and that B cannot list.
func (t *test) item(ctx context.Context, r access.Route) (path, id, none string, err error) {
	places := parameter.FindAllStringIndex(r.Path, -1)
	if r.Example != "" {
		base := strings.TrimRight(r.Example, "/")
		id = base[strings.LastIndexByte(base, '/')+1:]
		real, err := url.PathUnescape(id)
		if err != nil {
			return "", "", "", skip("its example is not a valid path")
		}
		at := strings.LastIndex(r.Example, id)
		return r.Example, real, r.Example[:at] + missing(real) + r.Example[at+len(id):], nil
	}
	if len(places) != 1 {
		return "", "", "", skip("set example to the full path of an item of user A")
	}
	if r.List == "" {
		return "", "", "", skip("set list to a page where users see their own items")
	}
	_, mine, err := t.get(ctx, t.a, r.List)
	if err != nil {
		return "", "", "", err
	}
	if !fine(mine.Status) {
		return "", "", "", skip(fmt.Sprintf("user A cannot open the list %s (status %d)", r.List, mine.Status))
	}
	_, theirs, err := t.get(ctx, t.b, r.List)
	if err != nil {
		return "", "", "", err
	}
	if !fine(theirs.Status) {
		return "", "", "", skip(fmt.Sprintf("user B cannot open the list %s (status %d)", r.List, theirs.Status))
	}
	all, shared := ids(mine.Body, r), ids(theirs.Body, r)
	if len(all) == 0 {
		return "", "", "", skip("no items of user A found in " + r.List + ". Create one as user A, or set example")
	}
	fill := func(id string) string {
		return r.Path[:places[0][0]] + url.PathEscape(id) + r.Path[places[0][1]:]
	}
	for _, id := range all {
		if !slices.Contains(shared, id) {
			return fill(id), id, fill(missing(id)), nil
		}
	}
	return "", "", "", skip("every item in " + r.List + " is also shown to user B, so none is private to A")
}

// private returns what only the owner's answer says, compared with pages that show no item.
func (t *test) private(ctx context.Context, owner *session, path, id, none string, others ...*session) (words, error) {
	first, r, err := t.get(ctx, owner, path)
	if err != nil {
		return nil, err
	}
	if first == nil {
		return nil, skip(fmt.Sprintf("user %s cannot open it (status %d)", owner.who, r.Status))
	}
	again, _, err := t.get(ctx, owner, path) // some parts differ every time
	if err != nil {
		return nil, err
	}
	empty := []words{}
	for _, s := range append([]*session{owner}, others...) {
		r, err := t.send(ctx, s, "GET", none, "", nil)
		if err != nil {
			return nil, err
		}
		empty = append(empty, read(r.Body))
	}
	out := first.both(again).without(empty...)
	if id != "" {
		out.drop(id)
	}
	if len(out) == 0 {
		return nil, skip("its answer is the same as for something that does not exist")
	}
	return out, nil
}

// sees asks as someone else, twice when it matters.
func (t *test) sees(ctx context.Context, s *session, path string, secret words) (float64, error) {
	best := 1.0
	for range 2 {
		w, _, err := t.get(ctx, s, path)
		if err != nil {
			return 0, err
		}
		if best = min(best, secret.share(w)); best < partly {
			break
		}
	}
	return best, nil
}

func (t *test) owner(ctx context.Context, r access.Route) error {
	path, id, none, err := t.item(ctx, r)
	if err != nil {
		return err
	}
	secret, err := t.private(ctx, t.a, path, id, none, t.b, t.anonymous)
	if err != nil {
		return err
	}
	asNobody, err := t.sees(ctx, t.anonymous, path, secret)
	if err != nil {
		return err
	}
	if asNobody >= leaked {
		t.report(r, "A3", "access-without-login", "Private data can be opened without logging in",
			"someone who is not logged in received an item of user A",
			"Anyone who can reach the app can read users' data by trying addresses.", "Require a login for this route, then check that the item belongs to that user.")
		return nil
	}
	asB, err := t.sees(ctx, t.b, path, secret)
	if err != nil {
		return err
	}
	switch {
	case asB >= leaked:
		t.report(r, "A1", "access-other-user", "One user can open another user's data", "user B received an item of user A",
			"Any logged-in user can read other people's data by changing the ID in the address.", "Load the item together with its owner, for example by ID and the logged-in user's ID.")
	case max(asB, asNobody) >= partly:
		t.out.AddCoverage(model.Coverage{Part: "please check", Status: model.Skipped, Detail: r.Method + " " + r.Path + ": others see a small part of user A's item. Is that intended?"})
	}
	return nil
}

func (t *test) fixed(r access.Route) (path, none string, err error) {
	path = r.Path
	if r.Example != "" {
		path = r.Example
	}
	if parameter.MatchString(path) {
		return "", "", skip("set example to a full path without {names}")
	}
	return path, "/sqrt-no-such-page", nil // many apps answer alike for everything below one folder
}

func (t *test) onlyUsers(ctx context.Context, r access.Route) error {
	path, none, err := t.fixed(r)
	if err != nil {
		return err
	}
	secret, err := t.private(ctx, t.a, path, "", none, t.anonymous)
	if err != nil {
		return err
	}
	got, err := t.sees(ctx, t.anonymous, path, secret)
	if err != nil {
		return err
	}
	if got >= leaked {
		t.report(r, "A3", "access-without-login", "Page for users can be opened without logging in", "someone who is not logged in received the same content as user A",
			"Anyone who can reach the app can use this.", "Require a login for this route.")
	}
	return nil
}

func (t *test) onlyAdmin(ctx context.Context, r access.Route) error {
	path, none, err := t.fixed(r)
	if err != nil {
		return err
	}
	proven := t.admin != nil
	var secret words
	if proven {
		if secret, err = t.private(ctx, t.admin, path, "", none, t.a, t.anonymous); err != nil {
			return err
		}
	} else {
		_, page, err := t.get(ctx, t.a, path)
		if err != nil {
			return err
		}
		if !fine(page.Status) {
			return nil // refused, as it should be
		}
		if refused.Match(page.Body) {
			return skip("its answer could be a refusal. Add an admin account to be sure")
		}
		if secret, err = t.private(ctx, t.a, path, "", none, t.anonymous); err != nil {
			return err
		}
	}
	for _, s := range []*session{t.anonymous, t.a} {
		got, err := t.sees(ctx, s, path, secret)
		if err != nil {
			return err
		}
		if got < leaked {
			continue
		}
		who := "the ordinary user A"
		if s == t.anonymous {
			who = "someone who is not logged in"
		}
		f := t.finding(r, "A2", "access-admin", "Admin page opens for people who are not admins", who+" received its content",
			"Anyone with an ordinary account, or none, can use functions meant for administrators.", "Check the role on the server for every admin route.")
		if !proven {
			f.Confidence = model.Likely
			f.Why += " No admin account was given, so the content could not be compared with what an admin sees."
		}
		t.open++
		t.out.AddFinding(f)
		return nil
	}
	return nil
}

// change tries to alter A's item as B.
func (t *test) change(ctx context.Context, r access.Route) error {
	switch {
	case r.Method == "DELETE":
		return skip("nothing is ever deleted")
	case !t.Writes:
		return skip("it changes data. To test changes, use a test database and add --allow-writes")
	case len(r.Body) == 0:
		return skip("set body to the change that user B should try")
	case r.Who != access.Owner || r.Method == "POST":
		return skip("only changes to a user's own items can be tested")
	}
	path, id, _, err := t.item(ctx, r)
	if err != nil {
		return err
	}
	before, a, err := t.get(ctx, t.a, path)
	if err != nil {
		return err
	}
	if before == nil {
		return skip(fmt.Sprintf("user A cannot open %s to see the result (status %d)", r.Path, a.Status))
	}
	var body bytes.Buffer
	if json.Compact(&body, r.Body) != nil {
		return skip("its body is not JSON")
	}
	wanted := read(body.Bytes()).without(before).drop(id)
	if len(wanted) == 0 {
		return skip("its body would change nothing in user A's item")
	}
	if _, err := t.send(ctx, t.b, r.Method, path, "application/json", body.Bytes()); err != nil {
		return err
	}
	after, _, err := t.get(ctx, t.a, path)
	if err != nil {
		return err
	}
	if wanted.share(after) >= leaked {
		t.report(r, "A1", "access-change-other-user", "One user can change another user's data", "user B changed an item of user A",
			"Any logged-in user can alter other people's data by changing the ID in the address.", "Check that the item belongs to the logged-in user before changing it.")
	}
	return nil
}

func (t *test) finding(r access.Route, class, id, title, evidence, why, fix string) model.Finding {
	f := model.Finding{ID: id, Class: class, Title: title, Evidence: r.Method + " " + r.Path + ": " + evidence, Why: why, Fix: fix,
		Producer: "sqrt access test", Severity: model.High, Confidence: model.Likely, Location: model.Location{File: r.File, Line: r.Line}}
	if t.Map.Confirmed {
		f.Confidence = model.Confirmed
	} else {
		f.Why += " This is marked LIKELY because nobody has confirmed who should have access: see confirmed in " + access.FileName + "."
	}
	return f
}

func (t *test) report(r access.Route, class, id, title, evidence, why, fix string) {
	t.open++
	t.out.AddFinding(t.finding(r, class, id, title, evidence, why, fix))
}
