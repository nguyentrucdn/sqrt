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

	// Shares of the private content that someone else received.
	leaked   = 0.9 // of a whole page, which has other words too
	leakedOf = 0.6 // of the item's own fields
	partly   = 0.2
)

// Options says what to test and how.
type Options struct {
	Map    access.Map
	Client *guard.AppClient
	A, B   Account
	Admin  Account // optional
	Writes bool
	Log    func(string) // may be nil
}

type test struct {
	Options
	client                 *guard.AppClient
	log                    func(string)
	out                    model.Sink
	sent                   int
	a, b, admin, anonymous *session
	tested, open           int
	stopped                string // why, if it ended early
}

var (
	verbs = regexp.MustCompile(`(?i)^(log-?out|log-?off|sign-?out|delete|del|remove|destroy|erase|drop|cancel|close|reset|revoke|disable|enable|deactivate|activate|suspend|ban|block|unblock|unsubscribe|subscribe|confirm|accept|reject|approve|decline|pay|charge|refund|purge|clear|flush|run|execute|exec|start|stop|restart|send|resend|toggle|trigger|create|add|update|edit|save|set|import|sync|migrate|install|uninstall|leave|join|vote|like|follow|unfollow|archive|restore|publish|unpublish|impersonate)$`)
	camel = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	parts = regexp.MustCompile(`[/_.-]+`)
)

// NamesAction reports that a path's name suggests opening it changes something, so it
// should not be probed by default.
func NamesAction(p string) bool { return risky(p) }

// risky reports whether a path names an action. Some apps act on ordinary page views.
func risky(p string) bool {
	p, _, _ = strings.Cut(p, "?")
	for _, w := range parts.Split(camel.ReplaceAllString(p, "$1-$2"), -1) {
		if verbs.MatchString(w) {
			return true
		}
	}
	return false
}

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
		if t.stop(ctx); t.stopped != "" { // what was proven so far is still reported
			break
		}
		err := t.route(ctx, r)
		var s skip
		switch {
		case t.stop(ctx):
			t.note(r, "the run stopped here")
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
	if t.stop(ctx) {
		out.AddCoverage(model.Coverage{Part: "access test", Status: model.Failed, Required: true, Detail: "stopped before all routes were tested: " + t.stopped})
		return nil
	}
	if t.tested == 0 {
		out.AddCoverage(model.Coverage{Part: "access test", Status: model.Failed, Required: true, Detail: "no route could be tested"})
	}
	return nil
}

// stop notices that no more requests may be sent, whatever the last test made of that.
func (t *test) stop(ctx context.Context) bool {
	if err := t.client.Stopped(); ctx.Err() != nil {
		t.stopped = "interrupted or out of time"
	} else if err != nil {
		t.stopped = strings.TrimPrefix(err.Error(), guard.ErrStopped.Error()+": ")
	}
	return t.stopped != ""
}

func (t *test) note(r access.Route, why string) {
	t.out.AddCoverage(model.Coverage{Part: model.NotTested, Status: model.Skipped, Where: r.Name(), Detail: why})
}

func (t *test) route(ctx context.Context, r access.Route) error {
	switch {
	case r.Who == access.Unknown:
		return skip("say who may use it in " + access.FileName)
	case r.Who == access.Public:
		return skip("marked as public")
	case r.Method != "GET" && r.Method != "HEAD":
		return t.change(ctx, r)
	case risky(r.Path) || risky(r.List) || risky(r.Example):
		return skip("its name suggests that opening it changes something")
	case r.Who == access.Owner:
		return t.owner(ctx, r)
	case r.Who == access.Admin:
		return t.onlyAdmin(ctx, r)
	}
	return t.onlyUsers(ctx, r)
}

var csrf = regexp.MustCompile(`(?i)csrf|xsrf|forgery|authenticity.?token`)

func fine(status int) bool { return status >= 200 && status < 300 }

// trouble reports an answer that says how busy the app is, not what a user may see.
func trouble(status int) bool {
	return status == 429 || status == 502 || status == 503 || status == 504
}

// get returns the words of an answer, or nil if the app refused.
func (t *test) get(ctx context.Context, s *session, path string) (words, guard.AppReply, error) {
	r, err := t.send(ctx, s, "GET", path, "", nil)
	if err != nil || !fine(r.Status) {
		return nil, r, err
	}
	return read(r.Body), r, nil
}

var more = regexp.MustCompile(`(?i)"(next|next_?page|next_?cursor|has_?more|has_?next_?page|total_?pages|last_?page)"\s*:\s*("[^"]|true|[1-9]|\{)|rel=["']?next|[?&]page=2\b`)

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
		return "", "", "", skip(fmt.Sprintf("user A cannot open the list %s (status %d)", access.WithoutQuery(r.List), mine.Status))
	}
	_, theirs, err := t.get(ctx, t.b, r.List)
	if err != nil {
		return "", "", "", err
	}
	if !fine(theirs.Status) {
		return "", "", "", skip(fmt.Sprintf("user B cannot open the list %s (status %d)", access.WithoutQuery(r.List), theirs.Status))
	}
	all, shared := ids(mine.Body, r), ids(theirs.Body, r)
	if len(all) == 0 {
		return "", "", "", skip("no items of user A found in " + access.WithoutQuery(r.List) + ". Create one as user A, or set example")
	}
	fill := func(id string) string {
		return r.Path[:places[0][0]] + url.PathEscape(id) + r.Path[places[0][1]:]
	}
	for _, id := range all {
		if !slices.Contains(shared, id) {
			if len(shared) >= 10 && more.Match(theirs.Body) {
				return "", "", "", skip("user B's list " + access.WithoutQuery(r.List) + " has more pages, so an item could be shared with B. Set example to an item that only A may see")
			}
			return fill(id), id, fill(missing(id)), nil
		}
	}
	return "", "", "", skip("every item in " + access.WithoutQuery(r.List) + " is also shown to user B, so none is private to A")
}

// secret is what an answer says only because it is the owner's.
type secret struct {
	page  words
	own   words // the item's own fields, if the answer is JSON with that ID
	raw   string
	id    string
	owner *session
}

// working shows that a session is really logged in, with a page that answers it but does
// not answer strangers in the same way. Without this, every refusal could be an old token.
func (t *test) working(ctx context.Context, s *session) bool {
	if s.proven && s.page == "" {
		return false
	}
	try := []string{s.page}
	if !s.proven {
		try = nil
		for _, r := range t.Map.Routes {
			for _, p := range []string{r.List, r.Path} {
				if p != "" && (p == r.List || r.Method == "GET" && r.Who != access.Public) && !parameter.MatchString(p) && !risky(p) && !slices.Contains(try, p) && len(try) < 15 {
					try = append(try, p)
				}
			}
		}
		try = append(try, "/")
	}
	s.proven, s.page = true, ""
	for _, p := range try {
		mine, _, err := t.get(ctx, s, p)
		if err != nil || mine == nil {
			continue
		}
		theirs, r, err := t.get(ctx, t.anonymous, p)
		if err == nil && r.Status < 500 && !trouble(r.Status) && (theirs == nil || len(mine.without(theirs)) > 0) {
			s.page = p
			return true
		}
	}
	return false
}

// private finds the secret part of an owner's page. others may see everything that the
// pages for strangers and for other users already say.
func (t *test) private(ctx context.Context, owner *session, path, id, none string, others ...*session) (secret, error) {
	x := secret{id: id, owner: owner}
	first, r, err := t.get(ctx, owner, path)
	if err != nil {
		return x, err
	}
	if first == nil {
		return x, skip(fmt.Sprintf("user %s cannot open it (status %d)", owner.who, r.Status))
	}
	x.raw = string(r.Body)
	again, r2, err := t.get(ctx, owner, path) // some parts differ every time
	if err != nil {
		return x, err
	}
	empty := []words{}
	for _, s := range append([]*session{owner}, others...) {
		for _, p := range []string{none, "/"} {
			if p == path {
				continue
			}
			r, err := t.send(ctx, s, "GET", p, "", nil)
			if err != nil {
				return x, err
			}
			if trouble(r.Status) || r.Status >= 500 && p == "/" {
				return x, skip(fmt.Sprintf("the app answered with status %d, which proves nothing", r.Status))
			}
			empty = append(empty, read(r.Body))
		}
	}
	x.page = first.both(again).without(empty...)
	if id != "" {
		x.page.drop(id)
	}
	if o := own(r.Body, id); o != nil {
		x.own = o.both(own(r2.Body, id))
		if len(x.own) == 0 {
			x.own = nil
		}
	}
	if len(x.page) == 0 && x.own == nil {
		return x, skip("its answer is the same as for something that does not exist")
	}
	return x, nil
}

type verdict int

const (
	kept verdict = iota
	some         // part of it, or it is not clear
	all
)

// sees asks as someone else, and again when the answer is serious.
func (t *test) sees(ctx context.Context, s *session, path string, x secret) (verdict, error) {
	worst := all
	for range 2 {
		got, r, err := t.get(ctx, s, path)
		if err != nil {
			return kept, err
		}
		if got == nil {
			switch {
			case r.Status >= 300 && r.Status < 400, slices.Contains([]int{401, 403, 404, 410}, r.Status):
				// A refusal only counts if the user is really logged in, still.
				if s.who != nobody && !t.working(ctx, s) {
					return kept, skip("could not show that user " + s.who + " is logged in, so a refusal proves nothing")
				}
				return kept, nil
			}
			return kept, skip(fmt.Sprintf("the app answered %s with status %d, which proves nothing", s.who, r.Status))
		}
		v := kept
		share := x.page.share(got)
		if x.own != nil { // compare the item itself
			if share = x.own.share(own(r.Body, x.id)); share >= leakedOf {
				v = all
			}
		} else if share >= leaked {
			v = all
		}
		if v == kept && share >= partly {
			v = some
		}
		// Words of refusal that the owner's page does not have.
		if v == all && x.own == nil && len(refusal.FindString(string(r.Body))) > 0 && !refusal.MatchString(x.raw) {
			v = some
		}
		if worst = min(worst, v); worst == kept {
			if s.who != nobody && !t.working(ctx, s) {
				return kept, skip("could not show that user " + s.who + " is logged in, so the answer proves nothing")
			}
			return kept, nil
		}
	}
	return worst, nil
}

func (t *test) unclear(r access.Route, who string) {
	t.out.AddCoverage(model.Coverage{Part: "please check", Status: model.Skipped, Detail: r.Name() + ": " + who + " received part of it, or a page that is hard to judge. Is that intended?"})
}

func (t *test) owner(ctx context.Context, r access.Route) error {
	path, id, none, err := t.item(ctx, r)
	if err != nil {
		return err
	}
	x, err := t.private(ctx, t.a, path, id, none, t.b, t.anonymous)
	if err != nil {
		return err
	}
	asNobody, err := t.sees(ctx, t.anonymous, path, x)
	if err != nil {
		return err
	}
	if asNobody == all {
		t.report(r, "A3", "access-without-login", "Private data can be opened without logging in",
			"someone who is not logged in received an item of user A",
			"Anyone who can reach the app can read users' data by trying addresses.", "Require a login for this route, then check that the item belongs to that user.")
		return nil
	}
	asB, err := t.sees(ctx, t.b, path, x)
	if err != nil {
		return err
	}
	switch {
	case asB == all:
		t.report(r, "A1", "access-other-user", "One user can open another user's data", "user B received an item of user A",
			"Any logged-in user can read other people's data by changing the ID in the address.", "Load the item together with its owner, for example by ID and the logged-in user's ID.")
	case asB == some:
		t.unclear(r, "user B")
	case asNobody == some:
		t.unclear(r, "a stranger")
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
	x, err := t.private(ctx, t.a, path, "", none, t.anonymous)
	if err != nil {
		return err
	}
	got, err := t.sees(ctx, t.anonymous, path, x)
	if err != nil {
		return err
	}
	if got == some {
		t.unclear(r, "a stranger")
	}
	if got == all {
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
	var x secret
	if proven {
		if x, err = t.private(ctx, t.admin, path, "", none, t.a, t.anonymous); err != nil {
			return err
		}
	} else {
		_, page, err := t.get(ctx, t.a, path)
		if err != nil {
			return err
		}
		if !fine(page.Status) {
			_, err := t.sees(ctx, t.a, path, x) // refused, as it should be, if A is logged in
			return err
		}
		if refusal.Match(page.Body) {
			return skip("its answer could be a refusal. Add an admin account to be sure")
		}
		if x, err = t.private(ctx, t.a, path, "", none, t.anonymous); err != nil {
			return err
		}
	}
	for _, s := range []*session{t.anonymous, t.a} {
		got, err := t.sees(ctx, s, path, x)
		if err != nil {
			return err
		}
		if got == some {
			t.unclear(r, "user "+s.who)
		}
		if got != all {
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
		return skip(fmt.Sprintf("user A cannot open %s to see the result (status %d)", access.WithoutQuery(r.Path), a.Status))
	}
	var body bytes.Buffer
	if json.Compact(&body, r.Body) != nil {
		return skip("its body is not JSON")
	}
	wanted := read(body.Bytes()).without(before).drop(id)
	if len(wanted) == 0 {
		return skip("its body would change nothing in user A's item")
	}
	try, err := t.send(ctx, t.b, r.Method, path, "application/json", body.Bytes())
	if err != nil {
		return err
	}
	after, _, err := t.get(ctx, t.a, path)
	if err != nil {
		return err
	}
	if wanted.share(after) >= leaked {
		t.report(r, "A1", "access-change-other-user", "One user can change another user's data", "user B changed an item of user A",
			"Any logged-in user can alter other people's data by changing the ID in the address.", "Check that the item belongs to the logged-in user before changing it.")
		return nil
	}
	switch {
	case fine(try.Status):
		t.out.AddCoverage(model.Coverage{Part: "please check", Status: model.Skipped, Detail: r.Name() + ": the app accepted user B's change, but user A's page does not show it. Look in the database"})
	case csrf.Match(try.Body) || !slices.Contains([]int{401, 403, 404, 410}, try.Status):
		return skip(fmt.Sprintf("the app did not look at user B's change (status %d). It may want a form token or other fields", try.Status))
	case !t.working(ctx, t.b):
		return skip("could not show that user B is logged in, so a refusal proves nothing")
	}
	return nil
}

func (t *test) finding(r access.Route, class, id, title, evidence, why, fix string) model.Finding {
	f := model.Finding{ID: id, Class: class, Title: title, Evidence: r.Name() + ": " + evidence, Why: why, Fix: fix,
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
