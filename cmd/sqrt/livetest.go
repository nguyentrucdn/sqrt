package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/attack"
	"sqrt/internal/core"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/probe"
	"sqrt/internal/report"
	"sqrt/internal/source"
)

const attackMaxBody = 5 << 20

// testApp sends harmless attacks to a running app and proves injection flaws.
func (a app) testApp(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	o, err := parse("test", args)
	if err != nil {
		return exitFailed, err
	}
	address, err := guard.ParseAddress(o.url)
	if err != nil {
		return exitFailed, usageError("give the app's address with --url, such as --url http://localhost:3000: " + err.Error())
	}
	s, err := (source.Folder{}).Acquire(ctx, o.app, nil)
	if err != nil {
		return exitFailed, err
	}
	say := func(format string, args ...any) { fmt.Fprintln(stderr, report.Clean(fmt.Sprintf(format, args...))) }
	file := filepath.Join(s.Root, access.FileName)
	m, ok, err := access.Load(file)
	if err != nil {
		return exitFailed, err
	}
	if !ok || o.refresh {
		if err := a.findRoutes(ctx, o, s, &m, say, stderr); err != nil {
			return exitFailed, err
		}
		if err := m.Save(file); err != nil {
			return exitFailed, err
		}
		say("Wrote %s. Check the routes and their inputs, add any that are missing, then run the test again.", file)
		return exitOK, nil
	}

	client, err := a.reach(ctx, address, o, stderr)
	if err != nil {
		return exitFailed, err
	}
	headers, setCookies, err := probe.LoginDetail(ctx, client, testUser("A"), m.Login)
	if err != nil {
		return exitFailed, err
	}

	var cb attack.Callback
	if address.Local {
		l, err := guard.Listen(ctx)
		if err != nil {
			return exitFailed, err
		}
		defer l.Close()
		cb = l
	}

	t := &model.Snapshot{Root: s.Root, Target: model.Target{Raw: short(address), Kind: "running app", Name: s.Target.Name}}
	check := attackTest{client: client, headers: headers, setCookies: setCookies, m: m, cb: cb, only: o.only, nuclei: a.nuclei,
		https: strings.HasPrefix(address.URL, "https:"), changes: o.changes, userA: testUser("A").User, userB: testUser("B").User, log: func(s string) { say("%s", s) }}
	r := core.Scan(ctx, t, model.Own, map[string]core.Check{"injection tests": check})
	r.Tools = map[string]string{"sqrt": version}
	if err := write(r, o, stdout); err != nil {
		return exitFailed, err
	}
	return exitCode(r, model.Level(strings.ToUpper(o.failOn))), nil
}

type attackTest struct {
	client     *guard.AppClient
	headers    map[string]string
	setCookies []string
	m          access.Map
	cb         attack.Callback
	only       string
	https      bool
	changes    bool
	userA      string
	userB      string
	log        func(string)
	nuclei     nucleiFunc
}

// notBuilt names what the approved design has and sqrt does not, for every report.
const notBuilt = "forged requests (A8), file upload (B8), XML (B9), races (H1), forgotten APIs (C5), source maps (C3), expired tokens and old sessions after logout (A7), NoSQL (B1)"

// repeat is the command that shows a finding again. only is a route or a flow, or empty
// for a check that is not tied to one.
func repeat(only string, changes bool) string {
	command := "sqrt test ..."
	if changes {
		command += " --allow-changes"
	}
	switch {
	case only == "":
		return command + " (without --only)"
	case strings.ContainsAny(only, "\"$`\\!"): // a shell would change these
		return command + " --only '" + strings.ReplaceAll(only, "'", `'\''`) + "'"
	}
	return command + ` --only "` + only + `"`
}

// wholeClass matches the reasons that are about a class, and not about a route or a flow.
var wholeClass = regexp.MustCompile(`^[A-L]\d+\b`)

func (c attackTest) Run(ctx context.Context, _ *model.Snapshot, _ model.Mode, out model.Sink) error {
	var left []string         // what the requests with changes may leave behind
	sent := map[string]bool{} // so that a skipped step is one that sqrt did not do itself
	send := func(ctx context.Context, r attack.Request) attack.Reply {
		h := maps.Clone(r.Headers)
		if h == nil {
			h = map[string]string{}
		}
		if r.Kind != "" {
			h["Content-Type"] = r.Kind
		}
		by := c.client.Send
		if r.Guess {
			by = c.client.SendGuess
		}
		start := time.Now()
		reply, err := by(ctx, r.Method, r.Path, h, r.Body, attackMaxBody)
		took := time.Since(start)
		path := access.WithoutQuery(r.Path)
		sent[r.Method+" "+path] = true
		if r.Leaves != "" && reply.Tried && !slices.Contains(left, r.Leaves) {
			left = append(left, r.Leaves)
		}
		c.log(fmt.Sprintf("%-5s %s: %d", r.Method, path, reply.Status))
		return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Took: took, Err: err}
	}

	leaks := map[string]bool{} // routes with an error that shows internal details
	add := func(found []model.Finding, only func(model.Finding) string, changes bool) {
		for _, f := range found {
			name := only(f)
			if f.ID == "error-leak" {
				if leaks[name] {
					continue
				}
				leaks[name] = true
			}
			f.Repeat = repeat(name, changes)
			out.AddFinding(f)
		}
	}
	itsPlace := func(f model.Finding) string { return f.Location.File }
	wholeRun := func(model.Finding) string { return "" }

	skip := func(where, why string) {
		out.AddCoverage(model.Coverage{Part: model.NotTested, Status: model.Skipped, Where: where, Detail: why})
	}
	notDone := func(why map[string]string, group string) {
		for _, at := range slices.Sorted(maps.Keys(why)) {
			if wholeClass.MatchString(at) {
				skip("", at+": "+why[at])
			} else {
				skip(at+group, why[at])
			}
		}
	}
	ended := func() bool { return c.client.Stopped() != nil || ctx.Err() != nil }

	tested, routes := 0, 0
	safe := c.safeRoutes(skip)
	classes := map[string]string{} // what the injection tests cannot do on this app
	for _, r := range safe {
		path, vals, okPath := r.Concrete()
		if !okPath {
			skip(r.Name(), "set example to a full path, so its parameters can be filled")
			continue
		}
		inputs := r.ReadInputs()
		if len(inputs) == 0 {
			skip(r.Name(), "no inputs listed. Add inputs to "+access.FileName)
			continue
		}
		base := attack.Request{Method: r.Method, Path: path, Headers: maps.Clone(c.headers)} // as user A
		before := tested
		for _, in := range inputs {
			if !ended() {
				found, not := attack.Run(ctx, send, attack.Spot{Base: base, In: in, Value: normalValue(in, path, vals)}, c.cb)
				add(found, func(model.Finding) string { return r.Name() }, false)
				maps.Copy(classes, not)
			}
			if ended() {
				skip(r.Name()+" ("+in.Name+")", attack.Ended(ctx))
				continue
			}
			tested++
		}
		if tested > before {
			routes++
		}
	}
	for _, id := range slices.Sorted(maps.Keys(classes)) {
		skip("", id+" "+classes[id])
	}

	found, not := attack.RunAuth(ctx, send, attack.Auth{Headers: c.headers, SetCookies: c.setCookies}, safe)
	add(found, func(f model.Finding) string { return strings.TrimPrefix(f.Location.File, "login") }, false)
	notDone(not, " (login tests)")
	if len(safe) > 0 {
		f, why := attack.BrowserHeaders(ctx, send, c.headers, safe, c.https)
		if f != nil {
			add([]model.Finding{*f}, itsPlace, false)
		}
		if why != "" {
			skip("", "C2 browser protection headers: "+why)
		}
	}
	if c.only == "" { // site-wide checks, not tied to one route
		found, not := attack.RunExposure(ctx, send)
		add(found, wholeRun, false)
		notDone(not, "")
	}
	// Change tests run only when the user allowed them. After a stop they send nothing,
	// but still say that they were not done.
	changesDone := 0
	ch := attack.Changes{Routes: c.m.Routes, Flows: c.m.Flows, AuthA: c.headers, Login: c.m.Login, UserA: c.userA, UserB: c.userB, Only: c.only, Sent: sent}
	switch {
	case c.changes:
		found, not, n := attack.RunChanges(ctx, send, ch)
		changesDone = n
		add(found, itsPlace, true)
		notDone(not, "")
		if len(left) > 0 {
			out.AddCoverage(model.Coverage{Part: "data may be changed", Status: model.Completed,
				Detail: "sqrt does not undo anything, so changes stay: " + strings.Join(left, "; ") + ". Reset the test data"})
		}
	case c.only == "" || ch.Selected():
		skip("", "change tests (A5 mass assignment, A6 attempt limit, A10 skipped step, H3 forged webhook): run with --allow-changes to test these")
	}
	// Nuclei comes last, because it asks for many addresses that most apps do not have.
	if c.only == "" {
		c.runNuclei(ctx, out)
	}
	out.AddCoverage(model.Coverage{Part: "not built yet", Status: model.Skipped, Detail: notBuilt})
	detail := fmt.Sprintf("tested %d inputs on %d routes", tested, routes)
	if c.changes {
		detail += fmt.Sprintf(", and ran %d change tests", changesDone)
	}
	if err := c.client.Stopped(); err != nil && ctx.Err() == nil {
		out.AddCoverage(model.Coverage{Part: "injection tests", Status: model.Failed, Required: true, Detail: "stopped early: " + strings.TrimPrefix(err.Error(), guard.ErrStopped.Error()+": ") + "; " + detail})
		return nil
	}
	if ctx.Err() != nil {
		out.AddCoverage(model.Coverage{Part: "injection tests", Status: model.Failed, Required: true, Detail: "interrupted; " + detail})
		return nil
	}
	status := model.Completed
	if tested == 0 && changesDone == 0 {
		status = model.Failed
		detail = "no input could be tested. Add routes and inputs to " + access.FileName
		if c.changes {
			detail = "no test reached a verdict. The reasons are listed as not tested"
		}
	}
	out.AddCoverage(model.Coverage{Part: "injection tests", Status: status, Required: true, Detail: detail})
	return nil
}

// safeRoutes returns the routes whose inputs may be tested, and names the rest.
func (c attackTest) safeRoutes(skip func(where, why string)) (safe []access.Route) {
	for _, r := range c.m.Routes {
		if c.only != "" && !strings.EqualFold(access.WithoutQuery(c.only), r.Name()) {
			continue
		}
		switch {
		case strings.EqualFold(r.Method, "DELETE"): // also if it is marked reads_only
			skip(r.Name(), "nothing is ever deleted")
		case r.Method != "GET" && r.Method != "HEAD" && !r.ReadsOnly:
			r.ReadsOnly = true // only to list its inputs
			inputs := r.ReadInputs()
			for _, in := range inputs {
				skip(r.Name()+" ("+in.Name+")", writesData)
			}
			if len(inputs) == 0 && !(c.changes && attack.Covers(r)) { // the change tests report on those
				skip(r.Name(), writesData)
			}
		case probe.NamesAction(r.Path) || probe.NamesAction(r.Example):
			skip(r.Name(), "its name suggests that opening it changes something")
		default:
			safe = append(safe, r)
		}
	}
	return safe
}

const writesData = `injection into a request that may change data is not built yet, also not for --allow-changes. If the route only reads, add "reads_only": true`

// normalValue finds an ordinary value for an input.
func normalValue(in access.Input, path string, inPath map[string]string) string {
	switch {
	case in.Place == "path":
		return inPath[in.Name]
	case in.Place == "query" && in.Example == "":
		_, raw, _ := strings.Cut(path, "?")
		q, _ := url.ParseQuery(raw)
		return q.Get(in.Name)
	}
	return in.Example
}
