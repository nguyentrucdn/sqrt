package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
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
		changes: o.changes, userA: testUser("A").User, userB: testUser("B").User, log: func(s string) { say("%s", s) }}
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
	changes    bool
	userA      string
	userB      string
	log        func(string)
	nuclei     nucleiFunc
}

func (c attackTest) Run(ctx context.Context, _ *model.Snapshot, _ model.Mode, out model.Sink) error {
	var left []string         // what the requests with changes may leave behind
	sent := map[string]bool{} // so that a skipped step is one that sqrt did not do itself
	sender := func(withAuth bool) attack.Send {
		return func(ctx context.Context, r attack.Request) attack.Reply {
			h := map[string]string{}
			if withAuth {
				for k, v := range c.headers {
					h[k] = v
				}
			}
			for k, v := range r.Headers {
				h[k] = v
			}
			if r.Kind != "" {
				h["Content-Type"] = r.Kind
			}
			start := time.Now()
			reply, err := c.client.Send(ctx, r.Method, r.Path, h, r.Body, attackMaxBody)
			took := time.Since(start)
			path := access.WithoutQuery(r.Path)
			sent[r.Method+" "+path] = true
			if r.Leaves != "" && reply.Tried && !slices.Contains(left, r.Leaves) {
				left = append(left, r.Leaves)
			}
			c.log(fmt.Sprintf("%-5s %s: %d", r.Method, path, reply.Status))
			return attack.Reply{Status: reply.Status, Headers: map[string][]string(reply.Headers), Body: reply.Body, Took: took, Err: err}
		}
	}

	notDone := func(part string, why map[string]string) {
		for _, at := range slices.Sorted(maps.Keys(why)) {
			out.AddCoverage(model.Coverage{Part: part, Status: model.Skipped, Detail: at + ": " + why[at]})
		}
	}

	tested, routes := 0, 0
	var safe []access.Route
	for _, r := range c.m.Routes {
		if c.only != "" && !strings.EqualFold(access.WithoutQuery(c.only), r.Name()) {
			continue
		}
		if strings.EqualFold(r.Method, "DELETE") { // also if it is marked reads_only
			out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped, Detail: r.Name() + ": nothing is ever deleted"})
			continue
		}
		if c.changes && attack.Covers(r) && r.Method != "GET" && r.Method != "HEAD" && !r.ReadsOnly {
			continue // the change tests below report on it
		}
		if probe.NamesAction(r.Path) || probe.NamesAction(r.Example) {
			out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped,
				Detail: r.Name() + ": its name suggests that opening it changes something"})
			continue
		}
		safe = append(safe, r)
	}
	for _, r := range safe {
		if c.client.Stopped() != nil || ctx.Err() != nil {
			break
		}
		if r.Method != "GET" && r.Method != "HEAD" && !r.ReadsOnly {
			out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped,
				Detail: r.Name() + ": a request that may change data. Add \"reads_only\": true if it only reads, or use --allow-changes"})
			continue
		}
		path, vals, okPath := r.Concrete()
		if !okPath {
			out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped,
				Detail: r.Name() + ": set example to a full path, so its parameters can be filled"})
			continue
		}
		inputs := r.ReadInputs()
		if len(inputs) == 0 {
			out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped,
				Detail: r.Name() + ": no inputs listed. Add inputs to " + access.FileName})
			continue
		}
		routes++
		base := attack.Request{Method: r.Method, Path: path, Headers: map[string]string{}}
		for k, v := range c.headers {
			base.Headers[k] = v // run the injection tests as user A
		}
		for _, in := range inputs {
			if c.client.Stopped() != nil || ctx.Err() != nil {
				break
			}
			value := in.Example
			switch {
			case in.Place == "path":
				value = vals[in.Name]
			case in.Place == "query" && value == "":
				if _, raw, ok := strings.Cut(path, "?"); ok {
					q, _ := url.ParseQuery(raw)
					value = q.Get(in.Name)
				}
			}
			cb := c.cb
			found, not := attack.Run(ctx, sender(false), attack.Spot{Base: base, In: in, Value: value}, cb)
			for _, f := range found {
				out.AddFinding(f)
			}
			for _, why := range not {
				out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped, Detail: r.Name() + " (" + in.Name + "): " + why})
			}
			tested++
		}
	}
	if c.client.Stopped() == nil && ctx.Err() == nil {
		authFound, authNot := attack.RunAuth(ctx, sender(false), attack.Auth{Headers: c.headers, SetCookies: c.setCookies}, safe)
		for _, f := range authFound {
			out.AddFinding(f)
		}
		notDone("not tested", authNot)
		if c.only == "" { // site-wide checks, not tied to one route
			exFound, exNot := attack.RunExposure(ctx, sender(false))
			for _, f := range exFound {
				out.AddFinding(f)
			}
			notDone("not tested", exNot)
			if c.client.Stopped() == nil && ctx.Err() == nil {
				c.runNuclei(ctx, out)
			}
		}
	}
	// Change tests run only when the user allowed them. After a stop they send nothing,
	// but still say that they were not done.
	changesDone := 0
	ch := attack.Changes{Routes: c.m.Routes, Flows: c.m.Flows, AuthA: c.headers, Login: c.m.Login, UserA: c.userA, UserB: c.userB, Only: c.only, Sent: sent}
	switch {
	case c.changes:
		found, not, n := attack.RunChanges(ctx, sender(false), ch)
		changesDone = n
		for _, f := range found {
			out.AddFinding(f)
		}
		notDone("not tested (changes)", not)
		if len(left) > 0 {
			out.AddCoverage(model.Coverage{Part: "data may be changed", Status: model.Completed,
				Detail: "sqrt does not undo anything, so changes stay: " + strings.Join(left, "; ") + ". Reset the test data"})
		}
	case c.only == "" || ch.Selected():
		out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped,
			Detail: "change tests (A5 mass assignment, A6 attempt limit, A10 skipped step, H3 forged webhook): run with --allow-changes to test these"})
	}
	detail := fmt.Sprintf("tested %d inputs on %d routes", tested, routes)
	if c.changes {
		detail += fmt.Sprintf(", and ran %d change tests", changesDone)
	}
	if err := c.client.Stopped(); err != nil {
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
