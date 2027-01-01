package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"sqrt/internal/access"
	"sqrt/internal/core"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/probe"
	"sqrt/internal/report"
	"sqrt/internal/source"
	"sqrt/packs"
)

func testUser(name string) probe.Account {
	get := func(s string) string { return strings.TrimSpace(os.Getenv("SQRT_" + name + "_" + s)) }
	return probe.Account{User: get("USER"), Password: os.Getenv("SQRT_" + name + "_PASSWORD"), Token: get("TOKEN"), Cookie: get("COOKIE")}
}

// access makes the map of an app and, if its address is given, runs the two-user test.
func (a app) access(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	o, err := parse("access", args)
	if err != nil {
		return exitFailed, err
	}
	var client *guard.LocalClient
	if o.url != "" {
		if client, err = guard.Local(o.url); err != nil {
			return exitFailed, usageError(err.Error())
		}
	}
	s, err := (source.Folder{}).Acquire(ctx, o.target, nil)
	if err != nil {
		return exitFailed, err
	}
	file := filepath.Join(s.Root, access.FileName)
	m, ok, err := access.Load(file)
	if err != nil {
		return exitFailed, err
	}
	say := func(format string, args ...any) { fmt.Fprintln(stderr, report.Clean(fmt.Sprintf(format, args...))) }
	if !ok || o.refresh {
		if err := a.findRoutes(ctx, o, s, &m, say, stderr); err != nil {
			return exitFailed, err
		}
		if err := m.Save(file); err != nil {
			return exitFailed, err
		}
		say("Wrote %s. Check who may use each route, add missing ones, then set confirmed to true.", file)
	}
	if client == nil {
		say("To run the test, start your app and add --url http://localhost:PORT")
		return exitOK, nil
	}
	if o.writes {
		say("Changes will be tested: user B will try to change user A's data. Use a test database.")
	}
	t := &model.Snapshot{Root: s.Root, Target: model.Target{Raw: o.url, Kind: "running app", Name: s.Target.Name}}
	r := core.Scan(ctx, t, model.Own, map[string]core.Check{"access test": accessTest{probe.Options{
		Map: m, Client: client, A: testUser("A"), B: testUser("B"), Admin: testUser("ADMIN"), Writes: o.writes, Log: func(s string) { say("%s", s) },
	}}})
	if ctx.Err() != nil {
		return exitFailed, errors.New("stopped")
	}
	r.Tools = map[string]string{"sqrt": version}
	if err := write(r, o, stdout); err != nil {
		return exitFailed, err
	}
	return exitCode(r, model.Level(strings.ToUpper(o.failOn))), nil
}

type accessTest struct{ o probe.Options }

func (t accessTest) Run(ctx context.Context, _ *model.Snapshot, _ model.Mode, out model.Sink) error {
	return probe.Run(ctx, t.o, out)
}

// findRoutes adds the routes found by rules, and by AI if the user allows it.
func (a app) findRoutes(ctx context.Context, o options, s *model.Snapshot, m *access.Map, say func(string, ...any), stderr io.Writer) error {
	for _, dir := range o.packs {
		if inside(s.Root, dir) {
			return fmt.Errorf("the pack %s is inside the app being checked; copy it somewhere else first", dir)
		}
	}
	routes, used, notes, err := access.Find(ctx, s.Root, packs.Builtin, o.packs)
	if err != nil {
		return err
	}
	for _, n := range notes {
		say("! %s", n)
	}
	if len(used) > 0 {
		say("Found %d routes, %d of them new, using: %s", len(routes), m.Add(routes), strings.Join(used, ", "))
	} else {
		say("No route was recognised by our rules. Add routes to the file yourself, or set up AI.")
	}
	r, why, err := a.service(ctx, o, s, model.Own, stderr)
	if err != nil {
		return err
	}
	if why != "" {
		say("AI did not look for more routes: %s", why)
		return nil
	}
	// Secrets must be known before any code is sent.
	first := core.Scan(ctx, s, model.Own, map[string]core.Check{"secrets": a.checks["secrets"]})
	more, problem, err := r.Routes(ctx, s, m.Routes, first.Findings, first.Coverage)
	if err != nil {
		return err
	}
	say("AI added %d routes. Please check these first.", m.Add(more))
	if problem != "" {
		say("! AI did not finish: %s", problem)
	}
	return nil
}
