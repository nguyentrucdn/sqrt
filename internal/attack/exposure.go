package attack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// An exposure is a sensitive path, recognised by the file's own structure so that an
// ordinary 200 answer is not mistaken for it.
type exposure struct {
	class, id, path, title, why, fix string
	sev                              model.Level
	ok                               func(body []byte) bool
}

var gitSection = regexp.MustCompile(`(?m)repositoryformatversion\s*=|^\s*\[remote "|^\s*\[branch "`)
var gitHead = regexp.MustCompile(`(?m)^ref:\s+refs/`)
var envLine = regexp.MustCompile(`(?m)^(export\s+)?[A-Z][A-Z0-9_]{2,}=\S`)
var looksHTML = regexp.MustCompile(`(?i)<html|<body|<!doctype|</[a-z]+>`)

var exposures = []exposure{
	{"C3", "exposed-git", "/.git/config", "The .git folder is public",
		"Anyone can download the source code and its history, which often holds secrets.",
		"Block access to the .git folder, or do not deploy it.", model.High,
		func(b []byte) bool { return gitSection.Match(b) }},
	{"C3", "exposed-git", "/.git/HEAD", "The .git folder is public",
		"Anyone can download the source code and its history, which often holds secrets.",
		"Block access to the .git folder, or do not deploy it.", model.High,
		func(b []byte) bool { return gitHead.Match(b) }},
	{"C3", "exposed-env", "/.env", "An environment file is public",
		"Environment files usually hold passwords, keys and other secrets.",
		"Block access to .env, and move secrets out of the web folder.", model.High,
		func(b []byte) bool { return !looksHTML.Match(b) && len(envLine.FindAll(b, 3)) >= 2 }},
	{"C3", "exposed-ds-store", "/.DS_Store", "A .DS_Store file is public",
		"This macOS file lists the names of other files, which helps an attacker map the site.",
		"Block access to .DS_Store and remove it from the web folder.", model.Medium,
		func(b []byte) bool { return bytes.HasPrefix(b, []byte("\x00\x00\x00\x01Bud1")) }},
	{"C1", "debug-endpoint", "/debug/vars", "A debug endpoint is public",
		"The Go expvar page exposes command line and memory details of the server.",
		"Do not register /debug/vars in production, or require a login for it.", model.Medium,
		func(b []byte) bool {
			return bytes.Contains(b, []byte("memstats")) && bytes.Contains(b, []byte("cmdline"))
		}},
	{"C1", "spring-env", "/actuator/env", "The Spring Actuator environment is public",
		"It lists the app's settings and environment variables. Newer versions hide the values, but older ones may show passwords.",
		"Do not expose the env endpoint (management.endpoints.web.exposure), or require a login for it.", model.High,
		func(b []byte) bool {
			var v struct {
				Profiles *[]string `json:"activeProfiles"`
				Sources  *[]any    `json:"propertySources"`
			}
			return json.Unmarshal(b, &v) == nil && v.Profiles != nil && v.Sources != nil
		}},
}

// silent says why an answer does not show whether a path is public, or nothing if it does.
func silent(r Reply) string {
	switch {
	case errors.Is(r.Err, guard.ErrStopped):
		return stopped
	case errors.Is(r.Err, guard.ErrTooLarge):
		return "the answer was too large"
	case r.Err != nil:
		return "the app gave no answer"
	case r.Status == 429 || r.Status >= 500:
		return fmt.Sprintf("the app was busy or gave an error (status %d)", r.Status)
	}
	return ""
}

// closed reports an answer that may come from a login or a firewall, and not from the app.
func closed(r Reply) bool { return r.Status == 401 || r.Status == 403 || r.Status/100 == 3 }

// RunExposure asks the site for a fixed list of sensitive paths.
func RunExposure(ctx context.Context, send Send) (found []model.Finding, notTested map[string]string) {
	notTested = map[string]string{}
	seen := map[string]bool{}
	get := func(path string) Reply {
		return send(ctx, Request{Method: "GET", Path: path, Headers: map[string]string{}, Guess: true})
	}
	madeUp := func() string { return "-sqrt-" + strings.ToLower(rand.Text()[:8]) }
	var shut, late []string // paths behind a login or a firewall, and those since the last other answer
	open := false           // whether any other answer counted
	for _, e := range exposures {
		if seen[e.id] {
			continue
		}
		r := Reply{Err: ctx.Err()}
		if r.Err == nil {
			r = get(e.path)
		}
		if ctx.Err() != nil {
			notTested[e.path] = interrupted
			continue
		}
		if why := silent(r); why != "" {
			notTested[e.path] = why
			continue
		}
		if closed(r) {
			shut, late = append(shut, e.path), append(late, e.path)
			continue
		}
		open, late = true, nil
		if r.Status < 200 || r.Status >= 300 || !e.ok(r.Body) {
			continue
		}
		// A site that answers everything: make sure a made-up sibling does not match too.
		control := get(e.path + madeUp())
		if why := silent(control); why != "" {
			notTested[e.path] = "it seemed to be there, but could not be compared with a made-up address: " + why
			continue
		}
		if e.ok(control.Body) {
			notTested[e.path] = "the site answers every address with the same kind of page, so this could not be judged"
			continue
		}
		if again := get(e.path); !e.ok(again.Body) {
			notTested[e.path] = "it seemed to be there, but a second request gave another answer"
			continue
		}
		seen[e.id] = true
		found = append(found, model.Finding{
			Class: e.class, ID: e.id, Title: e.title, Confidence: model.Confirmed, Severity: e.sev,
			Evidence: "GET " + e.path + " returned a file with the expected structure",
			Why:      e.why, Fix: e.fix, Producer: "attack", Location: model.Location{File: "GET " + e.path},
		})
	}
	// The last answers may be refusals because a firewall began to block sqrt. Then it
	// also refuses an address that cannot exist.
	if open && len(late) > 0 && ctx.Err() == nil && closed(get("/"+madeUp())) {
		for _, path := range late {
			notTested[path] = "a login or a firewall started to refuse every address during the run"
		}
	}
	if !open {
		for _, path := range shut {
			notTested[path] = "every address is behind a login or a firewall, or redirects"
		}
	}
	return found, notTested
}
