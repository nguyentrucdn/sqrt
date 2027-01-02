package attack

import (
	"bytes"
	"context"
	"crypto/rand"
	"regexp"
	"strings"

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
}

// RunExposure asks the site for a fixed list of sensitive paths.
func RunExposure(ctx context.Context, send Send) (found []model.Finding, notTested map[string]string) {
	notTested = map[string]string{}
	seen := map[string]bool{}
	for _, e := range exposures {
		if ctx.Err() != nil {
			break
		}
		if seen[e.id] {
			continue
		}
		r := send(ctx, Request{Method: "GET", Path: e.path, Headers: map[string]string{}})
		if r.Err != nil || r.Status < 200 || r.Status >= 300 || !e.ok(r.Body) {
			continue
		}
		// A site that answers everything: make sure a made-up sibling does not match too.
		control := send(ctx, Request{Method: "GET", Path: e.path + "-sqrt-" + strings.ToLower(rand.Text()[:8]), Headers: map[string]string{}})
		if e.ok(control.Body) {
			notTested[e.path] = "the site answers every address with the same kind of page, so this could not be judged"
			continue
		}
		if !e.ok(send(ctx, Request{Method: "GET", Path: e.path, Headers: map[string]string{}}).Body) {
			continue // not stable
		}
		seen[e.id] = true
		found = append(found, model.Finding{
			Class: e.class, ID: e.id, Title: e.title, Confidence: model.Confirmed, Severity: e.sev,
			Evidence: "GET " + e.path + " returned a file with the expected structure",
			Why:      e.why, Fix: e.fix, Producer: "attack", Location: model.Location{File: "GET " + e.path},
		})
	}
	return found, notTested
}
