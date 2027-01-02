// Package nuclei looks for exposed files and debug pages with the third-party scanner
// Nuclei. Nuclei is not trusted: it runs sealed, it can reach only a filter in front
// of the app, and what it prints is used only to pick one of our own checks.
package nuclei

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/seal"
	"sqrt/packs"
)

const (
	timeout   = 10 * time.Minute // the sender may be slow on purpose
	maxOutput = 1 << 20
	maxLine   = 64 << 10
)

// check is one file in packs/exposed.
type check struct {
	ID, Class       string
	Severity        model.Level
	Title, Why, Fix string
	paths           []string
	text            []byte
}

var checkPath = regexp.MustCompile(`(?m)^ +- ["']\{\{BaseURL\}\}(/[A-Za-z0-9._~/-]+)["']$`)

func load() ([]check, error) {
	b, err := fs.ReadFile(packs.Exposed, "exposed/checks.json")
	if err != nil {
		return nil, err
	}
	var list struct{ Checks []check }
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for i := range list.Checks {
		c := &list.Checks[i]
		if c.text, err = fs.ReadFile(packs.Exposed, "exposed/nuclei/"+c.ID+".yaml"); err != nil {
			return nil, err
		}
		for _, m := range checkPath.FindAllSubmatch(c.text, -1) {
			c.paths = append(c.paths, string(m[1]))
		}
		if len(c.paths) == 0 {
			return nil, fmt.Errorf("check %s has no path", c.ID)
		}
	}
	return list.Checks, nil
}

// Total is how many checks there are.
func Total() int {
	checks, _ := load() // a test loads them too, so this cannot fail later
	return len(checks)
}

// Note says why a check has no result.
type Note struct {
	Title  string // of the check; no two checks share one
	Reason string
}

// Run asks the app for the files and pages in our checks, without a login, through
// send. program is the pinned Nuclei, already verified. notTested says why a check has
// no result, by its ID. When errors.Is(err, seal.ErrUnavailable), Nuclei did not run.
func Run(ctx context.Context, program string, send guard.SendFunc) (found []model.Finding, notTested map[string]Note, err error) {
	checks, err := load()
	if err != nil {
		return nil, nil, err
	}
	return run(ctx, checks, send, func(ctx context.Context, port int, files map[string][]byte, target string) ([]byte, error) {
		out, err := seal.Run(ctx, seal.Job{Program: program, Args: arguments(target, files), Port: port, Files: files, Timeout: timeout, MaxOutput: maxOutput})
		if err == nil && out.ExitCode != 0 {
			err = fmt.Errorf("nuclei failed with code %d", out.ExitCode)
		}
		return out.Stdout, err
	})
}

// arguments are for version 3.11.1. Most only turn something off; the seal and the
// filter would block it anyway.
func arguments(target string, files map[string][]byte) []string {
	return []string{
		"-u", target,
		"-t", strings.Join(slices.Sorted(maps.Keys(files)), ","),
		"-pt", "http",
		"-dut",                              // only files that the nuclei-templates project signed
		"-duc",                              // no update check
		"-ni",                               // no callback server
		"-dr",                               // no redirects
		"-nh",                               // no probing
		"-no-stdin", "-dc", "-retries", "0", // one request for each path
		"-nmhe",               // do not give up on the app; the sender decides that
		"-c", "2", "-bs", "1", // the sender waits, so few requests at once
		"-timeout", "120", // for one answer, in seconds
		"-mt", "10m", // also if this program is killed
		"-jsonl", "-or", "-ot", "-nc", "-silent",
	}
}

// runner runs Nuclei on target with files, and returns its output.
type runner func(ctx context.Context, port int, files map[string][]byte, target string) ([]byte, error)

func run(ctx context.Context, checks []check, send guard.SendFunc, e runner) ([]model.Finding, map[string]Note, error) {
	notTested := map[string]Note{}
	first, err := scan(ctx, checks, "", send, e)
	if err != nil {
		return nil, nil, err
	}
	first.onlyDenied(checks)
	var matched []check
	for _, c := range checks {
		if first.matches[c.ID] != "" {
			matched = append(matched, c)
		} else if why := first.missing[c.ID]; why != "" {
			notTested[c.ID] = Note{c.Title, why}
		}
	}
	if len(matched) == 0 {
		return nil, notTested, nil
	}
	// Some sites answer every address. Ask the same under an address that cannot exist.
	second, err := scan(ctx, matched, "/sqrt-"+strings.ToLower(rand.Text()), send, e)
	if err != nil {
		return nil, nil, err
	}
	// An app may ask for a login everywhere else. But if it denied nothing before, a
	// firewall probably started to block, and that says nothing about the made-up address.
	if len(first.denied) == 0 {
		second.onlyDenied(matched)
	}
	var found []model.Finding
	for _, c := range matched {
		switch {
		case second.matches[c.ID] != "":
			notTested[c.ID] = Note{c.Title, "the site answers every address with the same kind of page, so this could not be judged"}
		case second.missing[c.ID] != "":
			notTested[c.ID] = Note{c.Title, "it seemed to be there, but could not be compared with a made-up address: " + second.missing[c.ID]}
		default:
			path := first.matches[c.ID]
			found = append(found, model.Finding{
				ID: c.ID, Class: c.Class, Title: c.Title, Why: c.Why, Fix: c.Fix, Severity: c.Severity,
				Confidence: model.Likely, Producer: "nuclei", Location: model.Location{File: "GET " + path},
				Evidence: "GET " + path + " matched the Nuclei check " + c.ID + ", and a made-up address did not",
			})
		}
	}
	return found, notTested, nil
}

// result is what one scan gave, by check.
type result struct {
	matches map[string]string // the path that matched
	missing map[string]string // why a check without a match has no result
	denied  map[string]bool   // checks with a path that got 401, 403 or a redirect
	open    bool              // whether any path got another answer that counts
}

// onlyDenied marks checks as not tested if the app answered nothing but 401, 403 and
// redirects: then a login or a firewall answered, and not the app.
func (r result) onlyDenied(checks []check) {
	if r.open {
		return
	}
	for _, c := range checks {
		if r.denied[c.ID] && r.missing[c.ID] == "" {
			r.missing[c.ID] = "every address is behind a login or a firewall, or redirects"
		}
	}
}

// scan runs checks below base.
func scan(ctx context.Context, checks []check, base string, send guard.SendFunc, e runner) (result, error) {
	allowed := map[string]bool{}
	files := map[string][]byte{}
	for _, c := range checks {
		files[c.ID+".yaml"] = c.text
		for _, p := range c.paths {
			allowed[base+p] = true
		}
	}
	f, err := guard.NewFilter(ctx, func(p string) bool { return allowed[p] }, send)
	if err != nil {
		return result{}, err
	}
	defer f.Close()
	out, err := e(ctx, f.Port(), files, f.URL()+base)
	if err != nil {
		return result{}, err
	}
	r := result{missing: map[string]string{}, denied: map[string]bool{}}
	if r.matches, err = parse(out, checks, f.URL()+base); err != nil {
		return result{}, err
	}
	for _, c := range checks {
		match := r.matches[c.ID]
		if match != "" && f.Result(base+match) != nil {
			return result{}, fmt.Errorf("nuclei reported %s for a page that it did not get", c.ID)
		}
		for _, p := range c.paths { // silence is not safety
			err := f.Result(base + p)
			switch {
			case err != nil && match == "" && r.missing[c.ID] == "":
				r.missing[c.ID] = reason(err)
			case err == nil && f.Denied(base+p):
				r.denied[c.ID] = true
			case err == nil:
				r.open = true
			}
		}
	}
	return r, nil
}

// reason describes an error without quoting it, because it may hold text from the app.
func reason(err error) string {
	switch {
	case errors.Is(err, guard.ErrNotAsked):
		return "Nuclei did not ask for it"
	case errors.Is(err, guard.ErrTooLarge):
		return "the answer was too large"
	case errors.Is(err, guard.ErrNotJudged):
		return "the app was too busy or gave an error"
	case errors.Is(err, guard.ErrStopped):
		return "the run was stopped before this"
	}
	return "the app did not answer"
}

// parse reads the output of Nuclei, which is not trusted: it can hold text from the app.
// Only the name of a check and one of its own paths are taken from it. Anything
// unexpected makes the whole output worthless.
func parse(out []byte, checks []check, target string) (map[string]string, error) {
	known := map[string]check{}
	for _, c := range checks {
		known[c.ID] = c
	}
	matches := map[string]string{}
	for line := range bytes.Lines(out) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		var r struct {
			ID      string `json:"template-id"`
			Type    string `json:"type"`
			At      string `json:"matched-at"`
			Matched bool   `json:"matcher-status"`
		}
		if len(line) > maxLine || json.Unmarshal(line, &r) != nil {
			return nil, errors.New("nuclei printed something that is not a result")
		}
		c, ok := known[r.ID]
		path, here := strings.CutPrefix(r.At, target)
		if !ok || !here || r.Type != "http" || !r.Matched || !slices.Contains(c.paths, path) {
			return nil, errors.New("nuclei printed a result that does not belong to our checks")
		}
		matches[c.ID] = cmp.Or(matches[c.ID], path)
	}
	return matches, nil
}
