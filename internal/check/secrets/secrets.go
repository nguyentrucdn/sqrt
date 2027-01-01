// Package secrets finds keys and passwords left in files and git history.
package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/engine"
	"sqrt/internal/model"
)

const (
	part       = "secrets"
	leaksFound = 9 // an exit code of our own, as 1 also means an error
	redacted   = "REDACTED"
)

// Runner runs an engine. engine.Manager is the real one.
type Runner interface {
	RunWith(ctx context.Context, o engine.Options, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}

// Check searches for secrets. It never stores or prints one.
type Check struct {
	Engine Runner
	Git    func(ctx context.Context, workdir string, args ...string) (engine.Output, error) // nil without git
}

// New returns a check that uses the installed engine and git.
func New(r Runner) Check {
	c := Check{Engine: r}
	if engine.HasGit() {
		c.Git = engine.Git
	}
	return c
}

// result is one Gitleaks finding. Its Match is left out on purpose.
type result struct {
	RuleID, Description, File, Commit, Date, Secret string
	StartLine                                       int
}

func (r result) key() string {
	return fmt.Sprintf("%s\x00%s\x00%d\x00%s", r.RuleID, r.File, r.StartLine, r.Commit)
}

// Run reports secrets in the target's files and, for your own app, its history.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	work, err := os.MkdirTemp("", "sqrt-secrets-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	hide := func(r result) {
		if h, ok := out.(model.Hider); ok {
			h.AddHidden(model.Location{File: r.File, Line: r.StartLine})
		}
	}
	current, hidden, err := c.search(ctx, work, s.Root, mode, out, "dir", s.Root)
	if err != nil {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: err.Error()})
		return nil
	}
	for _, r := range hidden {
		hide(r)
	}
	more, err := copySkipped(s.Root, filepath.Join(work, "copies"))
	if err != nil {
		return err
	}
	if len(more.names) > 0 {
		rs, hidden, err := c.search(ctx, work, s.Root, mode, out, "dir", more.dir)
		if err != nil {
			out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: err.Error()})
		}
		for _, r := range hidden {
			r.File = more.names[r.File]
			r.StartLine-- // our extra first line
			hide(r)
		}
		for _, r := range rs {
			r.File = more.names[r.File]
			r.StartLine-- // our extra first line
			current = append(current, r)
		}
	}
	seen := map[string]bool{}
	for _, r := range current {
		if !seen[r.key()] {
			seen[r.key()] = true
			out.AddFinding(finding(r, mode))
		}
	}
	for _, p := range more.unread {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: "could not read " + p})
	}
	out.AddCoverage(model.Coverage{Part: part, Status: model.Completed, Required: true,
		Detail: "not searched: installed packages, lock files, images and fonts"})

	cov, old := c.history(ctx, work, s, mode, out)
	if cov.Status != "" {
		out.AddCoverage(cov)
	}
	// The newest commit with a key at the same place added the one that is still there.
	slices.SortStableFunc(old, func(a, b result) int { return strings.Compare(b.Date, a.Date) })
	for _, r := range old {
		now := r
		now.Commit = ""
		if seen[now.key()] {
			delete(seen, now.key())
			continue
		}
		out.AddFinding(finding(r, mode))
	}
	return nil
}

// search runs Gitleaks. In own mode, results the project chose to ignore are only counted.
func (c Check) search(ctx context.Context, work, root string, mode model.Mode, out model.Sink, command ...string) (visible, hidden []result, err error) {
	all, err := c.scan(ctx, work, root, true, command)
	if err != nil || mode != model.Own || len(all) == 0 {
		return all, nil, err
	}
	shown, err := c.scan(ctx, work, root, false, command)
	if err != nil {
		return all, nil, nil // the project's settings are broken: hide nothing
	}
	keep := map[string]bool{}
	for _, r := range shown {
		keep[r.key()] = true
	}
	for _, r := range all {
		if keep[r.key()] {
			visible = append(visible, r)
		} else {
			hidden = append(hidden, r)
		}
	}
	out.AddIgnored(len(hidden))
	return visible, hidden, nil
}

// scan runs Gitleaks once. With strict set, the target's own settings cannot hide anything.
func (c Check) scan(ctx context.Context, work, root string, strict bool, command []string) ([]result, error) {
	pin, err := engine.PinFor("gitleaks", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(work, "run-")
	if err != nil {
		return nil, err
	}
	report := filepath.Join(dir, "report.json")
	args := append(command[:len(command):len(command)], "--no-banner", "--no-color", "--redact=100",
		"--report-format", "json", "--report-path", report, "--exit-code", fmt.Sprint(leaksFound))
	if strict {
		config, none := filepath.Join(dir, "config.toml"), filepath.Join(dir, "none")
		if err := errors.Join(os.WriteFile(config, []byte("[extend]\nuseDefault = true\n"), 0o600), os.Mkdir(none, 0o700)); err != nil {
			return nil, err
		}
		args = append(args, "--config", config, "--gitleaks-ignore-path", none, "--ignore-gitleaks-allow")
	} else {
		args = append(args, "--gitleaks-ignore-path", root)
		// Gitleaks finds the project's settings itself, except for our copy of its history.
		if settings := filepath.Join(root, ".gitleaks.toml"); command[0] == "git" && isFile(settings) {
			args = append(args, "--config", settings)
		}
	}
	got, err := c.Engine.RunWith(ctx, engine.Options{Git: command[0] == "git"}, pin, work, args...)
	if err != nil {
		return nil, err
	}
	if got.ExitCode != 0 && got.ExitCode != leaksFound {
		return nil, fmt.Errorf("gitleaks failed with exit code %d: %s", got.ExitCode, place.LastLine(got.Stderr))
	}
	b, err := os.ReadFile(report)
	if err != nil {
		return nil, fmt.Errorf("gitleaks gave no result: %w", err)
	}
	var rs []result
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, errors.New("gitleaks gave a result that cannot be read")
	}
	for i := range rs {
		if rs[i].Secret != redacted {
			return nil, errors.New("gitleaks did not hide the secrets it found, so its result was discarded")
		}
		if command[0] == "dir" {
			rs[i].File = place.Relative(command[1], rs[i].File)
		}
	}
	return rs, nil
}

func isFile(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

func finding(r result, mode model.Mode) model.Finding {
	f := model.Finding{
		ID:         r.RuleID,
		Class:      "D1",
		Title:      "Possible secret in the code (" + r.RuleID + ")",
		Evidence:   r.Description + " The value is hidden here.",
		Why:        "Anyone who can read this file may be able to use the key.",
		Fix:        "Replace the key with a new one first. Then move it out of the code.",
		Producer:   "gitleaks",
		Severity:   model.High,
		Confidence: model.Likely,
		Location:   model.Location{File: r.File, Line: r.StartLine},
	}
	if r.Commit != "" {
		f.Title = "Possible secret in git history (" + r.RuleID + ")"
		f.Evidence = r.Description + " It is in commit " + r.Commit[:min(8, len(r.Commit))] + ". The value is hidden here."
		f.Why = "Deleting a key from a file does not remove it from older commits."
		f.Fix = "Replace the key with a new one. Cleaning the history alone is not enough."
	}
	switch {
	case place.IsExample(r.File):
		f.Severity = model.Low
		f.Why += " This looks like a test or example, so it may be made up."
	case mode == model.Vet:
		f.Severity = model.Medium
		f.Why = "A leaked key puts its owner at risk first, and could let someone tamper with this app."
		f.Fix = "Tell the app's maintainers privately."
		if r.RuleID == "generic-api-key" { // a guess from a name such as "token"
			f.Severity = model.Low
		}
	case r.RuleID == "generic-api-key":
		f.Severity = model.Medium
	}
	return f
}
