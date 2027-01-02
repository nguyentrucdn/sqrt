package core

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sync"

	"sqrt/internal/model"
	"sqrt/internal/source"
)

// Check inspects a snapshot. It must not write to it or run anything in it.
type Check interface {
	Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error
}

// Reviewer looks at the target after the checks, knowing what they found. What it adds
// is a suspicion, whatever it claims.
type Reviewer interface {
	Review(ctx context.Context, s *model.Snapshot, mode model.Mode, done model.ScanResult, out model.Sink) error
}

// suspicions limits what a reviewer can say: it cannot confirm, mark as malicious,
// count as a required check, or hide anything.
type suspicions struct{ to sink }

func (s suspicions) AddFinding(f model.Finding) {
	f.Confidence, f.Malicious, f.KnownExploited = model.AISuspected, false, false
	s.to.AddFinding(f)
}

func (s suspicions) AddCoverage(c model.Coverage) {
	c.Required = false
	s.to.AddCoverage(c)
}

func (s suspicions) AddIgnored(int) {}

// sink collects results. Checks can add to it but not change what is there.
type sink struct{ r *model.ScanResult }

func (s sink) AddFinding(f model.Finding) {
	f.Evidence = shortLinks(f.Evidence)
	f.Experimental = !slices.Contains(model.CoreClasses, f.Class)
	s.r.Findings = append(s.r.Findings, f)
}

func (s sink) AddCoverage(c model.Coverage) {
	c.Where, c.Detail = shortLinks(c.Where), shortLinks(c.Detail)
	s.r.Coverage = append(s.r.Coverage, c)
}

func (s sink) AddIgnored(n int) { s.r.Ignored += n }

// AddFact records something observed.
func (s sink) AddFact(f model.Fact) {
	f.Detail = shortLinks(f.Detail)
	s.r.Facts = append(s.r.Facts, f)
}

// AddHidden remembers a place that must not leave this computer.
func (s sink) AddHidden(l model.Location) { s.r.Hidden = append(s.r.Hidden, l) }

var link = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)(?:\S*@)?([^\s/?#"',)]*)\S*`)

// shortLinks keeps only the host of each link, as the rest may hold a password or key.
func shortLinks(s string) string { return link.ReplaceAllString(s, "$1$2/…") }

// Scan runs every check at the same time, then the reviewers, and rates the result.
// One failed part does not stop the others.
func Scan(ctx context.Context, s *model.Snapshot, mode model.Mode, checks map[string]Check, reviewers ...Reviewer) model.ScanResult {
	r := model.ScanResult{SchemaVersion: model.SchemaVersion, Target: s.Target, Mode: mode}
	out := sink{&r}
	for _, n := range s.Notes {
		out.AddCoverage(model.Coverage{
			Part: "package contents", Status: model.Skipped, Detail: n,
			Required: source.HidesContent(n),
		})
	}
	// Each check fills its own result, and these are joined in a fixed order.
	names := slices.Sorted(maps.Keys(checks))
	results := make([]model.ScanResult, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			own := sink{&results[i]}
			if err := safely(func() error { return checks[name].Run(ctx, s, mode, own) }); err != nil {
				own.AddCoverage(model.Coverage{Part: name, Status: model.Failed, Required: true, Detail: err.Error()})
			}
		})
	}
	wg.Wait()
	for _, part := range results {
		r.Findings = append(r.Findings, part.Findings...)
		r.Coverage = append(r.Coverage, part.Coverage...)
		r.Ignored += part.Ignored
		r.Hidden = append(r.Hidden, part.Hidden...)
		r.Facts = append(r.Facts, part.Facts...)
	}
	slices.SortFunc(r.Findings, compareFindings)
	for _, v := range reviewers {
		// A reviewer gets copies, so it cannot change what the checks found.
		done := r
		done.Findings, done.Coverage, done.Hidden = slices.Clone(r.Findings), slices.Clone(r.Coverage), slices.Clone(r.Hidden)
		err := safely(func() error { return v.Review(ctx, s, mode, done, suspicions{out}) })
		if err != nil {
			suspicions{out}.AddCoverage(model.Coverage{Part: "AI review", Status: model.Failed, Detail: err.Error()})
		}
	}
	slices.SortFunc(r.Findings, compareFindings)
	r.Rating, r.Incomplete = Rate(r.Findings, r.Coverage)
	return r
}

func safely(run func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("stopped unexpectedly: %v", p)
		}
	}()
	return run()
}

// compareFindings puts the most urgent first, with a fixed order for ties.
func compareFindings(a, b model.Finding) int {
	return cmp.Or(
		yesFirst(a.Malicious, b.Malicious),
		yesFirst(a.KnownExploited, b.KnownExploited),
		cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
		cmp.Compare(a.ID, b.ID),
		cmp.Compare(a.Evidence, b.Evidence),
		cmp.Compare(a.Location.File, b.Location.File),
		cmp.Compare(a.Location.Line, b.Location.Line),
	)
}

func yesFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}
