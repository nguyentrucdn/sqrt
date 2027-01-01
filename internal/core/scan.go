package core

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"sqrt/internal/model"
)

// Check inspects a snapshot. It must not write to it or run anything in it.
type Check interface {
	Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error
}

// sink collects results. Checks can add to it but not change what is there.
type sink struct{ r *model.ScanResult }

func (s sink) AddFinding(f model.Finding)   { s.r.Findings = append(s.r.Findings, f) }
func (s sink) AddCoverage(c model.Coverage) { s.r.Coverage = append(s.r.Coverage, c) }
func (s sink) AddIgnored(n int)             { s.r.Ignored += n }

// Scan runs every check and rates the result. One failed check does not stop the others.
func Scan(ctx context.Context, s *model.Snapshot, mode model.Mode, checks map[string]Check) model.ScanResult {
	r := model.ScanResult{SchemaVersion: model.SchemaVersion, Target: s.Target, Mode: mode}
	out := sink{&r}
	for _, n := range s.Notes {
		out.AddCoverage(model.Coverage{
			Part: "package contents", Status: model.Skipped, Detail: n,
			// Two files competing for one name can hide content. Other notes cannot affect today's checks.
			Required: strings.HasPrefix(n, "name conflict:"),
		})
	}
	for _, name := range slices.Sorted(maps.Keys(checks)) {
		if err := runCheck(ctx, checks[name], s, mode, out); err != nil {
			out.AddCoverage(model.Coverage{Part: name, Status: model.Failed, Required: true, Detail: err.Error()})
		}
	}
	slices.SortFunc(r.Findings, compareFindings)
	r.Rating, r.Incomplete = Rate(r.Findings, r.Coverage)
	return r
}

func runCheck(ctx context.Context, c Check, s *model.Snapshot, mode model.Mode, out model.Sink) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("stopped unexpectedly: %v", p)
		}
	}()
	return c.Run(ctx, s, mode, out)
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
