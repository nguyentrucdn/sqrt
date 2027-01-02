// Package report writes scan results.
package report

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"sqrt/internal/model"
)

// notTested lists the parts of release 1 that do not exist yet.
const notTested = "runtime behaviour"

const (
	maxNotes    = 3  // shown for each part
	maxProblems = 10 // the same, for a part with something unchecked
)

// Clean makes text from a target harmless to print: no control, invisible or
// direction-changing characters, which could rewrite or disguise the report.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return '�'
		}
		return r
	}, s)
}

// Terminal writes a short summary for people.
func Terminal(w io.Writer, r model.ScanResult) error {
	b := bufio.NewWriter(w)
	line := func(format string, args ...any) {
		for i, a := range args {
			if s, ok := a.(string); ok {
				args[i] = Clean(s)
			}
		}
		fmt.Fprintf(b, format+"\n", args...)
	}

	name := strings.TrimSpace(r.Target.Name + " " + r.Target.Version)
	if r.Mode == model.Vet {
		line("Checked %s before use", name)
	} else {
		line("Checked %s", name)
	}
	state := ""
	if r.Incomplete {
		state = " (INCOMPLETE)"
	}
	line("\nRISK: %s%s", string(r.Rating), state)
	if len(r.Findings) == 0 {
		line("No issues found in the checks completed")
	}

	for _, p := range r.Paths {
		tag := ""
		if p.Confidence == model.AISuspected {
			tag = " (a step is only suspected by AI)"
		}
		line("\nPossible attack%s: %s", tag, p.Title)
		for i, s := range p.Steps {
			line("  %d. %s", i+1, s.Text)
		}
	}

	for _, g := range group(r.Findings) {
		f := g[0]
		mark := "✗"
		if f.Confidence == model.AISuspected {
			mark = "?"
		}
		line("\n%s %s", mark, f.Title)
		tags := []string{string(f.Severity), strings.ReplaceAll(string(f.Confidence), "_", " ")}
		if f.KnownExploited {
			tags = append(tags, "KNOWN EXPLOITED")
		}
		if f.Experimental {
			tags = append(tags, "EXPERIMENTAL")
		}
		line("  %s", strings.Join(tags, " · "))
		if where := places(g); where != "" {
			line("  Where: %s", where)
		}
		line("  Found: %s%s", f.Evidence, others(g))
		if f.Confidence == model.AISuspected {
			line("  AI's reason: %s", f.Why)
			line("  AI's advice: %s", f.Fix)
			continue
		}
		line("  Why:   %s", f.Why)
		line("  Fix:   %s", f.Fix)
		if again := repeats(g); again != "" {
			line("  Repeat: %s", again)
		}
	}

	line("")
	if r.Ignored == 1 {
		line("1 finding hidden by this project's settings")
	} else if r.Ignored > 1 {
		line("%d findings hidden by this project's settings", r.Ignored)
	}
	writeCoverage(line, r.Coverage)
	line("%s", limits(r))
	return b.Flush()
}

// limits says what this kind of run never covers.
func limits(r model.ScanResult) string {
	if r.Target.Kind == "running app" {
		return "Only the running app was tested, and only what is listed here. Run sqrt scan to check the code"
	}
	return "Not tested: " + notTested
}

const maxPlaces = 3 // shown for each group of findings

// group joins findings that differ only in where they are, keeping their order.
func group(findings []model.Finding) [][]model.Finding {
	type same struct {
		id, title      string
		severity       model.Level
		confidence     model.Confidence
		exploited, bad bool
	}
	index := map[same]int{}
	var out [][]model.Finding
	for _, f := range findings {
		k := same{f.ID, f.Title, f.Severity, f.Confidence, f.KnownExploited, f.Malicious}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], f)
	}
	return out
}

// others says how many different things a group found, beyond the one shown.
func others(g []model.Finding) string {
	seen := map[string]bool{}
	for _, f := range g {
		seen[f.Evidence] = true
	}
	if len(seen) < 2 {
		return ""
	}
	return fmt.Sprintf(" (and %d more)", len(seen)-1)
}

func places(g []model.Finding) string {
	var shown []string
	for _, f := range g {
		p := f.Location.File
		if p == "" {
			continue
		}
		if f.Location.Line > 0 {
			p = fmt.Sprintf("%s:%d", p, f.Location.Line)
		}
		if !slices.Contains(shown, p) {
			shown = append(shown, p)
		}
	}
	more := len(shown) - maxPlaces
	if more <= 0 {
		return strings.Join(shown, ", ")
	}
	unit := "places"
	if more == 1 {
		unit = "place"
	}
	return fmt.Sprintf("%s and %d more %s", strings.Join(shown[:maxPlaces], ", "), more, unit)
}

// repeats lists the commands that show a group of live findings again.
func repeats(g []model.Finding) string {
	var all []string
	for _, f := range g {
		if f.Repeat != "" && !slices.Contains(all, f.Repeat) {
			all = append(all, f.Repeat)
		}
	}
	if more := len(all) - maxPlaces; more > 0 {
		return fmt.Sprintf("%s (and %d more)", strings.Join(all[:maxPlaces], "; "), more)
	}
	return strings.Join(all, "; ")
}

const (
	maxReasons  = 20 // why single routes and inputs were not tested
	maxSkipped  = 30 // routes and inputs for one reason
	seeAllLines = "- not everything is shown here. To see it all, add --format html or --format json"
)

// writeNotTested joins the places that were left out for the same reason.
func writeNotTested(line func(string, ...any), coverage []model.Coverage) {
	places := map[string][]string{}
	var reasons []string
	for _, c := range coverage {
		if len(places[c.Detail]) == 0 {
			reasons = append(reasons, c.Detail)
		}
		places[c.Detail] = append(places[c.Detail], c.Where)
	}
	cut := false
	for _, why := range reasons[:min(len(reasons), maxReasons)] {
		at := places[why]
		if len(at) == 1 {
			line("! %s: %s: %s", model.NotTested, at[0], why)
			continue
		}
		list := strings.Join(at[:min(len(at), maxSkipped)], ", ")
		if more := len(at) - maxSkipped; more > 0 {
			list, cut = fmt.Sprintf("%s and %d more", list, more), true
		}
		line("! %s: %s:\n    %s", model.NotTested, why, list)
	}
	if more := len(reasons) - maxReasons; more > 0 {
		line("- %s: routes and inputs for %d more reasons", model.NotTested, more)
		cut = true
	}
	if cut {
		line(seeAllLines)
	}
}

func writeCoverage(line func(string, ...any), coverage []model.Coverage) {
	var single []model.Coverage
	coverage = slices.DeleteFunc(slices.Clone(coverage), func(c model.Coverage) bool {
		one := c.Part == model.NotTested && c.Where != ""
		if one {
			single = append(single, c)
		}
		return one
	})
	shown, limit := map[string]int{}, map[string]int{}
	var order []string
	for _, c := range coverage {
		if c.Detail == "" {
			continue
		}
		if shown[c.Part]++; shown[c.Part] == 1 {
			order = append(order, c.Part)
		}
		if c.Part == model.Withdrawn || c.Part == model.NotTested {
			limit[c.Part] = len(coverage)
		} else if c.Status != model.Completed {
			limit[c.Part] = maxProblems
		}
		if shown[c.Part] <= max(maxNotes, limit[c.Part]) {
			mark := "-"
			if c.Status != model.Completed {
				mark = "!"
			}
			line("%s %s: %s", mark, c.Part, c.Detail)
		}
	}
	for _, p := range order {
		if n := shown[p] - max(maxNotes, limit[p]); n > 0 {
			line("- %s: and %d more", p, n)
		}
	}
	writeNotTested(line, single)
}
