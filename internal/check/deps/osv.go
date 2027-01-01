package deps

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"sqrt/internal/model"
)

type osvReport struct {
	Results []struct {
		Source   struct{ Path string }
		Packages []struct {
			Package struct{ Name, Version string }
			Groups  []struct {
				IDs, Aliases []string
				MaxSeverity  string `json:"max_severity"`
			}
			Vulnerabilities []struct{ ID, Summary string }
		}
	}
}

// parseOSV turns OSV-Scanner output into one finding for each distinct flaw.
// files holds the package names read from each file; files outside root are under "".
func parseOSV(data []byte, root string) (out []model.Finding, files map[string]map[string]bool, err error) {
	var r osvReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, nil, fmt.Errorf("read osv-scanner result: %w", err)
	}
	files = map[string]map[string]bool{}
	for _, res := range r.Results {
		file := relative(root, res.Source.Path)
		if files[file] == nil && len(res.Packages) > 0 {
			files[file] = map[string]bool{}
		}
		for _, p := range res.Packages {
			files[file][p.Package.Name] = true
			summaries := map[string]string{}
			for _, v := range p.Vulnerabilities {
				summaries[v.ID] = v.Summary
			}
			for _, g := range p.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				ids := slices.Clone(g.IDs)
				for _, a := range g.Aliases {
					if !slices.Contains(ids, a) {
						ids = append(ids, a)
					}
				}
				f := newFinding(p.Package.Name, p.Package.Version, ids, g.MaxSeverity, firstSummary(g.IDs, summaries))
				f.Location.File = file
				out = append(out, f)
			}
		}
	}
	return out, files, nil
}

// firstSummary returns the first summary any advisory in a group has.
func firstSummary(ids []string, summaries map[string]string) string {
	for _, id := range ids {
		if s := summaries[id]; s != "" {
			return s
		}
	}
	return ""
}

func newFinding(name, version string, ids []string, score, summary string) model.Finding {
	what := name + " " + version
	if summary == "" {
		summary = ids[0]
	}
	f := model.Finding{
		ID:         ids[0],
		Class:      "E1",
		Title:      what + ": " + summary,
		Evidence:   what + " (" + strings.Join(ids, ", ") + ")",
		Why:        "This exact version has a published security flaw.",
		Fix:        "Update " + name + " to a version that fixes " + ids[0] + ".",
		Producer:   "osv-scanner",
		Severity:   model.Medium,
		Confidence: model.Confirmed,
	}
	if i := slices.IndexFunc(ids, func(id string) bool { return strings.HasPrefix(id, "MAL-") }); i >= 0 {
		f.ID, f.Class, f.Malicious, f.Severity = ids[i], "E2", true, model.Critical
		f.Title = what + " is listed as a malicious package"
		f.Why = "A public database lists this package version as malicious."
		f.Fix = "Do not install it. If you already did, treat that computer and its keys as exposed."
		return f
	}
	n, err := strconv.ParseFloat(score, 64)
	switch {
	case err != nil:
		f.Why += " Its severity is unknown (severity not published)."
	case n >= 9:
		f.Severity = model.Critical
	case n >= 7:
		f.Severity = model.High
	case n < 4:
		f.Severity = model.Low
	}
	return f
}

// relative returns path below root, or "" if it is not inside.
func relative(root, path string) string {
	roots := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		roots = append(roots, real)
	}
	for _, r := range roots {
		if rel, err := filepath.Rel(r, path); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return ""
}

func lastLine(b []byte) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return string(lines[len(lines)-1])
}
