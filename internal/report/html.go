package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"maps"
	"slices"
	"strings"

	"sqrt/internal/model"
)

//go:embed report.html
var page string

var pageTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"clean": Clean,
	"lower": func(l model.Level) string { return strings.ToLower(string(l)) },
	"words": func(c model.Confidence) string { return strings.ReplaceAll(string(c), "_", " ") },
	"where": func(l model.Location) string {
		if l.Line > 0 {
			return fmt.Sprintf("%s:%d", Clean(l.File), l.Line)
		}
		return Clean(l.File)
	},
}).Parse(page))

type htmlGroup struct {
	First  model.Finding
	AI     bool
	Shown  []model.Finding
	Hidden int
}

const (
	maxShown  = 50   // places in one group
	maxGroups = 1000 // a browser gets slow beyond this
)

// HTML writes one page that works offline, loads nothing and runs no script.
func HTML(w io.Writer, r model.ScanResult) error {
	d := struct {
		model.ScanResult
		Name, Advice string
		Groups       []htmlGroup
		MoreGroups   int
		Counts       []struct {
			Level model.Level
			N     int
		}
		Problems, Notes []model.Coverage
		Limits          string
		ToolNames       []string
	}{ScanResult: r, Name: strings.TrimSpace(r.Target.Name + " " + r.Target.Version), Limits: limits(r)}

	n := map[model.Level]int{}
	all := group(r.Findings)
	for _, g := range all {
		n[g[0].Severity]++
		if len(d.Groups) == maxGroups {
			d.MoreGroups++
			continue
		}
		d.Groups = append(d.Groups, htmlGroup{First: g[0], AI: g[0].Confidence == model.AISuspected, Shown: g[:min(len(g), maxShown)], Hidden: max(0, len(g)-maxShown)})
	}
	for _, l := range []model.Level{model.Critical, model.High, model.Medium, model.Low} {
		d.Counts = append(d.Counts, struct {
			Level model.Level
			N     int
		}{l, n[l]})
	}
	for _, c := range r.Coverage {
		switch {
		case c.Detail == "":
		case c.Status == model.Completed:
			d.Notes = append(d.Notes, c)
		default:
			d.Problems = append(d.Problems, c)
		}
	}
	d.Advice = summary(r)
	d.ToolNames = slices.Sorted(maps.Keys(r.Tools))
	return pageTemplate.Execute(w, d)
}

// summary says in a sentence what the rating means.
func summary(r model.ScanResult) string {
	s := ""
	switch {
	case r.Rating == model.Critical && r.Mode == model.Vet:
		s = "Do not install or run this. It contains, or very likely contains, harmful code."
	case r.Rating == model.Critical:
		s = "This contains, or very likely contains, harmful code. Act now."
	case r.Rating == model.High && r.Mode == model.Vet:
		s = "Look into the findings marked HIGH before you use this."
	case r.Rating == model.High:
		s = "Fix the findings marked HIGH first."
	case r.Rating == model.Medium:
		s = "Nothing urgent was proven, but some findings deserve a look."
	case len(r.Findings) == 0:
		s = "No issues were found in the checks completed."
	default:
		s = "Only minor findings."
	}
	if r.Incomplete {
		s += " Some important checks could not finish, so there may be more."
	}
	return s
}
