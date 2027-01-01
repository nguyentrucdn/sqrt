// Package pipelines finds unsafe GitHub Actions.
package pipelines

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"sqrt/internal/check/place"
	"sqrt/internal/engine"
	"sqrt/internal/model"
)

const part = "build pipelines"

// Runner runs an engine. engine.Manager is the real one.
type Runner interface {
	Run(ctx context.Context, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}

// Check inspects GitHub Actions workflows.
type Check struct{ Engine Runner }

var classes = map[string]string{
	"dangerous-triggers":      "F1",
	"template-injection":      "F1",
	"github-env":              "F1",
	"bot-conditions":          "F1",
	"insecure-commands":       "F1",
	"excessive-permissions":   "F2",
	"overprovisioned-secrets": "F2",
	"secrets-inherit":         "F2",
	"cache-poisoning":         "F3",
	"artipacked":              "F3",
	"unpinned-uses":           "E5",
	"unpinned-images":         "E5",
}

type result struct {
	Ident, Desc, URL string
	Ignored          bool
	Determinations   struct{ Severity, Confidence, Persona string }
	Locations        []struct {
		Symbolic struct {
			Kind, Annotation string
			Key              struct {
				Local struct {
					Path string `json:"verbatim_path"`
				}
			}
		}
		Concrete struct {
			Location struct {
				Start struct{ Row int } `json:"start_point"`
			}
		}
	}
}

// Run reports unsafe workflows, and names any it could not read.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	files, odd, err := workflows(s.Root)
	if err != nil {
		return err
	}
	if odd != "" {
		// The engine prints names as they are, so this one could fake its messages.
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true,
			Detail: "a file name holds control characters, so the result cannot be trusted: " + odd})
	}
	done := model.Coverage{Part: part, Status: model.Completed, Required: true}
	if len(files) == 0 && odd == "" {
		done.Detail = "no GitHub Actions found"
		out.AddCoverage(done)
		return nil
	}
	all, read, err := c.scan(ctx, s.Root, true)
	if err != nil {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: err.Error()})
		return nil
	}
	shown := map[string]bool{}
	strict := mode == model.Vet
	if !strict && len(all) > 0 {
		visible, _, err := c.scan(ctx, s.Root, false)
		strict = err != nil // the project's settings are broken: hide nothing
		for _, r := range visible {
			if !r.Ignored {
				shown[key(r)] = true
			}
		}
	}
	for _, r := range all {
		if !strict && !shown[key(r)] {
			out.AddIgnored(1)
			continue
		}
		out.AddFinding(finding(r, mode))
	}
	complete := true
	for _, f := range files {
		if odd == "" && !read[f] {
			complete = false
			out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: "could not read " + f})
		}
	}
	if complete && odd == "" {
		out.AddCoverage(done)
	}
	return nil
}

var workflowPath = regexp.MustCompile(`^\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$`)

// workflows lists the files the engine must read, so a skipped one is noticed.
// odd is a YAML file whose name holds control characters, if there is one.
func workflows(root string) (out []string, odd string, err error) {
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel := place.Relative(root, p)
		if ext := path.Ext(rel); (ext == ".yml" || ext == ".yaml") && strings.ContainsFunc(rel, unicode.IsControl) {
			odd = rel
		} else if workflowPath.MatchString(rel) && !strings.Contains("/"+rel, "/node_modules/") && !strings.Contains("/"+rel, "/.git/") {
			out = append(out, rel)
		}
		return nil
	})
	return out, odd, err
}

var completed = regexp.MustCompile(`^\s*INFO audit: zizmor: 🌈 completed (\S.*?)\s*$`)

// scan runs zizmor. With strict set, the target's own settings cannot hide anything.
// It also returns the files zizmor says it finished.
func (c Check) scan(ctx context.Context, root string, strict bool) (rs []result, read map[string]bool, err error) {
	pin, err := engine.PinFor("zizmor", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, nil, err
	}
	args := []string{"--offline", "--no-progress", "--color=never", "--no-exit-codes", "--format=json-v1", "--collect=all", "--persona=pedantic"}
	if strict {
		args = append(args, "--no-config", "--no-ignores")
	}
	got, err := c.Engine.Run(ctx, pin, root, append(args, ".")...)
	if err != nil {
		return nil, nil, err
	}
	read = map[string]bool{}
	for _, line := range strings.Split(string(got.Stderr), "\n") {
		if m := completed.FindStringSubmatch(line); m != nil {
			read[path.Clean(m[1])] = true
		}
	}
	const noInputs = 3
	if got.ExitCode == noInputs && strings.Contains(string(got.Stderr), "no inputs collected") {
		return nil, read, nil
	}
	if got.ExitCode != 0 {
		return nil, nil, fmt.Errorf("zizmor failed with exit code %d: %s", got.ExitCode, place.LastLine(got.Stderr))
	}
	if err := json.Unmarshal(got.Stdout, &rs); err != nil {
		return nil, nil, fmt.Errorf("read zizmor result: %w", err)
	}
	// Pedantic results are mostly about style. Full write access is not.
	rs = slices.DeleteFunc(rs, func(r result) bool {
		_, annotation := where(r)
		return r.Determinations.Persona != "" && r.Determinations.Persona != "Regular" && !(r.Ident == "excessive-permissions" && strings.Contains(annotation, "write-all"))
	})
	return rs, read, nil
}

// where returns the main location of a result.
func where(r result) (l model.Location, annotation string) {
	for _, x := range r.Locations {
		if x.Symbolic.Kind == "Primary" {
			return model.Location{File: path.Clean(x.Symbolic.Key.Local.Path), Line: x.Concrete.Location.Start.Row + 1}, x.Symbolic.Annotation
		}
	}
	return model.Location{}, ""
}

func key(r result) string {
	l, a := where(r)
	return fmt.Sprintf("%s\x00%s\x00%d\x00%s", r.Ident, l.File, l.Line, a)
}

func finding(r result, mode model.Mode) model.Finding {
	l, annotation := where(r)
	f := model.Finding{
		ID:         r.Ident,
		Class:      classes[r.Ident],
		Title:      "GitHub Actions: " + r.Desc,
		Evidence:   annotation,
		Why:        "An attacker who controls a build can steal its keys or change what it releases.",
		Fix:        "See " + r.URL,
		Producer:   "zizmor",
		Severity:   model.Low,
		Confidence: model.Likely,
		Location:   l,
	}
	if f.Class == "" {
		f.Class = "F4"
	}
	switch r.Determinations.Severity {
	case "High":
		f.Severity = model.High
	case "Medium":
		f.Severity = model.Medium
	}
	if (mode == model.Vet || f.Class == "E5") && f.Severity == model.High {
		f.Severity = model.Medium // a risk to the build, not yet harm to you
	}
	if mode == model.Vet && f.Class == "F4" {
		f.Severity = model.Low // housekeeping that only matters to its maintainers
	}
	if r.Determinations.Confidence == "High" {
		f.Confidence = model.Confirmed
	}
	return f
}
