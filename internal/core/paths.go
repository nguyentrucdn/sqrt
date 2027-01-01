package core

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"sqrt/internal/model"
)

// PathRule says which findings and facts join into an attack. It is data, and can only
// join what the checks already reported.
type PathRule struct {
	ID, Title string
	Effect    string // theft-at-install makes a path critical; only in our own rules
	Steps     []struct {
		Any  []string // finding IDs, ID:CLASS, or fact:KIND
		Same string   // what this step shares with the one before: file, folder or nothing
		Say  string   // {file} is filled in
	}
	pack string
}

const (
	theft    = "theft-at-install"
	maxPaths = 5 // for one rule
)

// PathRules reads */paths.json from our packs and paths.json from each extra folder.
func PathRules(builtin fs.FS, extra []string) (rules []PathRule, err error) {
	add := func(name, pack string, b []byte) error {
		var rs []PathRule
		if err := json.Unmarshal(b, &rs); err != nil {
			return fmt.Errorf("path rules %s: %w", name, err)
		}
		for _, r := range rs {
			if r.ID == "" || r.Title == "" || len(r.Steps) < 2 {
				return fmt.Errorf("path rules %s: each rule needs an id, a title and two steps", name)
			}
			for _, s := range r.Steps {
				if len(s.Any) == 0 || s.Say == "" || !slices.Contains([]string{"", "file", "folder"}, s.Same) {
					return fmt.Errorf("path rules %s: %s has a step without any or say, or with an unknown same", name, r.ID)
				}
			}
			if r.pack = pack; pack != "" {
				r.Effect = ""
			}
			rules = append(rules, r)
		}
		return nil
	}
	names, err := fs.Glob(builtin, "*/paths.json")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := fs.ReadFile(builtin, n)
		if err == nil {
			err = add(n, "", b)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, dir := range extra {
		f := filepath.Join(dir, "paths.json")
		b, err := os.ReadFile(f)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			err = add(f, filepath.Base(filepath.Clean(dir)), b)
		}
		if err != nil {
			return nil, err
		}
	}
	return rules, nil
}

// part is a finding or a fact that can be a step.
type piece struct {
	from, detail string
	confidence   model.Confidence
	at           model.Location
}

// Connect adds attack paths to a result and rates it again.
func Connect(r *model.ScanResult, rules []PathRule) {
	byName := map[string][]piece{}
	for _, f := range r.Findings {
		p := piece{f.ID, f.Title, f.Confidence, f.Location}
		byName[f.ID] = append(byName[f.ID], p)
		byName[f.ID+":"+f.Class] = append(byName[f.ID+":"+f.Class], p)
	}
	for _, f := range r.Facts {
		k := "fact:" + f.Kind
		byName[k] = append(byName[k], piece{k, f.Detail, model.Confirmed, f.Location})
	}
	for _, rule := range rules {
		r.Paths = append(r.Paths, rule.find(byName)...)
	}
	slices.SortStableFunc(r.Paths, worst)
	r.Rating, r.Incomplete = Rate(r.Findings, r.Coverage)
	for _, p := range r.Paths {
		if p.Critical {
			r.Rating = model.Critical
		}
	}
}

// weight is higher for less certain things.
func weight(c model.Confidence) int {
	return slices.Index([]model.Confidence{model.Confirmed, model.Likely, model.AISuspected}, c)
}

func (rule PathRule) find(byName map[string][]piece) (out []model.Path) {
	// Candidates for each step, by what they must share with the step before.
	options := make([]map[string][]piece, len(rule.Steps))
	rule.Steps = slices.Clone(rule.Steps)
	rule.Steps[0].Same = "" // nothing comes before it
	for i, s := range rule.Steps {
		var all []piece
		for _, n := range s.Any {
			all = append(all, byName[n]...)
		}
		if len(all) == 0 {
			return nil
		}
		// The most certain evidence first, in a fixed order.
		slices.SortStableFunc(all, func(a, b piece) int {
			return cmp.Or(cmp.Compare(weight(a.confidence), weight(b.confidence)), strings.Compare(a.at.File, b.at.File), cmp.Compare(a.at.Line, b.at.Line), strings.Compare(a.from, b.from))
		})
		options[i] = map[string][]piece{}
		for _, p := range all {
			if k := shared(s.Same, p); s.Same == "" || p.at.File != "" {
				options[i][k] = append(options[i][k], p)
			}
		}
	}
	// What can follow a piece depends only on its place, so each place is worked out once.
	type place struct {
		step int
		key  string
	}
	known := map[place][]piece{}
	var follow func(i int, last piece) []piece
	follow = func(i int, last piece) []piece {
		at := place{i, shared(rule.Steps[i].Same, last)}
		if rest, ok := known[at]; ok {
			return rest
		}
		var rest []piece
		for _, next := range options[i][at.key] {
			if i == len(rule.Steps)-1 {
				rest = []piece{next}
				break
			}
			if more := follow(i+1, next); more != nil {
				rest = append([]piece{next}, more...)
				break
			}
		}
		known[at] = rest
		return rest
	}
	told := map[string]bool{}
	for _, first := range options[0][""] {
		if told[first.at.File] {
			continue // one story for each place it starts
		}
		rest := follow(1, first)
		if rest == nil {
			continue
		}
		told[first.at.File] = true
		p := model.Path{ID: rule.ID, Title: rule.Title, Pack: rule.pack, Confidence: model.Confirmed}
		for i, s := range append([]piece{first}, rest...) {
			if weight(s.confidence) > weight(p.Confidence) {
				p.Confidence = s.confidence
			}
			p.Steps = append(p.Steps, model.Step{Text: strings.ReplaceAll(rule.Steps[i].Say, "{file}", s.at.File), From: s.from, Confidence: s.confidence, Location: s.at})
		}
		p.Critical = rule.Effect == theft && p.Confidence != model.AISuspected
		out = append(out, p)
	}
	slices.SortStableFunc(out, worst)
	return out[:min(len(out), maxPaths)]
}

// worst puts critical and more certain paths first.
func worst(a, b model.Path) int {
	return cmp.Or(yesFirst(a.Critical, b.Critical), cmp.Compare(weight(a.Confidence), weight(b.Confidence)))
}

// shared is the part of a place that two steps must have in common.
func shared(same string, p piece) string {
	switch same {
	case "file":
		return p.at.File
	case "folder":
		return path.Dir(p.at.File)
	}
	return ""
}
