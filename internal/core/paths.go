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
	theft      = "theft-at-install"
	maxPaths   = 5 // for one rule
	maxOptions = 200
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
	slices.SortStableFunc(r.Paths, func(a, b model.Path) int {
		return cmp.Or(yesFirst(a.Critical, b.Critical), cmp.Compare(weight(a.Confidence), weight(b.Confidence)))
	})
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
	options := make([][]piece, len(rule.Steps))
	for i, s := range rule.Steps {
		for _, n := range s.Any {
			options[i] = append(options[i], byName[n]...)
		}
		if len(options[i]) == 0 {
			return nil
		}
		// The most certain evidence first, in a fixed order.
		slices.SortStableFunc(options[i], func(a, b piece) int {
			return cmp.Or(cmp.Compare(weight(a.confidence), weight(b.confidence)), strings.Compare(a.at.File, b.at.File), cmp.Compare(a.at.Line, b.at.Line), strings.Compare(a.from, b.from))
		})
		options[i] = options[i][:min(len(options[i]), maxOptions)]
	}
	told := map[string]bool{}
	for _, first := range options[0] {
		if told[first.at.File] || len(out) == maxPaths {
			continue // one story for each place it starts
		}
		steps, ok := rule.follow([]piece{first}, options)
		if !ok {
			continue
		}
		told[first.at.File] = true
		p := model.Path{ID: rule.ID, Title: rule.Title, Pack: rule.pack, Confidence: model.Confirmed}
		for i, s := range steps {
			if weight(s.confidence) > weight(p.Confidence) {
				p.Confidence = s.confidence
			}
			p.Steps = append(p.Steps, model.Step{Text: strings.ReplaceAll(rule.Steps[i].Say, "{file}", s.at.File), From: s.from, Confidence: s.confidence, Location: s.at})
		}
		p.Critical = rule.Effect == theft && p.Confidence != model.AISuspected
		out = append(out, p)
	}
	return out
}

func (rule PathRule) follow(done []piece, options [][]piece) ([]piece, bool) {
	i := len(done)
	if i == len(rule.Steps) {
		return done, true
	}
	last := done[i-1]
	for _, next := range options[i] {
		switch rule.Steps[i].Same {
		case "file":
			if next.at.File == "" || next.at.File != last.at.File {
				continue
			}
		case "folder":
			if next.at.File == "" || path.Dir(next.at.File) != path.Dir(last.at.File) {
				continue
			}
		}
		if all, ok := rule.follow(append(done[:i:i], next), options); ok {
			return all, true
		}
	}
	return nil, false
}
