// Package dbrules finds databases that browsers can reach without rules to protect them.
package dbrules

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/model"
)

const (
	part    = "database rules"
	maxFile = 5 << 20
)

// Check reads Supabase migrations and Firebase rules.
type Check struct{}

type file struct{ name, text string }

var (
	supabasePath   = regexp.MustCompile(`(^|/)supabase/`)
	supabaseClient = regexp.MustCompile(`["']@supabase/(supabase-js|ssr|auth-helpers-[a-z]+)["']|\bsupabase_flutter\b|(?m)^supabase([=<>~ ]|$)`)
	projectFile    = regexp.MustCompile(`(^|/)(package\.json|pubspec\.yaml|requirements\.txt|pyproject\.toml)$`)
	firebaseRules  = regexp.MustCompile(`service\s+(cloud\.firestore|firebase\.storage)\b`)
	realtimeRules  = regexp.MustCompile(`(^|/)(database|[^/]*firebase[^/]*)[^/]*rules[^/]*\.(json|bolt)$`)
)

// Run reports missing and open rules.
func (Check) Run(ctx context.Context, s *model.Snapshot, _ model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	c := &scan{out: out}
	var sql []file
	supabase := false
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return nil // other checks name what cannot be opened
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "site-packages"):
			return fs.SkipDir
		case !d.Type().IsRegular():
			return nil
		}
		low := strings.ToLower(p)
		isSQL, isRules, isJSON, isProject := strings.HasSuffix(low, ".sql"), strings.HasSuffix(low, ".rules"), realtimeRules.MatchString(low), projectFile.MatchString(low)
		if !isSQL && !isRules && !isJSON && !isProject {
			return nil
		}
		text, err := read(root, p)
		if err != nil {
			c.unread(p)
			return nil
		}
		switch {
		case isSQL:
			sql = append(sql, file{p, text})
			supabase = supabase || supabasePath.MatchString(low)
		case isProject:
			supabase = supabase || supabaseClient.MatchString(text)
		case isRules && firebaseRules.MatchString(text):
			c.firebase(file{p, text})
		case isJSON:
			c.realtime(file{p, text})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if supabase {
		// Migrations are named by time, so their names give the order.
		slices.SortStableFunc(sql, func(a, b file) int { return strings.Compare(path.Base(a.name), path.Base(b.name)) })
		// Other databases can live in the same repository.
		if in := slices.DeleteFunc(slices.Clone(sql), func(f file) bool { return !supabasePath.MatchString(strings.ToLower(f.name)) }); len(in) > 0 {
			sql = in
		}
		c.supabase(ctx, sql)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	done := model.Coverage{Part: part, Status: model.Completed}
	if c.read > 0 {
		done.Detail = fmt.Sprintf("read %d files. Open rules for reading may be intended", c.read)
	}
	out.AddCoverage(done)
	return nil
}

func read(root *os.Root, p string) (string, error) {
	f, err := root.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("too large")
	}
	return string(b), err
}

type scan struct {
	out  model.Sink
	read int
}

func (c *scan) unread(p string) {
	c.out.AddCoverage(model.Coverage{Part: part, Status: model.Skipped, Detail: "could not read " + p})
}

func (c *scan) report(id, file string, line int, severity model.Level, title, evidence, why, fix string) {
	if place.IsExample(file) {
		severity = model.Low
	}
	if r := []rune(strings.Join(strings.Fields(evidence), " ")); len(r) > 160 {
		evidence = string(r[:160]) + "…"
	} else {
		evidence = string(r)
	}
	c.out.AddFinding(model.Finding{ID: id, Class: "A9", Title: title, Evidence: evidence, Why: why, Fix: fix, Producer: "sqrt",
		Severity: severity, Confidence: model.Likely, Location: model.Location{File: file, Line: line}})
}

func (c *scan) openWrite(file string, line int, severity model.Level, who, evidence string) {
	c.report("open-write-rule", file, line, severity, "Database rule lets "+who+" change data", evidence,
		"The browser talks to this database directly, so this rule is the only thing that stops people from changing or deleting others' data.",
		"Compare the record's owner with the logged-in user in the rule.")
}

func (c *scan) openRead(file string, line int, severity model.Level, evidence string) {
	c.report("open-read-rule", file, line, severity, "Database rule lets everyone read", evidence,
		"Anyone on the internet can read this data. That is right only for public data.",
		"If the data is private, compare its owner with the logged-in user in the rule.")
}

// lineCounter returns line numbers for rising positions without starting over each time.
func lineCounter(text string) func(at int) int {
	line, last := 1, 0
	return func(at int) int {
		line += strings.Count(text[last:at], "\n")
		last = at
		return line
	}
}

// blank replaces text by spaces but keeps line breaks, so positions stay right.
func blank(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		return ' '
	}, s)
}
