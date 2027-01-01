package code

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const maxCopy = 20 << 20

var (
	labelJump = regexp.MustCompile(`\b((?:break|continue)[ \t]+)([A-Za-z_$][\w$]*)`)
	pythonRun = regexp.MustCompile(`^#!.*\bpython`)
	typedRun  = regexp.MustCompile(`^#!.*\b(deno|bun|tsx)\b`)
)

// recheck scans copies of files that the engine could not read where they are: programs
// without a file extension, linked files, unusual folders, and JavaScript with label
// jumps. It adds what it finds to r, under the original names.
func (c Check) recheck(ctx context.Context, root, work string, extra, files []string, r *report) {
	dir := filepath.Join(work, "copies")
	in, err := os.OpenRoot(root) // refuses links that lead outside
	if err != nil || os.Mkdir(dir, 0o700) != nil {
		return
	}
	defer in.Close()
	names := map[string]string{}
	for _, f := range files {
		st, err := in.Stat(f)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxCopy {
			continue
		}
		b, err := in.ReadFile(f)
		if err != nil {
			continue
		}
		ext := strings.ToLower(path.Ext(f))
		first, _, _ := bytes.Cut(b, []byte("\n"))
		switch {
		case ext == ".es6":
			ext = ".js"
		case supported[ext]:
		case pythonRun.Match(first):
			ext = ".py"
		case typedRun.Match(first):
			ext = ".ts"
		default:
			ext = ".js"
		}
		if ext != ".py" {
			// Without its label, a jump does not stop the rules. Spaces keep every position.
			b = labelJump.ReplaceAllFunc(b, func(m []byte) []byte {
				word := labelJump.FindSubmatch(m)
				return append(bytes.Clone(word[1]), bytes.Repeat([]byte(" "), len(word[2]))...)
			})
		}
		name := fmt.Sprintf("%d%s", len(names), ext)
		if os.WriteFile(filepath.Join(dir, name), b, 0o600) == nil {
			names[name] = f
		}
	}
	if len(names) == 0 {
		return
	}
	copies := slices.Sorted(maps.Keys(names))
	ours, err := narrow(work, dir, copies, false)
	if err != nil {
		return
	}
	more, err := c.scan(ctx, dir, append([]string{ours}, extra...), true)
	if err != nil {
		return // these files stay listed as not read
	}
	original := func(p string) string { return names[path.Clean(p)] }
	done := map[string]bool{}
	for _, p := range more.Paths.Scanned {
		if original(p) == "" {
			continue
		}
		done[original(p)] = true
		r.Paths.Scanned = append(r.Paths.Scanned, original(p))
	}
	kept := r.Results[:0]
	for _, x := range r.Results {
		if id(x) != labelRule || !done[path.Clean(x.Path)] {
			kept = append(kept, x)
		}
	}
	r.Results = kept
	for _, x := range more.Results {
		if x.Path = original(x.Path); x.Path != "" {
			x.copied = true
			r.Results = append(r.Results, x)
		}
	}
	for _, e := range more.Errors {
		if e.Path != "" {
			if e.Path = original(e.Path); e.Path == "" {
				continue
			}
		}
		r.Errors = append(r.Errors, e)
	}
}

// unreadable lists the files that need a copy.
func unreadable(r report, files []string) []string {
	read, skip, seen := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range r.Paths.Scanned {
		read[path.Clean(p)] = true
	}
	for _, s := range r.Paths.Skipped {
		skip[path.Clean(s.Path)] = s.Reason == minifiedReason
	}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, x := range r.Results {
		if id(x) == labelRule {
			add(path.Clean(x.Path))
		}
	}
	for _, f := range files {
		if !read[f] && !skip[f] {
			add(f)
		}
	}
	return out
}

// hiddenBy reports whether the project's ignore file covers a path or its folder.
func (r report) hiddenBy(p string) bool {
	for _, s := range r.Paths.Skipped {
		if s.Reason == "semgrepignore_patterns_match" && (path.Clean(s.Path) == p || strings.HasPrefix(p, path.Clean(s.Path)+"/")) {
			return true
		}
	}
	return false
}
