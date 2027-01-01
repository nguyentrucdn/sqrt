package packs

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every rule needs an explanation, and samples that prove it works. Rules are
// written as JSON, which is valid YAML: the engine only loads *.yml from a folder.
func TestRulesAreComplete(t *testing.T) {
	files, err := fs.Glob(Builtin, "*/rules/*.yml")
	if err != nil || len(files) < 12 {
		t.Fatalf("%d rule files, %v", len(files), err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		b, _ := fs.ReadFile(Builtin, f)
		var file struct {
			Rules []struct {
				ID       string
				Metadata struct {
					Class, Title, Why, Fix string
					Needs                  []string
				}
			}
		}
		if err := json.Unmarshal(b, &file); err != nil || len(file.Rules) != 1 {
			t.Fatalf("%s: %d rules, %v", f, len(file.Rules), err)
		}
		r := file.Rules[0]
		if m := r.Metadata; seen[r.ID] || !regexp.MustCompile(`^[A-L]\d+$`).MatchString(m.Class) || m.Title == "" || m.Why == "" || m.Fix == "" {
			t.Errorf("%s: ID must be unique and the details complete: %+v", f, r)
		}
		seen[r.ID] = true
		dir := filepath.Join(path.Dir(path.Dir(f)), "tests", strings.TrimSuffix(path.Base(f), ".yml"))
		for _, kind := range []string{"vulnerable", "fixed"} {
			if m, _ := filepath.Glob(filepath.Join(dir, kind+".*")); len(m) != 1 {
				t.Errorf("%s needs one %s sample in %s", r.ID, kind, dir)
			} else if b, _ := os.ReadFile(m[0]); strings.Contains(string(b), " finds") != (kind == "vulnerable") {
				t.Errorf("%s: only the vulnerable sample marks lines with \"finds\"", m[0])
			} else if kind == "vulnerable" {
				if len(r.Metadata.Needs) == 0 {
					t.Errorf("%s does not say which words it needs", r.ID)
				}
				for _, n := range r.Metadata.Needs {
					if !regexp.MustCompile(n).Match(b) {
						t.Errorf("%s would skip its own sample: %s", r.ID, n)
					}
				}
			}
		}
	}
}
