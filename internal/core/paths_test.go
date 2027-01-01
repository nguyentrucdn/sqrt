package core

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"sqrt/internal/model"
	"sqrt/packs"
)

func rules(t *testing.T, extra ...string) []PathRule {
	t.Helper()
	rs, err := PathRules(packs.Builtin, extra)
	if err != nil || len(rs) < 6 {
		t.Fatalf("%d rules, %v", len(rs), err)
	}
	return rs
}

func found(id, file string, c model.Confidence) model.Finding {
	return model.Finding{ID: id, Title: id, Severity: model.High, Confidence: c, Location: model.Location{File: file, Line: 1}}
}

func fact(kind, file string) model.Fact {
	return model.Fact{Kind: kind, Location: model.Location{File: file}}
}

func TestTheftAtInstallIsCritical(t *testing.T) {
	run, net := fact("runs-at-install", "setup.js"), fact("uses-network", "setup.js")
	for name, tt := range map[string]struct {
		findings []model.Finding
		facts    []model.Fact
		want     model.Level
		paths    int
	}{
		"steals":               {[]model.Finding{found("js-steals-keys", "setup.js", model.Likely)}, []model.Fact{run}, model.Critical, 1},
		"reads and network":    {[]model.Finding{found("install-reads-keys", "setup.js", model.Likely)}, []model.Fact{run, net}, model.Critical, 1},
		"reads only":           {[]model.Finding{found("install-reads-keys", "setup.js", model.Likely)}, []model.Fact{run}, model.High, 0},
		"not run at install":   {[]model.Finding{found("js-steals-keys", "lib.js", model.Likely)}, []model.Fact{run}, model.High, 0},
		"only the AI says so":  {[]model.Finding{found("js-steals-keys", "setup.js", model.AISuspected)}, []model.Fact{run}, model.Medium, 1},
		"network in a library": {[]model.Finding{found("install-reads-keys", "setup.js", model.Likely)}, []model.Fact{run, fact("uses-network", "lib.js")}, model.High, 0},
	} {
		r := model.ScanResult{Findings: tt.findings, Facts: tt.facts}
		Connect(&r, rules(t))
		if r.Rating != tt.want || len(r.Paths) != tt.paths {
			t.Errorf("%s: %s %+v", name, r.Rating, r.Paths)
		}
		if tt.want == model.Critical && (!r.Paths[0].Critical || len(r.Paths[0].Steps) != 3 || r.Paths[0].Steps[0].Text != "installing it runs setup.js") {
			t.Errorf("%s: %+v", name, r.Paths[0])
		}
	}
}

// Harmless files must not push a harmful one out of view.
func TestManyFilesDoNotHideTheft(t *testing.T) {
	r := model.ScanResult{Findings: []model.Finding{found("install-reads-keys", "zz.js", model.Likely)}, Facts: []model.Fact{fact("runs-at-install", "zz.js"), fact("uses-network", "zz.js")}}
	for i := range 5000 {
		f := fmt.Sprintf("a%d.js", i)
		r.Facts = append(r.Facts, fact("runs-at-install", f), fact("uses-network", f))
		if i < 20 {
			r.Findings = append(r.Findings, found("js-steals-keys", f, model.AISuspected))
		}
	}
	Connect(&r, rules(t))
	if r.Rating != model.Critical || len(r.Paths) != maxPaths || !r.Paths[0].Critical {
		t.Errorf("%s %+v", r.Rating, r.Paths)
	}
}

func TestPathsAcrossFiles(t *testing.T) {
	r := model.ScanResult{Findings: []model.Finding{found("dangerous-triggers", ".github/workflows/a.yml", model.Confirmed), found("cache-poisoning", ".github/workflows/b.yml", model.Likely)}}
	Connect(&r, rules(t))
	if len(r.Paths) != 1 || r.Paths[0].ID != "workflow-poisoning" || r.Paths[0].Confidence != model.Likely || r.Paths[0].Critical {
		t.Errorf("%+v", r.Paths)
	}
}

func TestManyPathsStayShortAndQuick(t *testing.T) {
	r := model.ScanResult{}
	for i := range 3000 {
		f := fmt.Sprintf("f%d.js", i)
		r.Facts = append(r.Facts, fact("runs-at-install", f), fact("runs-at-install", f))
		r.Findings = append(r.Findings, found("js-runs-download", f, model.Likely), found("dangerous-triggers", f, model.Likely), found("cache-poisoning", "x"+f, model.Likely))
	}
	start := time.Now()
	Connect(&r, rules(t))
	if len(r.Paths) != 2*maxPaths || time.Since(start) > 2*time.Second {
		t.Errorf("%d paths in %s", len(r.Paths), time.Since(start))
	}
}

func TestOutsidePathRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mine")
	os.Mkdir(dir, 0o755)
	write := func(s string) { os.WriteFile(filepath.Join(dir, "paths.json"), []byte(s), 0o644) }
	write(`[{"id": "x", "title": "X", "effect": "theft-at-install", "steps": [{"any": ["a"], "say": "a"}, {"any": ["b"], "say": "b"}]}]`)
	before := []model.Finding{found("a", "1", model.Likely), found("b", "2", model.Likely)}
	r := model.ScanResult{Findings: append([]model.Finding{}, before...)}
	Connect(&r, rules(t, dir))
	if len(r.Paths) != 1 || r.Paths[0].Pack != "mine" || r.Paths[0].Critical || r.Rating != model.High || !reflect.DeepEqual(r.Findings, before) {
		t.Errorf("an outside pack can only join what is there: %+v", r)
	}
	for _, bad := range []string{"{", `[{"id": "x"}]`, `[{"id": "x", "title": "X", "steps": [{"any": ["a"], "say": "a"}, {"any": ["b"], "say": "b", "same": "moon"}]}]`} {
		write(bad)
		if _, err := PathRules(packs.Builtin, []string{dir}); err == nil || !strings.Contains(err.Error(), "paths.json") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
