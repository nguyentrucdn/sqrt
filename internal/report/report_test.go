package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"sqrt/internal/model"
)

func text(t *testing.T, r model.ScanResult) string {
	t.Helper()
	var b bytes.Buffer
	if err := Terminal(&b, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(b.String()), "safe") {
		t.Errorf("the report says %q", "safe")
	}
	if !strings.Contains(b.String(), "Not tested: runtime behaviour") {
		t.Errorf("the report does not say what was not tested:\n%s", b.String())
	}
	return b.String()
}

func has(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

func TestTerminalNothingFound(t *testing.T) {
	got := text(t, model.ScanResult{Target: model.Target{Name: "x", Version: "1.0"}, Mode: model.Vet, Rating: model.Low})
	has(t, got, "Checked x 1.0 before use", "RISK: LOW\n", "No issues found in the checks completed")
}

func TestTerminalIncomplete(t *testing.T) {
	got := text(t, model.ScanResult{Rating: model.Low, Incomplete: true, Coverage: []model.Coverage{
		{Part: "dependencies", Status: model.Failed, Required: true, Detail: "no lock file: package.json"},
		{Part: "fine", Status: model.Completed, Detail: "3 packages checked"},
	}})
	has(t, got, "RISK: LOW (INCOMPLETE)", "dependencies: no lock file: package.json", "fine: 3 packages checked")
}

func TestTerminalFindings(t *testing.T) {
	f := model.Finding{Title: "lodash 4.17.20: flaw", Evidence: "lodash 4.17.20 (G-1)", Why: "why", Fix: "fix it", Severity: model.High,
		Confidence: model.Confirmed, KnownExploited: true, Location: model.Location{File: "a/package-lock.json", Line: 3}}
	ai := model.Finding{Title: "maybe", Confidence: model.AISuspected, Severity: model.Medium}
	got := text(t, model.ScanResult{Rating: model.High, Mode: model.Own, Ignored: 2, Findings: []model.Finding{f, ai}})
	has(t, got, "RISK: HIGH", "✗ lodash 4.17.20: flaw", "HIGH", "CONFIRMED", "KNOWN EXPLOITED", "a/package-lock.json:3", "fix it",
		"? maybe", "AI SUSPECTED", "2 findings hidden by this project's settings")
	if strings.Contains(got, "No issues found") {
		t.Error("the report says no issues were found")
	}
	one := text(t, model.ScanResult{Rating: model.Low, Ignored: 1})
	has(t, one, "1 finding hidden by this project's settings")
}

func TestTerminalGroupsManyNotes(t *testing.T) {
	var cov []model.Coverage
	for range 60 {
		cov = append(cov, model.Coverage{Part: "package contents", Status: model.Skipped, Detail: "link skipped: x"})
	}
	got := text(t, model.ScanResult{Rating: model.Low, Coverage: cov})
	if n := strings.Count(got, "link skipped"); n != 10 {
		t.Errorf("%d notes shown; want 10", n)
	}
	has(t, got, "and 50 more")
}

func TestTerminalHidesControlCharacters(t *testing.T) {
	evil := "a\x1b[2Jb\u202ec\nd\re\u200bf\u009bg"
	got := text(t, model.ScanResult{
		Target: model.Target{Name: evil, Version: evil}, Rating: model.Low,
		Findings: []model.Finding{{Title: evil, Evidence: evil, Why: evil, Fix: evil, Location: model.Location{File: evil}}},
		Coverage: []model.Coverage{{Part: evil, Status: model.Failed, Detail: evil}},
	})
	if strings.ContainsAny(got, "\x1b\r\u202e\u200b\u009b") || strings.Contains(got, "c\nd") {
		t.Errorf("control characters were printed: %q", got)
	}
	has(t, got, "a�[2Jb�c�d�e�f�g")
}

func TestJSON(t *testing.T) {
	want := model.ScanResult{SchemaVersion: "1.0", Target: model.Target{Raw: "npm:x", Kind: "npm", Name: "x"}, Mode: model.Vet,
		Findings: []model.Finding{{ID: "1", Title: "<b>\x1b"}}, Coverage: []model.Coverage{}, Rating: model.High, Tools: map[string]string{"osv-scanner": "2.8.1"}}
	var b bytes.Buffer
	if err := JSON(&b, want); err != nil {
		t.Fatal(err)
	}
	has(t, b.String(), `"schema_version": "1.0"`)
	if strings.Contains(b.String(), "\x1b") {
		t.Error("raw control character in JSON")
	}
	var got model.ScanResult
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v", got, err)
	}
	b.Reset()
	JSON(&b, model.ScanResult{})
	has(t, b.String(), `"findings": []`, `"coverage": []`)
}

func TestTerminalLimitsProblems(t *testing.T) {
	var cov []model.Coverage
	for range 40 {
		cov = append(cov, model.Coverage{Part: "dependencies", Status: model.Failed, Required: true, Detail: "no lock file: x"})
	}
	got := text(t, model.ScanResult{Rating: model.Low, Incomplete: true, Coverage: cov})
	if n := strings.Count(got, "no lock file"); n != 10 {
		t.Errorf("%d problems shown; want 10", n)
	}
	has(t, got, "dependencies: and 30 more")
}

func TestTerminalGroupsRepeats(t *testing.T) {
	fs := []model.Finding{{ID: "sql", Title: "serious", Severity: model.High, Confidence: model.Likely, Location: model.Location{File: "db.js", Line: 7}}}
	for i := range 200 {
		fs = append(fs, model.Finding{ID: "pin", Title: "unpinned action", Severity: model.Medium, Confidence: model.Confirmed, Location: model.Location{File: "w.yml", Line: i + 1}})
	}
	got := text(t, model.ScanResult{Rating: model.High, Findings: fs})
	if strings.Count(got, "unpinned action") != 1 || strings.Count(got, "w.yml:") != 3 {
		t.Errorf("repeats were not grouped:\n%s", got)
	}
	has(t, got, "w.yml:1, w.yml:2, w.yml:3 and 197 more places")
	if strings.Index(got, "serious") > strings.Index(got, "unpinned action") {
		t.Error("the serious finding is not first")
	}
	// Different severity or confidence must stay visible.
	got = text(t, model.ScanResult{Findings: []model.Finding{{ID: "x", Title: "t", Severity: model.High}, {ID: "x", Title: "t", Severity: model.Low}}})
	if strings.Count(got, " t\n") != 2 {
		t.Errorf("different severities were merged:\n%s", got)
	}
}

// What was not tested must not vanish: lines about a whole class or step are never cut,
// and places with the same reason share a line.
func TestTerminalShowsWhatWasNotTested(t *testing.T) {
	r := model.ScanResult{Target: model.Target{Kind: "running app"}}
	add := func(where, detail string) {
		r.Coverage = append(r.Coverage, model.Coverage{Part: model.NotTested, Status: model.Skipped, Where: where, Detail: detail})
	}
	for i := range 40 {
		add(fmt.Sprintf("GET /r%d", i), "no inputs listed")
		add(fmt.Sprintf("GET /s%d", i), fmt.Sprintf("reason %d", i))
	}
	add("POST /one", "alone")
	for i := range 15 {
		add("", fmt.Sprintf("class %d: whole", i))
	}
	add("", "Nuclei is not installed")
	var b strings.Builder
	Terminal(&b, r)
	got := b.String()
	has(t, got, "class 0: whole", "class 14: whole", "Nuclei is not installed", "no inputs listed", "GET /r0, GET /r1,", "GET /r29 and 10 more",
		"22 more reasons", "--format html", "--format json")
	if n := strings.Count(got, "no inputs listed"); n != 1 {
		t.Errorf("the same reason is shown %d times:\n%s", n, got)
	}
	b.Reset()
	r.Coverage = r.Coverage[len(r.Coverage)-17:]
	Terminal(&b, r)
	has(t, b.String(), "POST /one: alone")
	if strings.Contains(b.String(), "--format") {
		t.Errorf("nothing was cut, but the report says so:\n%s", b.String())
	}
}

// Every format names the place and the command to repeat a live finding.
func TestPlaceAndRepeatInEveryFormat(t *testing.T) {
	r := model.ScanResult{Coverage: []model.Coverage{{Part: model.NotTested, Status: model.Skipped, Where: "GET /place", Detail: "the reason"}}}
	for _, p := range []string{"/a", "/b"} {
		r.Findings = append(r.Findings, model.Finding{ID: "x", Title: "t", Location: model.Location{File: "GET " + p}, Repeat: "sqrt test ... --only 'GET " + p + "'"})
	}
	for name, write := range map[string]func(io.Writer, model.ScanResult) error{"text": Terminal, "html": HTML, "json": JSON, "sarif": SARIF} {
		var b strings.Builder
		if err := write(&b, r); err != nil {
			t.Fatal(err)
		}
		got := strings.NewReplacer("&#39;", "'").Replace(b.String())
		for _, want := range []string{"GET /place", "the reason", "--only 'GET /a'", "--only 'GET /b'"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in\n%s", name, want, got)
			}
		}
	}
}

func TestProblemsAreNotCut(t *testing.T) {
	var r model.ScanResult
	for i := range 6 {
		r.Coverage = append(r.Coverage, model.Coverage{Part: "code", Status: model.Skipped, Detail: fmt.Sprintf("note %d", i)})
	}
	for _, e := range []string{"commit a", "commit b"} {
		r.Findings = append(r.Findings, model.Finding{ID: "k", Title: "t", Evidence: e, Location: model.Location{File: "c.py"}})
	}
	var b strings.Builder
	Terminal(&b, r)
	if !strings.Contains(b.String(), "note 5") || !strings.Contains(b.String(), "commit a (and 1 more)") {
		t.Error(b.String())
	}
}
