package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"sqrt/internal/model"
)

func hostile() model.ScanResult {
	bad := "</title><script>alert(1)</script><img src=x onerror=alert(1)> \" ' \u202e\x1b[31m javascript:alert(1) {{.}}"
	loc := model.Location{File: "a b/</code><script>alert(2)</script>\u202e%2e.js", Line: 3}
	return model.ScanResult{SchemaVersion: "1.1", Target: model.Target{Name: bad, Version: bad}, Mode: model.Vet, Rating: model.Critical, Incomplete: true, Ignored: 2,
		Findings: []model.Finding{
			{ID: bad, Class: "E2", Title: bad, Evidence: bad, Why: bad, Fix: bad, Producer: bad, Severity: model.High, Confidence: model.Likely, Location: loc},
			{ID: bad, Class: "E2", Title: bad, Evidence: bad + "2", Why: bad, Fix: bad, Producer: bad, Severity: model.High, Confidence: model.Likely, Location: model.Location{File: "b.js"}},
			{ID: "ai-access", Title: "maybe", Severity: model.High, Confidence: model.AISuspected},
			{ID: "x", Title: "small", Severity: model.Low, Confidence: model.Confirmed, Location: model.Location{File: "../../etc/passwd"}},
		},
		Paths:    []model.Path{{Title: bad, Critical: true, Confidence: model.Likely, Pack: bad, Steps: []model.Step{{Text: bad, Location: loc, Confidence: model.Likely}}}},
		Coverage: []model.Coverage{{Part: bad, Status: model.Failed, Required: true, Detail: bad}, {Part: "ok", Status: model.Completed, Detail: bad}},
		Tools:    map[string]string{"sqrt": "0.1.0", bad: bad}}
}

func TestHTMLTreatsTheTargetAsText(t *testing.T) {
	var b bytes.Buffer
	if err := HTML(&b, hostile()); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, s := range []string{"<script", "<img", "\u202e", "\x1b", "onerror=alert(1)>", "href=", "src=\"", "{{"} {
		if strings.Contains(strings.ReplaceAll(got, "{{.}}", ""), s) {
			t.Errorf("the page contains %q", s)
		}
	}
	for _, s := range []string{"default-src 'none'", "CRITICAL risk, incomplete", "&lt;script&gt;", "AI's advice", "Do not install or run this", "not prove", "2 places", "Needed for a full result"} {
		if !strings.Contains(got, s) {
			t.Errorf("the page lacks %q", s)
		}
	}
	if strings.Count(got, "<title>") != 1 || strings.Count(got, "</html>") != 1 {
		t.Error("broken page")
	}
}

func TestHTMLWithNothingFound(t *testing.T) {
	var b bytes.Buffer
	HTML(&b, model.ScanResult{Target: model.Target{Name: "x"}, Rating: model.Low, Mode: model.Own})
	if got := b.String(); !strings.Contains(got, "No issues were found in the checks completed") || strings.Contains(strings.ToLower(got), ">safe") || !strings.Contains(got, "runtime behaviour") {
		t.Errorf("%s", got)
	}
}

func TestHTMLStaysUsable(t *testing.T) {
	r := model.ScanResult{Rating: model.High}
	for i := range 30000 {
		r.Findings = append(r.Findings, model.Finding{ID: string(rune('a' + i%26)), Title: strings.Repeat("t", i%3000), Severity: model.High})
	}
	var b bytes.Buffer
	if err := HTML(&b, r); err != nil || b.Len() > 20<<20 || !strings.Contains(b.String(), "more kinds of findings") {
		t.Errorf("%d bytes %v", b.Len(), err)
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := SARIF(&b, hostile()); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string
						Properties map[string]any
					}
				}
			}
			Invocations []struct {
				ExecutionSuccessful        bool
				ToolExecutionNotifications []any
			}
			Results []struct {
				RuleID              string
				RuleIndex           int
				Level               string
				Message             struct{ Text string }
				PartialFingerprints map[string]string
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           *struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(b.Bytes(), &v); err != nil || v.Version != "2.1.0" || len(v.Runs) != 1 {
		t.Fatalf("%v", err)
	}
	r := v.Runs[0]
	if len(r.Results) != 4 || r.Invocations[0].ExecutionSuccessful || len(r.Invocations[0].ToolExecutionNotifications) != 2 {
		t.Fatalf("%+v", r)
	}
	prints := map[string]bool{}
	for _, x := range r.Results {
		prints[x.PartialFingerprints["sqrt/v1"]] = true
		if r.Tool.Driver.Rules[x.RuleIndex].ID != x.RuleID || strings.ContainsAny(x.Message.Text, "\u202e\x1b") {
			t.Errorf("%+v", x)
		}
	}
	if len(prints) != 4 {
		t.Error("two findings share a fingerprint")
	}
	if got := r.Results[0].Locations[0].PhysicalLocation; strings.ContainsAny(got.ArtifactLocation.URI, " <>\u202e") || got.Region.StartLine != 3 || r.Results[0].Level != "error" {
		t.Errorf("%+v", got)
	}
	if x := r.Results[2]; x.Level != "warning" || x.Locations[0].PhysicalLocation.Region != nil || r.Tool.Driver.Rules[x.RuleIndex].Properties["security-severity"] != "5.0" {
		t.Errorf("AI alone stays at medium: %+v", x)
	}
}

func TestWithdrawnFindingsAreAlwaysNamed(t *testing.T) {
	r := model.ScanResult{}
	for i := range 15 {
		r.Coverage = append(r.Coverage, model.Coverage{Part: "AI review", Status: model.Completed, Detail: "note"},
			model.Coverage{Part: model.Withdrawn, Status: model.Skipped, Detail: fmt.Sprintf("claim number %d.", i)})
	}
	var sarif, page strings.Builder
	SARIF(&sarif, r)
	HTML(&page, r)
	for name, got := range map[string]string{"terminal": text(t, r), "sarif": sarif.String(), "html": page.String()} {
		if n := strings.Count(got, "claim number"); n != 15 {
			t.Errorf("%s names %d of 15", name, n)
		}
	}
}

func TestSARIFHasNoLinksAndHonestTitles(t *testing.T) {
	ai := func(title string) model.Finding {
		return model.Finding{ID: "ai-access", Title: title, Evidence: "echo [safe](//evil.example/x)", Confidence: model.AISuspected, Severity: model.Medium}
	}
	var b strings.Builder
	SARIF(&b, model.ScanResult{Findings: []model.Finding{ai("Title ONE"), ai("Title TWO")}})
	if strings.Contains(b.String(), "](") || strings.Count(b.String(), "Title ONE") != 1 || strings.Count(b.String(), "Title TWO") != 1 {
		t.Error(b.String())
	}
}
