package core

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/model"
)

type checkFunc func(out model.Sink) error

func (f checkFunc) Run(_ context.Context, _ *model.Snapshot, _ model.Mode, out model.Sink) error {
	return f(out)
}

func scan(notes []string, checks map[string]Check) model.ScanResult {
	return Scan(context.Background(), &model.Snapshot{Notes: notes}, model.Vet, checks)
}

func TestScanKeepsGoingAfterAFailedCheck(t *testing.T) {
	r := scan(nil, map[string]Check{
		"a": checkFunc(func(model.Sink) error { return errors.New("broke") }),
		"b": checkFunc(func(model.Sink) error { panic("boom") }),
		"c": checkFunc(func(out model.Sink) error {
			out.AddFinding(model.Finding{ID: "1", Severity: model.High, Confidence: model.Confirmed})
			out.AddIgnored(2)
			return nil
		}),
	})
	if len(r.Findings) != 1 || r.Rating != model.High || !r.Incomplete || r.Ignored != 2 || r.SchemaVersion != "1.1" {
		t.Errorf("result = %+v", r)
	}
	want := []model.Coverage{
		{Part: "a", Status: model.Failed, Required: true, Detail: "broke"},
		{Part: "b", Status: model.Failed, Required: true, Detail: "stopped unexpectedly: boom"},
	}
	if !slices.Equal(r.Coverage, want) {
		t.Errorf("coverage = %+v", r.Coverage)
	}
}

func TestScanReportsSkippedContent(t *testing.T) {
	r := scan([]string{"name conflict: a.txt"}, nil)
	if !r.Incomplete || !slices.Equal(r.Coverage, []model.Coverage{{Part: "package contents", Status: model.Skipped, Required: true, Detail: "name conflict: a.txt"}}) {
		t.Errorf("result = %+v", r)
	}
	r = scan([]string{"weak checksum only", "link skipped: a", "not inspected: x.whl"}, nil)
	if r.Incomplete || len(r.Coverage) != 3 {
		t.Errorf("these notes must be shown without making the scan incomplete: %+v", r)
	}
}

func TestScanOrder(t *testing.T) {
	in := []model.Finding{
		{ID: "low", Severity: model.Low}, {ID: "b", Severity: model.High}, {ID: "a", Severity: model.High},
		{ID: "exploited", Severity: model.Low, KnownExploited: true}, {ID: "malicious", Severity: model.Low, Malicious: true},
		{ID: "a", Evidence: "2", Severity: model.High},
	}
	add := func(fs []model.Finding) map[string]Check {
		return map[string]Check{"x": checkFunc(func(out model.Sink) error {
			for _, f := range fs {
				out.AddFinding(f)
			}
			return nil
		})}
	}
	r := scan(nil, add(in))
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.ID+f.Evidence)
	}
	if !slices.Equal(ids, []string{"malicious", "exploited", "a", "a2", "b", "low"}) {
		t.Errorf("order = %v", ids)
	}
	slices.Reverse(in)
	if again := scan(nil, add(in)); !reflect.DeepEqual(again.Findings, r.Findings) {
		t.Error("the order depends on the input order")
	}
}

func TestScanLinkedDependencyFileIsIncomplete(t *testing.T) {
	if r := scan([]string{"link skipped: app/package-lock.json"}, nil); !r.Incomplete {
		t.Errorf("result = %+v", r)
	}
}

func TestChecksRunTogether(t *testing.T) {
	a, b := make(chan bool), make(chan bool)
	meet := func(mine, other chan bool, id string) Check {
		return checkFunc(func(out model.Sink) error {
			close(mine)
			select {
			case <-other:
			case <-time.After(5 * time.Second):
				return errors.New("the other check did not start")
			}
			out.AddCoverage(model.Coverage{Part: id, Status: model.Completed})
			return nil
		})
	}
	r := scan(nil, map[string]Check{"b": meet(b, a, "b"), "a": meet(a, b, "a")})
	if len(r.Coverage) != 2 || r.Coverage[0].Part != "a" || r.Coverage[1].Part != "b" || r.Incomplete {
		t.Errorf("coverage = %+v", r.Coverage)
	}
}

func TestLinksNeverShowPasswords(t *testing.T) {
	r := scan([]string{"odd: https://me:top/secret@x.org/p?token=secret, next"}, map[string]Check{"a": checkFunc(func(out model.Sink) error {
		out.AddFinding(model.Finding{ID: "1", Evidence: "see git+https://secret@x.org/p"})
		return errors.New("get https://x.org/a?key=secret: failed")
	})})
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "secret") || !strings.Contains(string(b), "https://x.org/…") || !strings.Contains(string(b), "failed") {
		t.Errorf("%s", b)
	}
}

type reviewFunc func(found []model.Finding, out model.Sink) error

func (f reviewFunc) Review(_ context.Context, _ *model.Snapshot, _ model.Mode, done model.ScanResult, out model.Sink) error {
	return f(done.Findings, out)
}

func TestReviewerCanOnlyAddSuspicions(t *testing.T) {
	checks := map[string]Check{"a": checkFunc(func(out model.Sink) error {
		out.AddFinding(model.Finding{ID: "fixed", Severity: model.Low, Confidence: model.Confirmed})
		return nil
	})}
	r := Scan(context.Background(), &model.Snapshot{}, model.Vet, checks, reviewFunc(func(found []model.Finding, out model.Sink) error {
		found[0].ID = "changed"
		out.AddFinding(model.Finding{ID: "ai", Severity: model.High, Confidence: model.Confirmed, Malicious: true, KnownExploited: true})
		out.AddIgnored(5)
		out.AddCoverage(model.Coverage{Part: "AI review", Status: model.Failed, Required: true})
		panic("boom")
	}))
	if len(r.Findings) != 2 || r.Findings[0].ID != "ai" || r.Findings[1].ID != "fixed" || r.Rating != model.Medium || r.Incomplete || r.Ignored != 0 {
		t.Errorf("%+v", r)
	}
	if f := r.Findings[0]; f.Confidence != model.AISuspected || f.Malicious || f.KnownExploited {
		t.Errorf("%+v", f)
	}
	if len(r.Coverage) != 2 || !strings.Contains(r.Coverage[1].Detail, "boom") {
		t.Errorf("%+v", r.Coverage)
	}
}

func TestExperimentalClassesAreMarked(t *testing.T) {
	r := scan(nil, map[string]Check{"a": checkFunc(func(out model.Sink) error {
		out.AddFinding(model.Finding{ID: "1", Class: "B1", Experimental: true})
		out.AddFinding(model.Finding{ID: "2", Class: "H1"})
		return nil
	})})
	if r.Findings[0].Experimental || !r.Findings[1].Experimental {
		t.Errorf("%+v", r.Findings)
	}
}
