package core

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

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
	if len(r.Findings) != 1 || r.Rating != model.High || !r.Incomplete || r.Ignored != 2 || r.SchemaVersion != "1.0" {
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
