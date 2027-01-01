package core

import (
	"testing"

	"sqrt/internal/model"
)

func TestRate(t *testing.T) {
	done := []model.Coverage{{Part: "x", Status: model.Completed, Required: true}}
	failed := []model.Coverage{{Part: "x", Status: model.Failed, Required: true}}
	optional := []model.Coverage{{Part: "x", Status: model.Failed}}
	one := func(f model.Finding) []model.Finding { return []model.Finding{f} }
	tests := []struct {
		name       string
		findings   []model.Finding
		coverage   []model.Coverage
		want       model.Level
		incomplete bool
	}{
		{"nothing found", nil, done, model.Low, false},
		{"required check failed", nil, failed, model.Low, true},
		{"optional check failed", nil, optional, model.Low, false},
		{"malicious", one(model.Finding{Severity: model.Medium, Confidence: model.Confirmed, Malicious: true}), done, model.Critical, false},
		{"critical flaw", one(model.Finding{Severity: model.Critical, Confidence: model.Confirmed}), done, model.High, false},
		{"known exploited", one(model.Finding{Severity: model.Low, Confidence: model.Confirmed, KnownExploited: true}), done, model.High, false},
		{"AI alone is capped", one(model.Finding{Severity: model.Critical, Confidence: model.AISuspected}), done, model.Medium, false},
		{"medium", one(model.Finding{Severity: model.Medium, Confidence: model.Likely}), done, model.Medium, false},
		{"AI cannot claim malicious or exploited", one(model.Finding{Severity: model.Low, Confidence: model.AISuspected, Malicious: true, KnownExploited: true}), done, model.Medium, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, incomplete := Rate(tt.findings, tt.coverage)
			if got != tt.want || incomplete != tt.incomplete {
				t.Errorf("Rate() = %v, %v; want %v, %v", got, incomplete, tt.want, tt.incomplete)
			}
		})
	}
}
