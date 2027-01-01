// Package core runs a scan and rates its result.
package core

import "sqrt/internal/model"

// Rate applies the rating rules in docs/design/release-1.md, section 10.
// A CRITICAL flaw rates HIGH: a CRITICAL rating is reserved for malicious code.
func Rate(findings []model.Finding, coverage []model.Coverage) (rating model.Level, incomplete bool) {
	rating = model.Low
	for _, f := range findings {
		if l := rateOne(f); l.Rank() > rating.Rank() {
			rating = l
		}
	}
	for _, c := range coverage {
		if c.Required && c.Status != model.Completed {
			incomplete = true
		}
	}
	return rating, incomplete
}

func rateOne(f model.Finding) model.Level {
	serious := f.Malicious || f.KnownExploited || f.Severity.Rank() >= model.High.Rank()
	switch {
	case f.Confidence == model.AISuspected && (serious || f.Severity == model.Medium):
		return model.Medium // AI alone never rates above MEDIUM
	case f.Malicious:
		return model.Critical
	case serious:
		return model.High
	case f.Severity == model.Medium:
		return model.Medium
	}
	return model.Low
}
