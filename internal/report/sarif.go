package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"sqrt/internal/model"
)

type object = map[string]any

// GitHub refuses files with more results or rules than this.
const (
	maxResults = 5000
	maxText    = 1000
)

func short(s string) string {
	if r := []rune(Clean(s)); len(r) > maxText {
		return string(r[:maxText]) + "…"
	} else {
		return string(r)
	}
}

// SARIF writes the format that GitHub code scanning and many editors read.
func SARIF(w io.Writer, r model.ScanResult) error {
	rules, index := []object{}, map[string]int{}
	results := []object{}
	seen := map[string]int{}
	for _, f := range r.Findings {
		if len(results) == maxResults {
			break // findings are sorted, so the least important are left out
		}
		level, score := "note", "2.0"
		switch {
		case f.Confidence == model.AISuspected && f.Severity != model.Low:
			level, score = "warning", "5.0" // AI alone never counts as more than medium
		case f.Malicious:
			level, score = "error", "10.0"
		case f.KnownExploited, f.Severity == model.Critical:
			level, score = "error", "9.0"
		case f.Severity == model.High:
			level, score = "error", "8.0"
		case f.Severity == model.Medium:
			level, score = "warning", "5.0"
		}
		// The score belongs to a rule, so a rule with two scores is listed twice.
		id := Clean(cmp.Or(f.ID, "finding")) + "/" + map[string]string{"2.0": "low", "5.0": "medium", "8.0": "high", "9.0": "critical", "10.0": "critical"}[score]
		at, ok := index[id]
		title, reason, advice := cmp.Or(f.Title, f.ID), cmp.Or(f.Why, f.Title, f.ID), cmp.Or(f.Fix, "See the full report.")
		if f.Confidence == model.AISuspected { // each of these has its own title, but they share a rule
			title, reason, advice = "AI suspicion: "+f.ID, "An AI read the code and suspects a mistake. It can be wrong.", "Read the message of each result, and check the code yourself."
		}
		if !ok {
			at = len(rules)
			index[id] = at
			rules = append(rules, object{"id": id, "name": Clean(cmp.Or(f.ID, "finding")), "shortDescription": object{"text": plain(short(title))}, "fullDescription": object{"text": plain(short(reason))},
				"help": object{"text": plain(short(advice))}, "defaultConfiguration": object{"level": level},
				"properties": object{"security-severity": score, "tags": []string{"security", "sqrt-class-" + cmp.Or(f.Class, "none")}, "precision": precision(f.Confidence)}})
		}
		why, fix := "Why", "Fix"
		if f.Confidence == model.AISuspected {
			why, fix = "AI's reason", "AI's advice"
		}
		text := fmt.Sprintf("%s\nFound: %s\n%s: %s\n%s: %s", f.Title, f.Evidence, why, f.Why, fix, f.Fix)
		if f.Repeat != "" {
			text += "\nRepeat: " + f.Repeat
		}
		where := object{"artifactLocation": object{"uri": uri(f.Location.File)}}
		if f.Location.Line > 0 {
			where["region"] = object{"startLine": f.Location.Line}
		}
		// A stable name lets GitHub recognise a finding after lines have moved.
		key := strings.Join([]string{f.ID, f.Location.File, f.Title, steady(f.Evidence)}, "\x00")
		seen[key]++
		sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d", key, seen[key]))
		results = append(results, object{"ruleId": id, "ruleIndex": at, "level": level, "message": object{"text": plain(lines(text))},
			"locations": []object{{"physicalLocation": where}}, "partialFingerprints": object{"sqrt/v1": hex.EncodeToString(sum[:16])},
			"properties": object{"confidence": f.Confidence, "severity": f.Severity, "producer": Clean(f.Producer), "experimental": f.Experimental}})
	}
	notes := []object{}
	for _, c := range r.Coverage {
		if c.Status == model.Completed || c.Detail == "" {
			continue
		}
		level := "note"
		if c.Required {
			level = "warning"
		}
		about := "Not checked: "
		if c.Part == model.Withdrawn {
			about = ""
		}
		if c.Where != "" {
			about += c.Part + ": " + c.Where
		} else {
			about += c.Part
		}
		notes = append(notes, object{"level": level, "message": object{"text": plain(short(about + ": " + c.Detail))}})
	}
	if n := len(r.Findings) - len(results); n > 0 {
		notes = append(notes, object{"level": "warning", "message": object{"text": fmt.Sprintf("%d less important findings are left out of this file", n)}})
	}
	for _, p := range r.Paths {
		text := "Possible attack: " + p.Title
		for i, s := range p.Steps {
			text += fmt.Sprintf(" %d. %s.", i+1, s.Text)
		}
		notes = append(notes, object{"level": "warning", "message": object{"text": plain(short(text))}})
	}
	e := json.NewEncoder(w)
	e.SetIndent("", " ")
	return e.Encode(object{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []object{{
			"tool":        object{"driver": object{"name": "sqrt", "semanticVersion": cmp.Or(r.Tools["sqrt"], "0.0.0"), "informationUri": "https://github.com/nguyentrucdn/sqrt", "rules": rules}},
			"invocations": []object{{"executionSuccessful": !r.Incomplete, "toolExecutionNotifications": notes}},
			"results":     results,
			"properties":  object{"rating": r.Rating, "incomplete": r.Incomplete, "target": Clean(r.Target.Name + " " + r.Target.Version)},
		}},
	})
}

func precision(c model.Confidence) string {
	switch c {
	case model.Confirmed:
		return "very-high"
	case model.Likely:
		return "medium"
	}
	return "low"
}

// plain breaks up [text](address), which this format would show as a link.
func plain(s string) string { return strings.ReplaceAll(s, "](", "] (") }

// lines cleans text but keeps its own line breaks.
func lines(s string) string {
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		parts[i] = short(p)
	}
	return strings.Join(parts, "\n")
}

// steady drops numbers, which are often line numbers.
func steady(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, s)
}

// uri writes a path relative to the scanned folder. A finding about the whole target
// points at its top folder, because the format needs a place.
func uri(file string) string {
	if file == "" {
		return "."
	}
	return (&url.URL{Path: file}).String()
}
