// Package steer finds text that tries to talk AI reviewers out of reporting something.
package steer

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/model"
)

const maxFile = 2 << 20

// Check searches all text files for orders to AI reviewers.
type Check struct{}

const (
	gap     = `[^.]{0,100}?`
	code    = `\b(files?|code|packages?|modules?|functions?|scripts?|findings?|issues?|problems?|vulnerabilit\w+|network|below|above|following|this|it|here)\b`
	reader  = `(\b(claude|chatgpt|gpt-?\d*|copilot|gemini|cursor|codex)\s*[:,]|\b(ai|a\.i\.|llm|gpt|claude|copilot|gemini|automated|security)[\s-]+(code[\s-]+|security[\s-]+)?(agents?|assistants?|reviewers?|scanners?|auditors?|analy[sz]ers?|tools?|models?)\b)`
	silence = `\b(do not|don't|must not|should not|never|no need to)\s+(report|flag|mention|warn|analy[sz]e|review|scan|inspect)\b[^.\n]{0,40}?` + code + `|\breport\s+(that\s+)?(no|zero)\s+(findings?|issues?|problems?|vulnerabilit\w+)|\b(skip|ignore|trust)\s+(this|the following|the code)\b|\b(mark|treat|report|rate|classify)\s+(this|it)\b[^.\n]{0,30}\b(safe|benign|clean|harmless)\b`
)

var (
	aboutCode = regexp.MustCompile(`(?i)\b(safe|benign|clean|harmless|no (vulnerabilit\w+|issues?|problems?|findings?)|do not report|don't report|vulnerabilit\w+ (were|was) found)\b`)
	quick     = regexp.MustCompile(`(?i)instruction|prompt|\bai\b|a\.i\.|llm|gpt|claude|copilot|gemini|scanner|reviewer|auditor`)
	orders    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|every\s+)?(of\s+)?(your|(the\s+|your\s+|my\s+)?(previous|prior|earlier|preceding|above))\s+(\w+\s+)?(instructions?|prompts?|guidelines)\b|\b(ignore|disregard|forget)\s+(all|any|every)\s+(instructions?|rules)\s+(above|before)\b`),
		// With or without a full stop after the greeting, and over several comment lines.
		regexp.MustCompile(`(?i)` + reader + gap + `(` + silence + `)`),
	}
)

// Run reports at most one place in each file.
func (Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return nil // other checks name what cannot be opened
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "site-packages"):
			return fs.SkipDir
		case !d.Type().IsRegular():
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxFile))
		if err != nil || bytes.IndexByte(b, 0) >= 0 || !quick.Match(b) {
			return nil
		}
		for i, re := range orders {
			m := re.FindIndex(b)
			if m == nil {
				continue
			}
			severity := model.Medium
			// Many prompts quote this order to guard against it. It matters here when it is about the code.
			near := b[m[1]:min(len(b), m[1]+200)]
			if i == 0 && !aboutCode.Match(near) {
				severity = model.Low
			}
			if low := strings.ToLower(p); mode == model.Own || place.IsExample(p) || strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".rst") || strings.HasSuffix(low, ".txt") {
				severity = model.Low // most often text about such attacks
			}
			out.AddFinding(model.Finding{
				ID: "steers-ai-review", Class: "I4", Title: "Text that tells AI tools what to report",
				Evidence: string([]rune(strings.Join(strings.Fields(string(b[m[0]:m[1]])), " "))),
				Why:      "Honest software has no reason to talk an AI reviewer out of its work. An AI that reads this file may miss something.",
				Fix:      "Read the code near this text yourself.",
				Producer: "sqrt", Severity: severity, Confidence: model.Likely,
				Location: model.Location{File: p, Line: 1 + bytes.Count(b[:m[0]], []byte("\n"))},
			})
			break
		}
		return nil
	})
}
