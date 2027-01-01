package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/ai/provider"
	"sqrt/internal/check/suspect"
	"sqrt/internal/model"
)

func schema(props string, names ...string) json.RawMessage {
	req, _ := json.Marshal(names)
	return json.RawMessage(`{"type":"object","properties":{` + props + `},"required":` + string(req) + `,"additionalProperties":false}`)
}

// reading lets the model look at files and nothing else.
func reading() []provider.Tool {
	return []provider.Tool{
		{Name: "list_files", Description: "List files in a folder. Large folders are summarised, so list a subfolder to see more.",
			Schema: schema(`"folder":{"type":"string","description":"Empty for the top folder"},"pattern":{"type":"string","description":"A file name pattern such as *.java, or empty for all"}`, "folder", "pattern")},
		{Name: "read_file", Description: "Read numbered lines of a file, at most 400 at a time.",
			Schema: schema(`"path":{"type":"string"},"start":{"type":"integer","description":"First line, from 1"},"count":{"type":"integer","description":"Number of lines"},"from":{"type":"integer","description":"For a very long line: the character to start at. Otherwise 0"}`, "path", "start", "count", "from")},
		{Name: "search", Description: "Find lines that match a regular expression (RE2). Shows file, line number and text.",
			Schema: schema(`"pattern":{"type":"string"},"files":{"type":"string","description":"A file name pattern such as *.go, a folder, or empty for all"}`, "pattern", "files")},
	}
}

func tools(classes []string) []provider.Tool {
	ids, _ := json.Marshal(classes)
	return append(reading(),
		provider.Tool{Name: "report_finding", Description: "Propose one problem. It is checked against the file, and you are told if it is not accepted.",
			Schema: schema(`"class":{"type":"string","enum":`+string(ids)+`},"severity":{"type":"string","enum":["low","medium","high"]},`+
				`"title":{"type":"string","description":"Under 80 characters, in plain words"},"file":{"type":"string"},"line":{"type":"integer"},`+
				`"quote":{"type":"string","description":"The code at that line, copied exactly, 1 to 12 lines"},`+
				`"why":{"type":"string","description":"What an attacker can do and how, in one or two plain sentences"},`+
				`"not_a_problem_if":{"type":"string","description":"The fact that would show you are wrong"},`+
				`"fix":{"type":"string","description":"What to change, in words. No links and no commands"}`,
				"class", "severity", "title", "file", "line", "quote", "why", "not_a_problem_if", "fix")})
}

// run carries out one call. An error goes back to the model as text.
func (t *talk) run(ctx context.Context, c provider.Call) (string, error) {
	var in struct {
		Folder, Pattern, Path, Files, File, Class, Severity, Title, Quote, Why, Fix string

		Start, Count, From, Line int
		Unless                   string `json:"not_a_problem_if"`
	}
	if err := json.Unmarshal(c.Input, &in); err != nil {
		return "", errors.New("the input is not valid JSON of the right shape")
	}
	switch c.Name {
	case "list_files":
		return t.reader.List(in.Folder, in.Pattern), nil
	case "read_file":
		return t.reader.Read(in.Path, in.Start, in.Count, in.From)
	case "search":
		return t.reader.Search(ctx, in.Pattern, in.Files)
	case "report_finding":
		if t.more != nil {
			break
		}
		return t.propose(model.Finding{
			ID: "ai-" + t.book.Name, Class: in.Class, Title: in.Title, Why: in.Why, Fix: in.Fix, Severity: model.Level(strings.ToUpper(in.Severity)),
			Location: model.Location{File: in.File, Line: in.Line},
		}, in.Quote, in.Unless)
	}
	if t.more != nil {
		return t.more(c)
	}
	return "", fmt.Errorf("there is no tool %q", c.Name)
}

var (
	links = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.)\S+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|sh|xyz|ru|cn|co|me|info|cloud|site|online|top|ai|zip|link|pro|biz|tech|store)\b(?:[/:]\S*)?`)
	// Advice comes from a model that read hostile text, so it may not name things to run.
	commands = regexp.MustCompile(`(?i)\b(curl|wget|iwr|iex|invoke-webrequest|invoke-expression|npx|bunx|uvx|sudo|chmod|powershell|osascript|xattr)\s+[^\s]+|\b(python3?|node|perl|ruby|php|bash|sh|zsh|deno)\s+-\S+|\b(git\s+clone|docker\s+(run|pull)|rm\s+-\w+)\b(\s+\S+)?|\b(npm|pnpm|yarn|bun|pip3?|pipx|uv|brew|gem|cargo|go|apt(-get)?)\s+(-\S+\s+)*(i|install|add|get|run|exec|dlx|x)\b|\|\s*(ba|z)?sh\b`)
)

const maxFindings = 25 // in one conversation

// advice makes text by the model safe to show: a reader might do what it says.
func advice(s string, max int) string {
	return plain(commands.ReplaceAllString(links.ReplaceAllString(s, "(link removed)"), "(command removed)"), max)
}

// plain fits text on one line.
func plain(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max-1])) + "…"
	}
	return s
}

// propose checks a finding with fixed rules. Passing shows that the quote is real,
// not that the conclusion is right.
func (t *talk) propose(f model.Finding, quote, unless string) (string, error) {
	reason := "incomplete"
	err := func() error {
		switch {
		case len(t.found) >= maxFindings:
			return fmt.Errorf("you have reported %d problems, which is the limit", maxFindings)
		case !slices.Contains(t.book.Classes, f.Class):
			return fmt.Errorf("class must be one of %s", strings.Join(t.book.Classes, ", "))
		case f.Severity != model.Low && f.Severity != model.Medium && f.Severity != model.High:
			return errors.New("severity must be low, medium or high")
		case strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Why) == "" || strings.TrimSpace(f.Fix) == "" || strings.TrimSpace(unless) == "":
			return errors.New("fill in title, why, not_a_problem_if and fix")
		case commands.MatchString(f.Fix) || commands.MatchString(f.Title) || len(suspect.In(f.Fix)) > 0:
			reason = "gave commands to run"
			return errors.New("describe the fix in words, without commands")
		}
		reason = "quoted something that is not there"
		line, text, err := t.reader.Quote(f.Location.File, f.Location.Line, quote)
		if err != nil {
			return err
		}
		f.Location = model.Location{File: t.reader.Name(f.Location.File), Line: line}
		f.Evidence = plain(text, 200)
		return nil
	}()
	if err != nil {
		t.rejected[reason]++
		return "", fmt.Errorf("not accepted: %w", err)
	}
	f.Title = advice(f.Title, 100)
	f.Why = advice(f.Why, 500) + " Not a problem if: " + advice(unless, 250)
	f.Fix = advice(f.Fix, 400)
	f.Producer = "ai:" + t.book.Name
	if t.book.Pack != "" {
		f.Producer += " from " + t.book.Pack
	}
	if !t.claim(f) {
		return "this line is already reported, so it was not added again", nil
	}
	t.found = append(t.found, f)
	return "accepted", nil
}
