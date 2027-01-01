package dbrules

import (
	"encoding/json"
	"regexp"
	"strings"

	"sqrt/internal/model"
)

var (
	comment  = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(^|[^:"'])//.*$)`)
	allow    = regexp.MustCompile(`\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+?))?\s*;`)
	allData  = regexp.MustCompile(`^match\s+/\{\w+=\*\*\}`)
	matching = regexp.MustCompile(`\bmatch\s+/[^\s{]*(?:\{[^}]*\}[^\s{]*)*`)
	untilDay = regexp.MustCompile(`^request\.time\s*<\s*timestamp\.(date|value)\([\d,\s]+\)$`)
	anyLogin = regexp.MustCompile(`^(request\.)?auth(\.uid)?\s*!==?\s*null$`)
	changes  = regexp.MustCompile(`\b(write|create|update|delete)\b`)
	entry    = regexp.MustCompile(`"\.(read|write)"\s*:\s*("(?:[^"\\]|\\.)*"|true|false)`)
)

func (c *scan) firebase(f file) {
	c.read++
	text := comment.ReplaceAllStringFunc(f.text, blank)
	blocks := matching.FindAllStringIndex(text, -1)
	for _, m := range allow.FindAllStringSubmatchIndex(text, -1) {
		verbs, condition := text[m[2]:m[3]], "true"
		if m[4] >= 0 {
			condition = strings.TrimSpace(text[m[4]:m[5]])
		}
		everything := false
		for _, b := range blocks { // the nearest block before this rule
			if b[0] > m[0] {
				break
			}
			everything = allData.MatchString(text[b[0]:b[1]])
		}
		line, found, write := lineAt(text, m[0]), text[m[0]:m[1]], changes.MatchString(verbs)
		open := condition == "true" || untilDay.MatchString(condition)
		switch {
		case open && write:
			c.openWrite(f.name, line, model.High, "everyone", found)
		case open && everything:
			c.openRead(f.name, line, model.Medium, found)
		case open:
			c.openRead(f.name, line, model.Low, found)
		case everything && write && anyLogin.MatchString(condition):
			c.openWrite(f.name, line, model.Medium, "any logged-in user", found)
		}
	}
}

func (c *scan) realtime(f file) {
	text := comment.ReplaceAllStringFunc(f.text, blank)
	var v struct{ Rules map[string]json.RawMessage }
	if json.Unmarshal([]byte(text), &v) != nil {
		c.unread(f.name)
		return
	}
	c.read++
	for _, m := range entry.FindAllStringSubmatchIndex(text, -1) {
		kind, value := text[m[2]:m[3]], strings.Trim(text[m[4]:m[5]], `"`)
		if value != "true" {
			continue
		}
		line, found := lineAt(text, m[0]), text[m[0]:m[1]]
		// Rules at the top apply to all data below.
		_, top := v.Rules["."+kind]
		switch {
		case kind == "write":
			c.openWrite(f.name, line, model.High, "everyone", found)
		case top:
			c.openRead(f.name, line, model.Medium, found)
		default:
			c.openRead(f.name, line, model.Low, found)
		}
	}
}
