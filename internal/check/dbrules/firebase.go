package dbrules

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sqrt/internal/model"
)

var (
	comment  = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(^|[^:"'])//.*$)`)
	allow    = regexp.MustCompile(`\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+?))?\s*;`)
	allData  = regexp.MustCompile(`^match\s+/\{\w+=\*\*\}`)
	matching = regexp.MustCompile(`\bmatch\s+/[^\s{]*(?:\{[^}]*\}[^\s{]*)*`)
	untilDay = regexp.MustCompile(`^request\.time\s*<\s*timestamp\.date\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)$`)
	untilMS  = regexp.MustCompile(`^(?:now\s*<\s*(\d{1,15})|request\.time\s*<\s*timestamp\.value\(\s*(\d{1,15})\s*\))$`)
	anyLogin = regexp.MustCompile(`^(request\.)?auth(\.uid)?\s*!==?\s*null$`)
	changes  = regexp.MustCompile(`\b(write|create|update|delete)\b`)
	entry    = regexp.MustCompile(`"\.(read|write)"\s*:\s*("(?:[^"\\]|\\.)*"|true|false)`)
)

// bare removes spaces and brackets around a condition.
func bare(s string) string {
	for s = strings.TrimSpace(s); strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && inside(s, 1) == s[1:len(s)-1]; {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// stillOpen reports whether a condition lets everyone in until a day that has not come yet.
// After that day, the rule lets nobody in.
func stillOpen(s string) bool {
	if m := untilMS.FindStringSubmatch(s); m != nil {
		ms, _ := strconv.ParseInt(m[1]+m[2], 10, 64)
		return time.Now().UnixMilli() < ms
	}
	m := untilDay.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	y, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	d, _ := strconv.Atoi(m[3])
	return time.Now().Before(time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC))
}

func (c *scan) firebase(f file) {
	c.read++
	text := comment.ReplaceAllStringFunc(f.text, blank)
	blocks := matching.FindAllStringIndex(text, -1)
	lineAt, next, everything := lineCounter(text), 0, false
	for _, m := range allow.FindAllStringSubmatchIndex(text, -1) {
		verbs, condition := text[m[2]:m[3]], "true"
		if m[4] >= 0 {
			condition = bare(text[m[4]:m[5]])
		}
		for ; next < len(blocks) && blocks[next][0] < m[0]; next++ { // the nearest block before this rule
			everything = allData.MatchString(text[blocks[next][0]:blocks[next][1]])
		}
		line, found, write := lineAt(m[0]), text[m[0]:m[1]], changes.MatchString(verbs)
		open := condition == "true" || stillOpen(condition)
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
	lineAt := lineCounter(text)
	for _, m := range entry.FindAllStringSubmatchIndex(text, -1) {
		kind, value := text[m[2]:m[3]], bare(strings.Trim(text[m[4]:m[5]], `"`))
		line, found := lineAt(m[0]), text[m[0]:m[1]]
		// Rules at the top apply to all data below.
		_, top := v.Rules["."+kind]
		if top && kind == "write" && anyLogin.MatchString(value) {
			c.openWrite(f.name, line, model.Medium, "any logged-in user", found)
			continue
		}
		if value != "true" && !stillOpen(value) {
			continue
		}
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
