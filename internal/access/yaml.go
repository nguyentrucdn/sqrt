package access

import (
	"regexp"
	"strings"
)

// maxNesting stops a file that is made to be slow.
const maxNesting = 60

type yamlLine struct {
	depth int
	text  string
}

var (
	yamlPair = regexp.MustCompile(`^("[^"]*"|'[^']*'|[^\s"'#\[\]{},&*?|>-][^#]*?|-[^\s#][^#]*?)\s*:(?:\s+(.*))?$`)
	yamlNote = regexp.MustCompile(`\s#.*$`)
)

// parseYAML reads the plain part of YAML that API descriptions use: nested names, lists
// and simple values, as map[string]any, []any and string. What it does not know is left
// out. Values in braces are read only if they are simple.
func parseYAML(text string) any {
	var lines []yamlLine
	skip := -1 // the depth of a line that starts a block of text
	for l := range strings.Lines(text) {
		t := strings.TrimSpace(l)
		depth := len(l) - len(strings.TrimLeft(l, " "))
		if t == "" || skip >= 0 && depth > skip {
			continue
		}
		skip = -1
		if strings.HasPrefix(t, "#") || t == "---" {
			continue
		}
		if !strings.ContainsAny(t, `"'`) {
			t = strings.TrimSpace(yamlNote.ReplaceAllString(t, ""))
		}
		if m := yamlPair.FindStringSubmatch(strings.TrimLeft(t, "- ")); m != nil && (strings.HasPrefix(m[2], "|") || strings.HasPrefix(m[2], ">")) {
			skip = depth
		}
		lines = append(lines, yamlLine{depth, t})
	}
	v, _ := yamlBlock(lines, 0)
	return v
}

// yamlBlock reads the lines that stand at least as deep as the first, and returns the rest.
func yamlBlock(lines []yamlLine, nesting int) (any, []yamlLine) {
	if len(lines) == 0 || nesting > maxNesting {
		return nil, nil
	}
	depth := lines[0].depth
	if lines[0].text == "-" || strings.HasPrefix(lines[0].text, "- ") {
		var list []any
		for len(lines) > 0 && lines[0].depth == depth && (lines[0].text == "-" || strings.HasPrefix(lines[0].text, "- ")) {
			rest := strings.TrimLeft(lines[0].text[1:], " ")
			if rest == "" {
				lines = lines[1:]
				if len(lines) > 0 && lines[0].depth > depth {
					var v any
					v, lines = yamlBlock(lines, nesting+1)
					list = append(list, v)
				}
				continue
			}
			// What follows the dash stands deeper, together with the next lines.
			inner := depth + len(lines[0].text) - len(rest)
			if !yamlPair.MatchString(rest) {
				list, lines = append(list, yamlValue(rest)), lines[1:]
				continue
			}
			lines[0] = yamlLine{inner, rest}
			var v any
			v, lines = yamlBlock(lines, nesting+1)
			list = append(list, v)
		}
		return list, yamlAfter(lines, depth)
	}
	out := map[string]any{}
	for len(lines) > 0 && lines[0].depth == depth {
		m := yamlPair.FindStringSubmatch(lines[0].text)
		lines = lines[1:]
		if m == nil {
			lines = yamlAfter(lines, depth)
			continue
		}
		key := strings.Trim(m[1], `"'`)
		if m[2] != "" {
			out[key] = yamlValue(m[2])
			lines = yamlAfter(lines, depth)
			continue
		}
		// A list may stand as deep as its name.
		if len(lines) > 0 && (lines[0].depth > depth || lines[0].depth == depth && strings.HasPrefix(lines[0].text, "-")) {
			out[key], lines = yamlBlock(lines, nesting+1)
		}
	}
	return out, yamlAfter(lines, depth)
}

// yamlAfter drops lines that are deeper than depth, because nothing could read them.
func yamlAfter(lines []yamlLine, depth int) []yamlLine {
	for len(lines) > 0 && lines[0].depth > depth {
		lines = lines[1:]
	}
	return lines
}

func yamlValue(s string) any {
	switch {
	case len(s) > 1 && (s[0] == '"' || s[0] == '\'') && strings.IndexByte(s[1:], s[0]) >= 0:
		return s[1 : 1+strings.IndexByte(s[1:], s[0])]
	case s[0] == '{' || s[0] == '[':
		s = strings.TrimSpace(yamlNote.ReplaceAllString(s, ""))
		inner := strings.Trim(s, "{}[] ")
		if strings.ContainsAny(inner, `{}[]"`) || len(s) < 2 || inner == "" {
			return nil
		}
		if s[0] == '[' {
			var list []any
			for x := range strings.SplitSeq(inner, ",") {
				list = append(list, strings.Trim(x, " '"))
			}
			return list
		}
		out := map[string]any{}
		for x := range strings.SplitSeq(inner, ",") {
			if k, v, ok := strings.Cut(x, ":"); ok {
				out[strings.Trim(k, " '")] = strings.Trim(v, " '")
			}
		}
		return out
	case strings.ContainsRune("&*!|>", rune(s[0])):
		return nil
	}
	return strings.TrimSpace(yamlNote.ReplaceAllString(s, ""))
}
