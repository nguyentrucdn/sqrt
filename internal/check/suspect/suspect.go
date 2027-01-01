// Package suspect recognises signs of harm in commands and scripts.
package suspect

import (
	"regexp"
	"strings"
	"unicode"
)

// Sign is one thing that harmful code often does and ordinary code rarely does.
type Sign struct {
	ID, Class, Title, Why string
	Line                  int
	Weak                  bool // names a key file, but nothing on that line reads or sends it
}

type kind struct {
	Sign
	patterns []*regexp.Regexp
	near     []pair
}

// pair matches when second appears shortly after first, on the same statement.
type pair struct{ first, second *regexp.Regexp }

const nearby = 200

func all(patterns ...string) (out []*regexp.Regexp) {
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

const shell = `(sudo\s+(-\w+\s+)*)?(/\S*/)?((ba|z|da|k)?sh|node|bun|deno|python[0-9.]*|perl|ruby)\b`

var kinds = []kind{
	{Sign{ID: "download-and-run", Class: "E2", Title: "downloads something and runs it", Why: "Whoever controls that address decides what runs on your computer, and can change it at any time."}, all(
		`\b(curl|wget)\b[^\n|]*\|\s*`+shell,
		shell+`\s+(-\w+\s+)*["']?(\$\(|<\(|`+"`"+`)\s*(curl|wget)\b`,
		`\b(curl|wget)\b[^\n]*(&&|;)\s*chmod\s+(\+x|[0-7]*[1357][0-7]*)\b`,
		`(?i)\b(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]*(\|\s*(iex|Invoke-Expression)\b)`,
		`(?i)\b(iex|Invoke-Expression)\b[^\n]*\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b`,
	), nil},
	{Sign{ID: "hidden-code", Class: "E2", Title: "runs disguised code", Why: "Code is usually disguised to stop people and scanners from reading it."}, all(
		`\bbase64\s+(-d|-D|--decode)\b[^\n|]*\|\s*`+shell,
		`(?i)\b(powershell|pwsh)\b[^\n]*\s-e(nc|ncodedcommand)?\s`,
	), []pair{
		{regexp.MustCompile(`(^|[^.\w])eval\(|\bFunction\(`), regexp.MustCompile(`\batob\(|["']base64["']|["']hex["']`)},
		{regexp.MustCompile(`(^|[^.\w])(exec|eval)\(`), regexp.MustCompile(`\b(b64decode|b85decode|decompress|fromhex|marshal\.loads)\b`)},
	}},
	{Sign{ID: "reads-keys", Class: "L1", Title: "reads keys, wallets or saved passwords", Why: "Someone could use these to take over your accounts."}, all(
		`\.ssh/(id_|identity)|\bid_(rsa|ed25519|ecdsa|dsa)\b`,
		`\.aws(/|["']\s*,\s*["'])credentials\b`,
		`\.(docker/config\.json|kube/config|git-credentials|netrc|gnupg)\b|application_default_credentials`,
		`\bwallet\.dat\b|exodus\.wallet|Local Extension Settings|\bLogin Data\b|\bkey[34]\.db\b`,
		`JSON\.stringify\(\s*process\.env\s*[,)]`,
		// A plain copy of the environment is how Python code starts other programs.
		`(?i)(data|json|body|content|payload|files|params|post|put|send\w*|dumps|str|repr|encode\w*)\b[^\n]{0,60}\bdict\(\s*os\.environ\s*\)|json\.dumps\(\s*(dict\()?os\.environ`,
	), nil},
}

var (
	mangled = regexp.MustCompile(`\b_0x[0-9a-f]{4,}\b`)
	verb    = regexp.MustCompile(`(?i)\b(read|open|cat|cp|scp|tar|zip|curl|wget|load|copy|upload|post|fetch|send|stringify|dumps|dict|type|get-content)`)
)

// In returns at most one sign of each kind, with the line where it first appears.
func In(text string) []Sign {
	var out []Sign
	for _, k := range kinds {
		first := -1
		found := func(at int) {
			if first < 0 || at < first {
				first = at
			}
		}
		for _, p := range k.patterns {
			if m := p.FindStringIndex(text); m != nil {
				found(m[0])
			}
		}
		for _, p := range k.near {
			if at := p.find(text); at >= 0 {
				found(at)
			}
		}
		if k.ID == "hidden-code" {
			if m := mangled.FindAllStringIndex(text, 10); len(m) == 10 {
				found(m[0][0])
			}
		}
		if first < 0 {
			continue
		}
		s := k.Sign
		if text[first] == '\n' {
			first++ // the pattern began at the end of the line before
		}
		s.Line = 1 + strings.Count(text[:first], "\n")
		if k.ID == "reads-keys" {
			line, _, _ := strings.Cut(text[strings.LastIndexByte(text[:first], '\n')+1:], "\n")
			s.Weak = !verb.MatchString(line)
		}
		out = append(out, s)
	}
	return out
}

// find reads the text once for each half, so its time does not depend on how often they occur.
func (p pair) find(text string) int {
	seconds := p.second.FindAllStringIndex(text, -1)
	if len(seconds) == 0 {
		return -1
	}
	next := 0
	for _, m := range p.first.FindAllStringIndex(text, -1) {
		for next < len(seconds) && seconds[next][0] < m[1] {
			next++
		}
		if next == len(seconds) {
			break
		}
		if at := seconds[next][0]; at-m[1] <= nearby && !strings.ContainsAny(text[m[1]:at], ";\n") {
			return m[0]
		}
	}
	return -1
}

const longLine = 3000

// Unreadable returns the first line that is too long for a person to read, or 0.
func Unreadable(text string) int {
	for i, l := range strings.Split(text, "\n") {
		if len(l) > longLine {
			return i + 1
		}
	}
	return 0
}

var (
	longWord   = regexp.MustCompile(`[A-Za-z0-9+/_=-]{20,}`)
	password   = regexp.MustCompile(`[^\s:/@"']+:[^\s/@"']+@`)
	secretFlag = regexp.MustCompile(`(?i)((?:^|[\s"'])-{0,2}[\w-]*(?:token|secret|passwd|password|api-?_?key|access-?_?key|auth|credential)[\w-]*["']?(?:\s*[=:]\s*|\s+))("[^"]*"|'[^']*'|[^\s;&|]+)`)
	upper      = regexp.MustCompile(`[A-Z]`)
	lower      = regexp.MustCompile(`[a-z]`)
	digit      = regexp.MustCompile(`[0-9]`)
)

// Short makes a command fit on one line and hides words that could be keys.
func Short(s string) string {
	s = password.ReplaceAllString(s, "…@")
	s = secretFlag.ReplaceAllString(s, "$1…")
	s = longWord.ReplaceAllStringFunc(s, func(w string) string {
		if strings.Contains(w, "/") && !(upper.MatchString(w) && lower.MatchString(w) && digit.MatchString(w)) {
			return w // most likely a path
		}
		return "…"
	})
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > 120 {
		r = append(r[:120], '…')
	}
	return string(r)
}

// Invisible returns the first line with characters that hide text from people, or 0.
// Ordinary uses, such as joined emoji, flags and a byte order mark, do not count.
func Invisible(s string) int {
	line, run, flag := 1, 0, false
	for _, r := range s {
		hidden := false
		switch {
		case r == '\n':
			line++
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return line // these show text in a different order from the one a program reads
		case r == 0x1F3F4:
			flag = true
			run = 0
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			hidden = !flag
			if flag {
				continue
			}
		case r >= 0xE0100 && r <= 0xE01EF, r >= 0x200B && r <= 0x200F, r >= 0x2060 && r <= 0x2064:
			hidden = true
		}
		flag = false
		if !hidden || unicode.IsSpace(r) {
			run = 0
		} else if run++; run == 4 {
			return line
		}
	}
	return 0
}
