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
}

type kind struct {
	Sign
	patterns []*regexp.Regexp
}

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
	)},
	{Sign{ID: "hidden-code", Class: "E2", Title: "runs disguised code", Why: "Code is usually disguised to stop people and scanners from reading it."}, all(
		`\bbase64\s+(-d|-D|--decode)\b[^\n|]*\|\s*`+shell,
		`(?i)\b(powershell|pwsh)\b[^\n]*\s-e(nc|ncodedcommand)?\s`,
		`(^|[^.\w])eval\(\s*[^;\n]{0,200}(\batob\(|["']base64["']|["']hex["'])`,
		`\bFunction\([^;\n]{0,200}(\batob\(|["']base64["']|["']hex["'])`,
		`(^|[^.\w])(exec|eval)\(\s*[^;\n]{0,200}\b(b64decode|b85decode|decompress|fromhex|marshal\.loads)\b`,
		`(?s)(\b_0x[0-9a-f]{4,}\b.*?){10}`,
	)},
	{Sign{ID: "reads-keys", Class: "L1", Title: "reads keys, wallets or saved passwords", Why: "Someone could use these to take over your accounts."}, all(
		`\.ssh/(id_|identity)|\bid_(rsa|ed25519|ecdsa|dsa)\b`,
		`\.aws(/|["']\s*,\s*["'])credentials\b`,
		`\.(docker/config\.json|kube/config|git-credentials|netrc|gnupg)\b|application_default_credentials`,
		`\bwallet\.dat\b|exodus\.wallet|Local Extension Settings|\bLogin Data\b|\bkey[34]\.db\b`,
		`JSON\.stringify\(\s*process\.env\s*[,)]`,
		`\bdict\(\s*os\.environ\s*\)|json\.dumps\(\s*(dict\()?os\.environ`,
	)},
}

// In returns at most one sign of each kind, with the line where it first appears.
func In(text string) []Sign {
	var out []Sign
	for _, k := range kinds {
		first := -1
		for _, p := range k.patterns {
			if m := p.FindStringIndex(text); m != nil && (first < 0 || m[0] < first) {
				first = m[0]
			}
		}
		if first >= 0 {
			s := k.Sign
			s.Line = 1 + strings.Count(text[:first], "\n")
			if text[first] == '\n' {
				s.Line++ // the pattern began at the end of the line before
			}
			out = append(out, s)
		}
	}
	return out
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

var longWord = regexp.MustCompile(`[A-Za-z0-9+/_=-]{20,}`)

// Short makes a command fit on one line and hides words that could be keys.
func Short(s string) string {
	s = longWord.ReplaceAllStringFunc(s, func(w string) string {
		if strings.ContainsAny(w, "0123456789") && !strings.Contains(w, "/") {
			return "…"
		}
		return w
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
