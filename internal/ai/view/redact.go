package view

import (
	"path"
	"regexp"
	"strings"
)

const hidden = "[hidden]"

var (
	secretFile = regexp.MustCompile(`(?i)(^|/)(\.env[^/]*|env\.(prod|production|dev|development|local|staging|test)|\.npmrc|\.pypirc|\.netrc|_netrc|\.pgpass|\.my\.cnf|\.htpasswd|\.git-credentials|\.dockercfg|` +
		`id_(rsa|dsa|ecdsa|ed25519)|credentials(\.(json|ya?ml|ini|xml))?|secrets?\.(json|ya?ml|toml|ini|env)|service-?account[^/]*\.json|\.aws/[^/]+|\.docker/config\.json|kubeconfig[^/]*|\.kube/[^/]+|` +
		`[^/]+\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|tfvars(\.json)?|tfstate(\.[^/]*)?|env|mobileprovision))$`)
	madeUp = regexp.MustCompile(`(?i)(example|sample|template|dist)$|\.d\.ts$`)

	// A key with its first and last line, as far as it is on this line.
	keyBegins = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?(?:-----)?[A-Za-z0-9+/=\\]*`)
	keyEnds   = regexp.MustCompile(`^.*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?(?:-----)?`)
	keyLine   = regexp.MustCompile(`^[\s"'` + "`" + `+,;*#/>|-]*(?:[A-Za-z0-9+/=]{1,128}|(?:Proc-Type|DEK-Info|Comment|Version): .*)?(?:\\[nr])*[\s"'` + "`" + `+,;\\]*$`)

	// Keys with a known shape, and words that look random.
	shapes = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{12,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\b[sr]k[-_][\w-]{16,}|\bxox[a-z]-[\w-]{10,}|` +
		`\bAIza[\w-]{30,}|\bnpm_\w{30,}|\bpypi-[\w-]{30,}|\bSG\.[\w-]{16,}\.[\w-]{16,}|\beyJ[\w-]{8,}\.[\w-]{8,}(\.[\w-]*)?|\bhooks\.slack\.com/services/\S+|\b(0x)?[0-9a-fA-F]{64}\b`)
	random  = regexp.MustCompile(`[A-Za-z0-9+/_=-]{28,}`)
	inURL   = regexp.MustCompile(`(://[^\s:/@"']*:)([^\s"'<>]+)@`)
	aPort   = regexp.MustCompile(`^\d{1,5}(/|$)`)
	header  = regexp.MustCompile(`(?i)\b(basic|bearer)(\s+)([A-Za-z0-9+/=_.-]{8,})`)
	sqlWord = regexp.MustCompile(`(?i)\b(password|identified\s+(?:by|with\s+\S+\s+by))(\s+)(?:'[^']*'|"[^"]*")`)
	element = regexp.MustCompile(`(?i)(<[\w:.-]*(?:` + secretWords + `)[\w:.-]*(?:\s[^<>]*)?>)[^<]+(<)`)

	named  = `(?i)([\w.$-]*(?:` + secretWords + `)[\w-]*["'\]]*\s*(?::?\s*\??(?:string|str|String|const char\s*\*?|Optional\[str\])\s*=|=>|:=|!==?|===?|[:=]|,|\(|\|\||\?\?|\bor\b|\)\s*\{|\)\s*\|\||\)\s*\?\?|\)\s*or\b)\s*[\[({]?\s*)`
	quoted = regexp.MustCompile(named + `((?:[rbf]|@)?(?:"(?:[^"\\]|\\.){4,}"|'(?:[^'\\]|\\.){4,}'|` + "`[^`]{4,}`))")
	bare   = regexp.MustCompile(named + `([^\s"'$<{#(\[][^\s"'#]{3,})`)
	// password=... inside a text, such as a connection string or a web address.
	inText = regexp.MustCompile(`(?i)([\s;&?"'` + "`" + `](?:` + secretWords + `|sig|signature)\s?=\s?)([^\s;&"'` + "`" + `<>{}$%]{3,})`)
	// The value starts on this line or the next.
	opens    = regexp.MustCompile(named + `(?:[rbf]?("""|''')|([|>][+-]?\d?)\s*$|[(\\]?\s*$)`)
	onlyText = regexp.MustCompile(`^\s*[rbf]?(?:"[^"]*"|'[^']*'|` + "`[^`]*`" + `)[\s,;)\\]*$`)
	onlyWord = regexp.MustCompile(`^\s*[^\s:#={}()\[\]]+\s*$`)

	settings = regexp.MustCompile(`(?i)(\.(ya?ml|toml|ini|cfg|cnf|conf|config|properties|env|sh|bash|zsh|json5?|xml|plist|example|sample|template)|(^|/)(dockerfile|makefile|procfile)[^/]*)$`)
	digits   = regexp.MustCompile(`[0-9]`)
	uppers   = regexp.MustCompile(`[A-Z]`)
	lowers   = regexp.MustCompile(`[a-z]`)
	inList   = regexp.MustCompile(`(?i)(?:` + secretWords + `)s?\w*["']?\s*(?::\s*\[\]string\s*)?(?:=|:|=>)\s*[\[({]`)
	anyText  = regexp.MustCompile(`"[^"]{6,}"|'[^']{6,}'`)
	remark   = regexp.MustCompile(`^\s*(#|//|\*|--)`)
	// A call with something inside its brackets, or a path of names: nobody types that as a password.
	program = regexp.MustCompile(`\b(require|import|eval|exec|spawn|fetch|system|Function|atob|open|post|get|request)\s*\(|\.\w+\([^)]*\)`)
	calls   = regexp.MustCompile(`\w\(.*\)|;\s*\w`)
)

const (
	secretWords = `password|passwd|passphrase|pwd|\bpass|_pass|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|account[_-]?key|encryption[_-]?key|signing[_-]?key|credential|salt`
	maxKey      = 120 // lines in one key
)

// holdsSecrets reports whether a file is normally used for keys and passwords.
func holdsSecrets(p string) bool {
	return secretFile.MatchString(p) && !madeUp.MatchString(path.Base(p))
}

// redact hides what may be a secret. Lines are never added or removed, so line
// numbers stay right. known holds lines where the secrets check found something.
// A target can use this to hide its code from an AI, so as little as possible is
// hidden, and the number of changed lines is returned to be reported.
func redact(file string, lines []string, known map[int]bool) (changed int) {
	config := settings.MatchString(file)
	inKey := 0         // lines left of a key
	until := ""        // the end of a text over several lines
	deeper := -1       // indentation of a YAML key whose value follows
	expecting := false // the value may be on this line
	for i, full := range lines {
		l := full
		switch {
		case known[i+1]:
			l = hidden + " this line holds a secret"
		case inKey > 0 && keyEnds.MatchString(l):
			l, inKey = keyEnds.ReplaceAllString(l, hidden), 0
		case inKey > 0 && keyLine.MatchString(l):
			if inKey--; strings.TrimSpace(l) != "" {
				l = hidden
			}
		case until != "":
			if before, after, ok := strings.Cut(l, until); ok {
				l, until = hide(before)+until+after, ""
			} else {
				l = hide(l)
			}
		case deeper >= 0 && (strings.TrimSpace(l) == "" || len(l)-len(strings.TrimLeft(l, " ")) > deeper):
			l = hide(l)
		default:
			inKey, deeper = 0, -1
			if expecting && (onlyText.MatchString(l) || config && onlyWord.MatchString(l)) {
				l = hidden
			} else if len(l) >= 6 {
				l = redactLine(l, config)
			}
			if at := keyBegins.FindStringIndex(l); at != nil {
				rest := l[at[1]:]
				if keyEnds.MatchString(rest) {
					rest = keyEnds.ReplaceAllString(rest, "")
				} else {
					inKey = maxKey
				}
				l = l[:at[0]] + hidden + rest
			}
			expecting = false
			if m := opens.FindStringSubmatch(full); m != nil && !remark.MatchString(full) {
				switch {
				case m[2] != "":
					if at := strings.LastIndex(full, m[2]); strings.Count(full, m[2]) == 1 {
						until, l = m[2], full[:at]+m[2]+hide(full[at+3:])
					}
				case m[3] != "" && config:
					deeper = len(full) - len(strings.TrimLeft(full, " "))
				default:
					expecting = true
				}
			}
		}
		if l != full {
			changed++
			lines[i] = l
		}
	}
	return changed
}

// hide replaces a whole piece of text, unless it reads like code.
func hide(s string) string {
	if strings.TrimSpace(s) == "" || calls.MatchString(s) {
		return s
	}
	return hidden
}

func redactLine(l string, config bool) string {
	l = shapes.ReplaceAllString(l, hidden)
	l = inURL.ReplaceAllStringFunc(l, func(s string) string {
		m := inURL.FindStringSubmatch(s)
		if aPort.MatchString(m[2]) {
			return s
		}
		return m[1] + hidden + "@"
	})
	l = header.ReplaceAllStringFunc(l, func(s string) string {
		m := header.FindStringSubmatch(s)
		if !digits.MatchString(m[3]) && !strings.Contains(m[3], "=") {
			return s
		}
		return m[1] + m[2] + hidden
	})
	l = sqlWord.ReplaceAllString(l, "${1}${2}'"+hidden+"'")
	l = element.ReplaceAllString(l, "${1}"+hidden+"${2}")
	l = quoted.ReplaceAllStringFunc(l, func(s string) string {
		m := quoted.FindStringSubmatch(s)
		if program.MatchString(m[2]) {
			return s // code, not a password
		}
		return m[1] + `"` + hidden + `"`
	})
	if inList.MatchString(l) {
		l = anyText.ReplaceAllString(l, `"`+hidden+`"`)
	}
	if strings.ContainsAny(l, "\"'`") {
		var b strings.Builder
		last := 0
		for _, m := range inText.FindAllStringSubmatchIndex(l, -1) {
			before := l[:m[2]+1]
			if (strings.Count(before, `"`)+strings.Count(before, "'")+strings.Count(before, "`"))%2 == 0 {
				continue // not inside a text
			}
			b.WriteString(l[last:m[3]])
			b.WriteString(hidden)
			last = m[1]
		}
		l = b.String() + l[last:]
	}
	if config {
		l = bare.ReplaceAllString(l, "${1}"+hidden)
	}
	return random.ReplaceAllStringFunc(l, func(w string) string {
		if digits.MatchString(w) && uppers.MatchString(w) && lowers.MatchString(w) && strings.Count(w, "/") < 3 {
			return hidden
		}
		return w
	})
}
