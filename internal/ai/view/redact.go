package view

import (
	"path"
	"regexp"
	"strings"
)

const hidden = "[hidden]"

var (
	secretFile = regexp.MustCompile(`(?i)(^|/)(\.env(\.[^/]*)?|\.envrc|\.npmrc|\.pypirc|\.netrc|_netrc|\.pgpass|\.htpasswd|\.git-credentials|\.dockercfg|` +
		`id_(rsa|dsa|ecdsa|ed25519)|credentials(\.(json|ya?ml|ini|xml))?|secrets?\.(json|ya?ml|toml|ini|env)|service-?account[^/]*\.json|\.aws/[^/]+|\.docker/config\.json|` +
		`[^/]+\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|tfvars|tfstate|env|mobileprovision))$`)
	madeUp = regexp.MustCompile(`(?i)(example|sample|template|dist)$`)

	keyBegins = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)
	keyEnds   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY`)

	// Keys with a known shape, and words that look random.
	shapes = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{12,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\b[sr]k[-_][\w-]{16,}|\bxox[a-z]-[\w-]{10,}|` +
		`\bAIza[\w-]{30,}|\bnpm_\w{30,}|\bpypi-[\w-]{30,}|\bSG\.[\w-]{16,}\.[\w-]{16,}|\beyJ[\w-]{8,}\.[\w-]{8,}(\.[\w-]*)?|\bhooks\.slack\.com/services/\S+`)
	random   = regexp.MustCompile(`[A-Za-z0-9+/_=-]{28,}`)
	inURL    = regexp.MustCompile(`(://[^\s:/@"']*:)[^\s/@"']+@`)
	named    = `(?i)([\w.$-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|encryption[_-]?key|signing[_-]?key|credential|salt)[\w-]*["'\]]*\s*(?:=>|:=|[:=]|,)\s*)`
	quoted   = regexp.MustCompile(named + `(?:"[^"]{4,}"|'[^']{4,}'|` + "`[^`]{4,}`)")
	bare     = regexp.MustCompile(named + `([^\s"'$<{#][^\s"'#]{3,})`)
	settings = regexp.MustCompile(`(?i)(\.(ya?ml|toml|ini|cfg|conf|config|properties|env|sh|bash|zsh|json5?|xml|plist|example|sample|template)|(^|/)(dockerfile|makefile|procfile)[^/]*)$`)
	digits   = regexp.MustCompile(`[0-9]`)
	uppers   = regexp.MustCompile(`[A-Z]`)
	lowers   = regexp.MustCompile(`[a-z]`)
)

// holdsSecrets reports whether a file is normally used for keys and passwords.
func holdsSecrets(p string) bool {
	return secretFile.MatchString(p) && !madeUp.MatchString(path.Base(p))
}

// redact hides what may be a secret. Lines are never added or removed, so line
// numbers stay right. known holds lines where the secrets check found something.
func redact(file string, lines []string, known map[int]bool) {
	inKey := false
	config := settings.MatchString(file)
	for i, l := range lines {
		begins := keyBegins.MatchString(l)
		if inKey || begins {
			lines[i] = hidden
			inKey = !keyEnds.MatchString(l) && (inKey || begins)
			continue
		}
		if known[i+1] {
			lines[i] = hidden + " this line holds a secret"
			continue
		}
		if len(l) < 8 {
			continue
		}
		l = shapes.ReplaceAllString(l, hidden)
		l = inURL.ReplaceAllString(l, "${1}"+hidden+"@")
		l = quoted.ReplaceAllString(l, `${1}"`+hidden+`"`)
		if config {
			l = bare.ReplaceAllString(l, "${1}"+hidden)
		}
		lines[i] = random.ReplaceAllStringFunc(l, func(w string) string {
			if digits.MatchString(w) && uppers.MatchString(w) && lowers.MatchString(w) && strings.Count(w, "/") < 3 {
				return hidden
			}
			return w
		})
	}
}
