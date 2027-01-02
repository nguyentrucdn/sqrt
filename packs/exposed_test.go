package packs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	exposedKey   = regexp.MustCompile(`^( *)(- )?([a-z-]+):(?: (.+))?$`)
	exposedItem  = regexp.MustCompile(`^ *- (.+)$`)
	exposedPath  = regexp.MustCompile(`^(["'])\{\{BaseURL\}\}(/[A-Za-z0-9._~/-]+)(["'])$`)
	exposedValue = map[string]*regexp.Regexp{
		"method":              regexp.MustCompile(`^(GET|HEAD)$`),
		"path":                regexp.MustCompile(`^$`),
		"matchers":            regexp.MustCompile(`^$`),
		"words":               regexp.MustCompile(`^$`),
		"regex":               regexp.MustCompile(`^$`),
		"status":              regexp.MustCompile(`^$`),
		"matchers-condition":  regexp.MustCompile(`^(and|or)$`),
		"condition":           regexp.MustCompile(`^(and|or)$`),
		"stop-at-first-match": regexp.MustCompile(`^true$`),
		"negative":            regexp.MustCompile(`^true$`),
		"type":                regexp.MustCompile(`^(word|regex|status)$`),
		"part":                regexp.MustCompile(`^(body|header|content_type|response)$`),
		"name":                regexp.MustCompile(`^[a-z]+$`),
	}
)

// harmless accepts a small part of the format of Nuclei and nothing else: one plain GET
// or HEAD to {{BaseURL}}. What it does not know, it rejects.
func harmless(id, text string) error {
	info, rest, ok := strings.Cut(text, "\nhttp:\n")
	if !ok || strings.Contains(rest, "\nhttp:") {
		return fmt.Errorf("needs one http section")
	}
	for i, l := range strings.Split(info, "\n") {
		switch {
		case i == 0 && l == "id: "+id, l == "", l == "info:", strings.HasPrefix(l, "  "):
		default:
			return fmt.Errorf("line not allowed: %q", l)
		}
	}
	for _, bad := range []string{"{{", "!include", "\t", "\r"} {
		if strings.Contains(info, bad) {
			return fmt.Errorf("%q in the description", bad)
		}
	}
	requests, paths, list := 0, 0, ""
	for l := range strings.SplitSeq(rest, "\n") {
		if l == "" || regexp.MustCompile(`^# digest: [0-9a-f]+:[0-9a-f]+$`).MatchString(l) {
			continue
		}
		if !strings.HasPrefix(l, "  ") || strings.Contains(l, "!include") {
			return fmt.Errorf("line not allowed: %q", l)
		}
		if m := exposedKey.FindStringSubmatch(l); m != nil {
			allowed := exposedValue[m[3]]
			if allowed == nil || !allowed.MatchString(m[4]) {
				return fmt.Errorf("setting not allowed: %q", l)
			}
			if m[3] == "method" {
				requests++
			}
			list = m[3]
			continue
		}
		m := exposedItem.FindStringSubmatch(l)
		if m == nil {
			return fmt.Errorf("line not allowed: %q", l)
		}
		switch list {
		case "path":
			p := exposedPath.FindStringSubmatch(m[1])
			if p == nil || p[1] != p[3] || strings.Contains(p[2], "//") || slices.Contains(strings.Split(p[2], "/"), "..") {
				return fmt.Errorf("address not allowed: %s", m[1])
			}
			paths++
		case "words", "regex":
			if strings.Contains(m[1], "{{") || strings.ContainsAny(m[1][:1], "&*!|>[{@%`#?") {
				return fmt.Errorf("value not allowed: %s", m[1])
			}
		case "status":
			if !regexp.MustCompile(`^[1-5]\d\d$`).MatchString(m[1]) {
				return fmt.Errorf("status not allowed: %s", m[1])
			}
		default:
			return fmt.Errorf("list not allowed: %q", l)
		}
	}
	if requests != 1 || paths == 0 {
		return fmt.Errorf("%d requests and %d paths", requests, paths)
	}
	return nil
}

func TestExposedChecksAreHarmlessAndUnchanged(t *testing.T) {
	b, err := fs.ReadFile(Exposed, "exposed/checks.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Version string
		Checks  []struct{ ID, Class, Severity, Title, Why, Fix, SHA256 string }
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	files, _ := fs.Glob(Exposed, "exposed/nuclei/*")
	if n := len(list.Checks); n < 15 || n > 30 || n != len(files) || list.Version != "v10.5.7" {
		t.Errorf("%d checks, %d files, version %s", n, len(files), list.Version)
	}
	seen := map[string]bool{}
	for _, c := range list.Checks {
		text, err := fs.ReadFile(Exposed, "exposed/nuclei/"+c.ID+".yaml")
		if err != nil {
			t.Error(err)
			continue
		}
		if s := sha256.Sum256(text); hex.EncodeToString(s[:]) != c.SHA256 {
			t.Errorf("%s was changed", c.ID)
		}
		if seen[c.ID] || c.Class != "C1" && c.Class != "C3" || !slices.Contains([]string{"LOW", "MEDIUM", "HIGH"}, c.Severity) || c.Title == "" || c.Why == "" || c.Fix == "" {
			t.Errorf("%s: incomplete or repeated: %+v", c.ID, c)
		}
		seen[c.ID] = true
		if err := harmless(c.ID, string(text)); err != nil {
			t.Errorf("%s: %v", c.ID, err)
		}
	}
	if b, _ := fs.ReadFile(Exposed, "exposed/LICENSE.md"); !strings.Contains(string(b), "ProjectDiscovery") {
		t.Error("the licence is missing")
	}
}

// A match proves that a file is there, not what is in it. HIGH is for files that hold the
// secret itself by their format, and no text may claim more than the match shows.
func TestExposedChecksDoNotOverstate(t *testing.T) {
	b, _ := fs.ReadFile(Exposed, "exposed/checks.json")
	var list struct {
		Checks []struct{ ID, Severity, Title, Why string }
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	high := []string{"auth-json", "credentials-json", "dockercfg-config", "git-credentials-disclosure", "htpasswd-detection",
		"oauth-credentials-json", "postgres-credentials-exposure", "service-account-credentials"}
	careful := regexp.MustCompile(`\b(can|may|normally)\b`)
	secret := regexp.MustCompile(`(?i)passwords?|secrets?|tokens?|keys?|cookies?|sessions?`)
	titles := map[string]string{}
	for _, c := range list.Checks {
		if (c.Severity == "HIGH") != slices.Contains(high, c.ID) {
			t.Errorf("%s is %s", c.ID, c.Severity)
		}
		if secret.MatchString(c.Why) && !careful.MatchString(c.Why) {
			t.Errorf("%s claims a secret as a fact: %s", c.ID, c.Why)
		}
		if other := titles[c.Title]; other != "" {
			t.Errorf("%s and %s have the same title", c.ID, other)
		}
		titles[c.Title] = c.ID
	}
}

func TestHarmlessRejectsEverythingElse(t *testing.T) {
	good := "id: x\n\ninfo:\n  name: X\n\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n\n    matchers:\n      - type: word\n        words:\n          - \"x\"\n"
	if err := harmless("x", good); err != nil {
		t.Fatal(err)
	}
	path := `"{{BaseURL}}/x"`
	change := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("%q is not in the sample", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, text := range map[string]string{
		"post":              change("GET", "POST"),
		"lower case method": change("GET", "get"),
		"raw":               change("  - method: GET\n    path:\n      - "+path, "  - raw:\n      - |\n        GET / HTTP/1.1"),
		"body":              change("    matchers:", "    body: x\n    matchers:"),
		"headers":           change("    matchers:", "    headers:\n      Host: x\n    matchers:"),
		"payloads":          change("    matchers:", "    payloads:\n      a: list.txt\n    matchers:"),
		"redirects":         change("    matchers:", "    redirects: true\n    matchers:"),
		"host redirects":    change("    matchers:", "    host-redirects: true\n    matchers:"),
		"self-contained":    change("info:", "self-contained: true\ninfo:"),
		"flow":              change("info:", "flow: http(1)\ninfo:"),
		"variables":         change("info:", "variables:\n  a: b\ninfo:"),
		"code":              change("http:", "code:\n  - engine: sh\nhttp:"),
		"headless":          change("\nhttp:", "\nheadless:"),
		"javascript":        change("http:", "javascript:\n  - code: x\nhttp:"),
		"dns":               good + "dns:\n  - name: x\n",
		"second http":       good + "\nhttp:\n  - method: GET\n",
		"second request":    good + "  - method: GET\n    path:\n      - " + path + "\n",
		"extractors":        change("    matchers:", "    extractors:\n      - type: regex\n    matchers:"),
		"dsl":               change("type: word", "type: dsl"),
		"callback part":     change("type: word", "type: word\n        part: interactsh_protocol"),
		"callback":          change(path, `"{{BaseURL}}/{{interactsh-url}}"`),
		"other address":     change(path, `"http://example.com/"`),
		"host variable":     change(path, `"http://{{Hostname}}/x"`),
		"joined host":       change(path, `"{{BaseURL}}.example.com/x"`),
		"port":              change(path, `"{{BaseURL}}:81/x"`),
		"user part":         change(path, `"{{BaseURL}}@example.com/x"`),
		"double slash":      change(path, `"{{BaseURL}}//example.com"`),
		"upwards":           change(path, `"{{BaseURL}}/../x"`),
		"query":             change(path, `"{{BaseURL}}/x?a=b"`),
		"encoded":           change(path, `"{{BaseURL}}/%2e"`),
		"environment":       change(path, `"{{BaseURL}}/$HOME"`),
		"helper in a word":  change(`- "x"`, `- "{{md5(1)}}"`),
		"flow style":        change("    matchers:", "    {body: x}\n    matchers:"),
		"quoted key":        change("    matchers:", "    \"body\": x\n    matchers:"),
		"anchor":            change(`- "x"`, `- &a x`),
		"include":           change("  name: X", "  name: X # !include:/etc/passwd"),
		"other id":          change("id: x", "id: y"),
		"second document":   good + "---\n",
		"comment":           good + "# hello\n",
	} {
		if harmless("x", text) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
