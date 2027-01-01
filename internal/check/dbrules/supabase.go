package dbrules

import (
	"regexp"
	"strings"

	"sqrt/internal/model"
)

const name = `((?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?)`

var (
	createTable  = regexp.MustCompile(`(?is)^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?` + name)
	dropTable    = regexp.MustCompile(`(?is)^drop\s+table\s+(?:if\s+exists\s+)?(.+)`)
	alterTable   = regexp.MustCompile(`(?is)^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?` + name + `\s+(.+)`)
	rename       = regexp.MustCompile(`(?is)^rename\s+to\s+` + name)
	moveSchema   = regexp.MustCompile(`(?is)^set\s+schema\s+` + name)
	rulesOn      = regexp.MustCompile(`(?i)\b(enable|force)\s+row\s+level\s+security`)
	rulesOff     = regexp.MustCompile(`(?i)\bdisable\s+row\s+level\s+security`)
	createPolicy = regexp.MustCompile(`(?is)^create\s+policy\s+("[^"]+"|[\w$]+)\s+on\s+` + name + `(.*)`)
	alterPolicy  = regexp.MustCompile(`(?is)^alter\s+policy\s+("[^"]+"|[\w$]+)\s+on\s+` + name + `(.*)`)
	dropPolicy   = regexp.MustCompile(`(?is)^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|[\w$]+)\s+on\s+` + name)
	restrictive  = regexp.MustCompile(`(?i)\bas\s+restrictive\b`)
	command      = regexp.MustCompile(`(?i)\bfor\s+(all|select|insert|update|delete)\b`)
	roles        = regexp.MustCompile(`(?is)\bto\s+([\w$",\s]+?)(?:\s+using\b|\s+with\s+check\b|$)`)
	using        = regexp.MustCompile(`(?i)\busing\s*\(`)
	withCheck    = regexp.MustCompile(`(?i)\bwith\s+check\s*\(`)
	dollar       = regexp.MustCompile(`\$[A-Za-z_]*\$`)
)

type statement struct {
	text string
	file string
	line int
}

// statements splits SQL. Comments and the bodies of functions are blanked; bodies holds the latter.
func statements(f file) (out []statement, bodies string, ok bool) {
	var b strings.Builder
	t := f.text
	for i := 0; i < len(t); {
		end := 0 // of a part to skip
		keep := false
		switch {
		case strings.HasPrefix(t[i:], "--"):
			if end = strings.IndexByte(t[i:], '\n'); end < 0 {
				end = len(t) - i
			}
		case strings.HasPrefix(t[i:], "/*"):
			if end = strings.Index(t[i+2:], "*/"); end < 0 {
				return out, bodies, false
			}
			end += 4
		case t[i] == '\'' || t[i] == '"':
			if end = strings.IndexByte(t[i+1:], t[i]); end < 0 {
				return out, bodies, false
			}
			end += 2
			keep = t[i] == '"'
		case t[i] == '$':
			m := dollar.FindStringIndex(t[i:])
			if m == nil || m[0] != 0 {
				break
			}
			tag := t[i : i+m[1]]
			n := strings.Index(t[i+len(tag):], tag)
			if n < 0 {
				return out, bodies, false
			}
			end = n + 2*len(tag)
			bodies += t[i : i+end]
		}
		if end == 0 {
			b.WriteByte(t[i])
			i++
			continue
		}
		if keep {
			b.WriteString(strings.ReplaceAll(t[i:i+end], ";", "_"))
		} else {
			b.WriteString(blank(t[i : i+end]))
		}
		i += end
	}
	clean, at := b.String(), 0
	for part := range strings.SplitSeq(clean, ";") {
		lead := len(part) - len(strings.TrimLeft(part, " \t\r\n"))
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, statement{s, f.name, 1 + strings.Count(clean[:at+lead], "\n")})
		}
		at += len(part) + 1
	}
	return out, bodies, true
}

// table returns schema.name in the form the database uses.
func table(s string) string {
	parts := strings.Split(s, ".")
	for i, p := range parts {
		if p = strings.TrimSpace(p); strings.HasPrefix(p, `"`) {
			parts[i] = strings.Trim(p, `"`)
		} else {
			parts[i] = strings.ToLower(p)
		}
	}
	if len(parts) == 1 {
		return "public." + parts[0]
	}
	return strings.Join(parts, ".")
}

// inside returns the text between the bracket that ends at from and its partner.
func inside(s string, from int) string {
	depth := 1
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return s[from:i]
			}
		}
	}
	return s[from:]
}

func clause(re *regexp.Regexp, s string) (string, bool) {
	m := re.FindStringIndex(s)
	if m == nil {
		return "", false
	}
	return strings.ToLower(strings.Trim(strings.Join(strings.Fields(inside(s, m[1])), ""), "()")), true
}

func always(s string) bool { return s == "true" || s == "1=1" }

type policy struct {
	statement
	rest string
}

func (c *scan) supabase(files []file) {
	type state struct {
		at statement
		on bool
	}
	tables := map[string]*state{}
	policies := map[string]policy{}
	var order, rules []string
	inLoop := false
	for _, f := range files {
		all, bodies, ok := statements(f)
		if !ok {
			c.unread(f.name)
		}
		c.read++
		inLoop = inLoop || rulesOn.MatchString(bodies)
		for _, s := range all {
			if m := createTable.FindStringSubmatch(s.text); m != nil {
				n := table(m[1])
				if tables[n] == nil {
					tables[n] = &state{}
					order = append(order, n)
				}
				if tables[n].at.file == "" {
					tables[n].at = s
				}
			} else if m := dropTable.FindStringSubmatch(s.text); m != nil {
				for t := range strings.SplitSeq(m[1], ",") {
					if fs := strings.Fields(t); len(fs) > 0 {
						delete(tables, table(fs[0]))
					}
				}
			} else if m := alterTable.FindStringSubmatch(s.text); m != nil {
				n := table(m[1])
				if r := rename.FindStringSubmatch(m[2]); r != nil && tables[n] != nil {
					schema, _, _ := strings.Cut(n, ".")
					to := schema + "." + strings.TrimPrefix(table(r[1]), "public.")
					tables[to] = tables[n]
					order = append(order, to)
					delete(tables, n)
				} else if moveSchema.MatchString(m[2]) {
					delete(tables, n)
				} else if on := rulesOn.MatchString(m[2]); on || rulesOff.MatchString(m[2]) {
					if tables[n] == nil {
						tables[n] = &state{}
						order = append(order, n)
					}
					tables[n].on = on
					if !on {
						tables[n].at = s
					}
				}
			} else if m := createPolicy.FindStringSubmatch(s.text); m != nil {
				k := table(m[2]) + "/" + m[1]
				policies[k] = policy{s, m[3]}
				rules = append(rules, k)
			} else if m := alterPolicy.FindStringSubmatch(s.text); m != nil {
				k := table(m[2]) + "/" + m[1]
				if old, ok := policies[k]; ok && using.MatchString(m[3]) {
					head := using.Split(old.rest, 2)[0]
					policies[k] = policy{s, head + " " + m[3]}
				}
			} else if m := dropPolicy.FindStringSubmatch(s.text); m != nil {
				delete(policies, table(m[2])+"/"+m[1])
			}
		}
	}
	done := map[string]bool{}
	for _, n := range order {
		t := tables[n]
		if t == nil || done[n] || t.on || !strings.HasPrefix(n, "public.") {
			continue
		}
		done[n] = true
		if inLoop {
			continue // a script switches rules on for tables we cannot name
		}
		c.report("table-without-rules", t.at.file, t.at.line, model.High, "Database table without access rules", "table "+strings.TrimPrefix(n, "public."),
			"Supabase lets browsers query tables in the public schema. Without row level security, anyone with the app's public key may read and change every row.",
			"Enable row level security for this table, then add a rule for each thing people may do.")
	}
	if inLoop {
		c.out.AddCoverage(model.Coverage{Part: part, Status: model.Skipped, Detail: "a script switches table rules on, so tables without rules were not reported"})
	}
	seen := map[string]bool{}
	for _, k := range rules {
		p, ok := policies[k]
		if !ok || seen[k] {
			continue
		}
		seen[k] = true
		c.policy(p)
	}
}

func (c *scan) policy(p policy) {
	if restrictive.MatchString(p.rest) {
		return
	}
	verb := "all"
	if m := command.FindStringSubmatch(p.rest); m != nil {
		verb = strings.ToLower(m[1])
	}
	everyone := true
	if m := roles.FindStringSubmatch(p.rest); m != nil {
		r := strings.ToLower(m[1])
		everyone = strings.Contains(r, "anon") || strings.Contains(r, "public")
		if !everyone && !strings.Contains(r, "authenticated") {
			return // only servers
		}
	}
	rows, hasRows := clause(using, p.rest)
	added, hasAdded := clause(withCheck, p.rest)
	open := hasRows && always(rows)
	if verb == "insert" {
		open = hasAdded && always(added)
	}
	if !open {
		return
	}
	switch {
	case verb == "select" && everyone:
		c.openRead(p.file, p.line, model.Low, p.text)
	case verb == "select":
	case !everyone:
		c.openWrite(p.file, p.line, model.Medium, "any logged-in user", p.text)
	case verb == "insert":
		c.openWrite(p.file, p.line, model.Medium, "everyone", p.text)
	default:
		c.openWrite(p.file, p.line, model.High, "everyone", p.text)
	}
}
