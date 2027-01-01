package dbrules

import (
	"context"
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
	dollar       = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]{0,60})?\$`)
	copyData     = regexp.MustCompile(`(?i)^copy\b[^;]*\bfrom\s+stdin\b`)
	searchPath   = regexp.MustCompile(`(?i)^set\s+(?:local\s+)?search_path\s*(?:=|to)\s*("[^"]+"|'[^']+'|[\w$]+)`)
	revoke       = regexp.MustCompile(`(?is)^revoke\s+all\b.*?\bon\s+(?:table\s+)?` + name + `\s+from\s+(.+)`)
	grant        = regexp.MustCompile(`(?is)^grant\s+(all|[\w\s,]*\b(?:select|insert|update|delete)\b[\w\s,]*)\s+on\s+(?:table\s+)?` + name + `\s+to\s+(.+)`)
	anyLoginSQL  = regexp.MustCompile(`^\(*(select)?(auth\.role\(\)\)*=\(*'authenticated'(::text)?|auth\.uid\(\)\)*isnotnull|auth\.role\(\)\)*<>'anon'(::text)?)\)*$`)
)

type statement struct {
	text string
	file string
	line int
}

// statements splits SQL. Comments and the bodies of functions are blanked; bodies holds the latter.
// ok is false if the file ends inside a text or comment.
func statements(ctx context.Context, f file) (out []statement, bodies string, ok bool) {
	var b, body strings.Builder
	t := f.text
	ok = true
	begin := 0 // where the current statement starts in b
	for i := 0; i < len(t) && ok; {
		if i%4096 == 0 && ctx.Err() != nil {
			return nil, "", false
		}
		end := 0 // of a part to skip
		keep := false
		switch {
		case strings.HasPrefix(t[i:], "--"):
			if end = strings.IndexByte(t[i:], '\n'); end < 0 {
				end = len(t) - i
			}
		case strings.HasPrefix(t[i:], "/*"):
			if end = strings.Index(t[i+2:], "*/"); end < 0 {
				ok = false
				continue
			}
			end += 4
		case t[i] == '\'' || t[i] == '"':
			// In E'...' a backslash keeps the next character from ending the text.
			escapes := t[i] == '\'' && i > 0 && (t[i-1] == 'E' || t[i-1] == 'e') && (i == 1 || !isWord(t[i-2]))
			if end = quoteEnd(t[i+1:], t[i], escapes); end < 0 {
				ok = false
				continue
			}
			end += 2
			keep = t[i] == '"' || end < 40 // short values matter in rules
		case t[i] == '$' && (i == 0 || !isWord(t[i-1])):
			tag := dollar.FindString(t[i:min(len(t), i+70)])
			if tag == "" {
				break
			}
			n := strings.Index(t[i+len(tag):], tag)
			if n < 0 {
				ok = false
				continue
			}
			end = n + 2*len(tag)
			body.WriteString(t[i : i+end])
		case t[i] == ';':
			// The rows of a COPY follow its statement and end with a line "\\.".
			if s := b.String()[begin:]; len(s) < 5000 && copyData.MatchString(strings.TrimSpace(s)) {
				if end = strings.Index(t[i:], "\n\\."); end < 0 {
					ok = false
					continue
				}
				b.WriteByte(';')
				b.WriteString(blank(t[i+1 : i+end+3]))
				i += end + 3
				begin = b.Len()
				continue
			}
			begin = b.Len() + 1
		}
		if end == 0 {
			b.WriteByte(t[i])
			i++
			continue
		}
		if keep {
			b.WriteString(strings.NewReplacer(";", "_", "(", "_", ")", "_").Replace(t[i : i+end]))
		} else {
			b.WriteString(blank(t[i : i+end]))
		}
		i += end
	}
	line := 1
	for part := range strings.SplitSeq(b.String(), ";") {
		lead := len(part) - len(strings.TrimLeft(part, " \t\r\n"))
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, statement{s, f.name, line + strings.Count(part[:lead], "\n")})
		}
		line += strings.Count(part, "\n")
	}
	return out, body.String(), ok
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// quoteEnd returns where a quoted text ends, or -1.
func quoteEnd(s string, quote byte, escapes bool) int {
	if !escapes {
		return strings.IndexByte(s, quote)
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			return i
		}
	}
	return -1
}

// plainName returns a name in the form the database uses.
func plainName(s string) string {
	if s = strings.TrimSpace(s); strings.HasPrefix(s, `"`) {
		return strings.Trim(s, `"`)
	}
	return strings.ToLower(s)
}

// table returns schema.name.
func table(s, schema string) string {
	parts := strings.Split(s, ".")
	for i, p := range parts {
		parts[i] = plainName(p)
	}
	if len(parts) == 1 {
		return schema + "." + parts[0]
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

// altered applies "alter policy" to a rule: each part that is named replaces the old one.
func altered(old, change string) string {
	pick := func(re *regexp.Regexp, s string) string {
		if at := re.FindStringIndex(s); at != nil {
			return s[at[0]:at[1]] + inside(s, at[1]) + ")"
		}
		return ""
	}
	out := ""
	if m := command.FindString(old); m != "" {
		out = " " + m
	}
	who := roles.FindStringSubmatch(change)
	if who == nil {
		who = roles.FindStringSubmatch(old)
	}
	if who != nil {
		out += " to " + who[1]
	}
	for _, re := range []*regexp.Regexp{using, withCheck} {
		part := pick(re, change)
		if part == "" {
			part = pick(re, old)
		}
		out += " " + part
	}
	return out
}

const maxStatement = 100000

type policy struct {
	statement
	rest string
}

func (c *scan) supabase(ctx context.Context, files []file) {
	type state struct {
		at         statement
		on, closed bool // closed: browsers have no rights at all
	}
	tables := map[string]*state{}
	policies := map[string]policy{}
	var order, rules []string
	inLoop := false
	for _, f := range files {
		all, bodies, ok := statements(ctx, f)
		if ctx.Err() != nil {
			return
		}
		schema := "public"
		if !ok {
			c.unread(f.name)
		}
		c.read++
		inLoop = inLoop || rulesOn.MatchString(bodies)
		for _, s := range all {
			if len(s.text) > maxStatement {
				continue // rows of data
			}
			if m := searchPath.FindStringSubmatch(s.text); m != nil {
				schema = plainName(strings.Trim(m[1], "'"))
			} else if m := revoke.FindStringSubmatch(s.text); m != nil {
				from := strings.ToLower(m[2])
				if t := tables[table(m[1], schema)]; t != nil && strings.Contains(from, "anon") && strings.Contains(from, "authenticated") {
					t.closed = true
				}
			} else if m := grant.FindStringSubmatch(s.text); m != nil {
				to := strings.ToLower(m[3])
				if t := tables[table(m[2], schema)]; t != nil && (strings.Contains(to, "anon") || strings.Contains(to, "authenticated") || strings.Contains(to, "public")) {
					t.closed = false
				}
			} else if m := createTable.FindStringSubmatch(s.text); m != nil {
				n := table(m[1], schema)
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
						n := table(fs[0], schema)
						delete(tables, n)
						for k := range policies {
							if strings.HasPrefix(k, n+"/") {
								delete(policies, k)
							}
						}
					}
				}
			} else if m := alterTable.FindStringSubmatch(s.text); m != nil {
				n := table(m[1], schema)
				if r := rename.FindStringSubmatch(m[2]); r != nil && tables[n] != nil {
					place, _, _ := strings.Cut(n, ".")
					to := place + "." + plainName(r[1])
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
				k := table(m[2], schema) + "/" + plainName(m[1])
				policies[k] = policy{s, m[3]}
				rules = append(rules, k)
			} else if m := alterPolicy.FindStringSubmatch(s.text); m != nil {
				k := table(m[2], schema) + "/" + plainName(m[1])
				if old, ok := policies[k]; ok {
					policies[k] = policy{s, altered(old.rest, m[3])}
				}
			} else if m := dropPolicy.FindStringSubmatch(s.text); m != nil {
				delete(policies, table(m[2], schema)+"/"+plainName(m[1]))
			}
		}
	}
	done := map[string]bool{}
	for _, n := range order {
		t := tables[n]
		if t == nil || done[n] || t.on || t.closed || !strings.HasPrefix(n, "public.") {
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
	rows, hasRows := clause(using, p.rest)
	added, hasAdded := clause(withCheck, p.rest)
	if m := roles.FindStringSubmatch(p.rest); m != nil {
		r := strings.ToLower(m[1])
		everyone = strings.Contains(r, "anon") || strings.Contains(r, "public")
		if !everyone && !strings.Contains(r, "authenticated") {
			return // only servers
		}
	}
	condition := rows
	if verb == "insert" || verb == "all" && hasRows && hasAdded && always(added) && !always(rows) && !anyLoginSQL.MatchString(rows) {
		condition, hasRows, verb = added, hasAdded, "insert"
	}
	if hasRows && anyLoginSQL.MatchString(condition) {
		everyone = false
	} else if !hasRows || !always(condition) {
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
