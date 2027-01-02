package attack

import (
	"context"
	"crypto/rand"
	"regexp"
	"strings"

	"sqrt/internal/model"
)

// Every attack string the tool sends lives in this file, so a reviewer can see them
// all. None writes, deletes, installs or runs a shell. 7*13 = 91 is a harmless marker.

var dbError = regexp.MustCompile(`(?i)sql syntax|sqlstate|unclosed quotation|quoted string not properly terminated|ORA-\d{5}|psql:|pg_query|mysqli?|sqlite3?\.|syntax error at or near|unterminated|MongoError|unexpected token.*JSON`)

// sqlInjection sends a true and a false condition, and a value that may cause an error.
func sqlInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	pairs := [][2]string{
		{s.Value + "' OR '1'='1", s.Value + "' OR '1'='2"},
		{s.Value + " OR 1=1", s.Value + " OR 1=2"},
		{s.Value + "') OR ('1'='1", s.Value + "') OR ('1'='2"},
	}
	if e := send(ctx, s.set(s.Value+"'")); dbError.MatchString(bodyText(e)) {
		return finding("B1", "sql-injection", "Input reaches a database query", model.Likely, model.High,
			"a database error appeared after a single quote was added to "+s.In.Name,
			"A database error from added punctuation suggests the input is put straight into a query.",
			"Use parameters or a query builder, never string building, for database queries.")
	}
	for _, p := range pairs {
		if confirmedTwice(ctx, send, s, p[0], p[1]) {
			return finding("B1", "sql-injection", "Input reaches a database query", model.Confirmed, model.High,
				"a condition that is always true returned the normal result, while an always-false one returned a different, smaller one",
				"The input changes which rows a database query returns, so an attacker can read or skip data.",
				"Use parameters or a query builder, never string building, for database queries.")
		}
	}
	return nil
}

// confirmedTwice checks that the true condition looks like the normal answer and the
// false one differs, in two separate attempts.
func confirmedTwice(ctx context.Context, send Send, s Spot, truth, falsehood string) bool {
	for range 2 {
		t := send(ctx, s.set(truth))
		f := send(ctx, s.set(falsehood))
		if t.Err != nil || f.Err != nil || t.Status >= 500 || f.Status >= 500 {
			return false
		}
		// The two payloads differ by a single character, so any material difference in
		// the answer comes from the database reading them as a condition.
		if !differs(t, f) {
			return false
		}
	}
	return true
}

func commandInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	for _, p := range []string{s.Value + "; expr 7 \\* 13", s.Value + "| expr 7 \\* 13", s.Value + "`expr 7 \\* 13`", s.Value + "$(expr 7 \\* 13)"} {
		r := send(ctx, s.set(p))
		if appears(r, "91", p) && send(ctx, s.set(p)).Status == r.Status && appears(send(ctx, s.set(p)), "91", p) {
			return finding("B2", "command-injection", "Input reaches a system command", model.Confirmed, model.Critical,
				"the app returned 91, the result of a calculation sent as a shell command",
				"The input is run as a system command, so an attacker can run programs on the server.",
				"Never build a shell command from input. Call the program directly with a fixed argument list.")
		}
	}
	quick := normalTime(ctx, send, s)
	if delayed(ctx, send, s, func(n int) string { return s.Value + "; sleep " + itoa(n) }, quick) {
		return finding("B2", "command-injection", "Input reaches a system command", model.Confirmed, model.Critical,
			"the app waited the number of seconds that the input asked a shell to sleep",
			"The input is run as a system command, so an attacker can run programs on the server.",
			"Never build a shell command from input. Call the program directly with a fixed argument list.")
	}
	return nil
}

func templateInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	for _, p := range []string{"${7*13}", "{{7*13}}", "<%=7*13%>", "#{7*13}", "${{7*13}}"} {
		payload := s.Value + p
		r := send(ctx, s.set(payload))
		if appears(r, "91", payload) && !strings.Contains(bodyText(r), p) && appears(send(ctx, s.set(payload)), "91", payload) {
			return finding("B3", "template-injection", "Input is treated as template or code", model.Confirmed, model.Critical,
				"the app returned 91 for a calculation written in template syntax",
				"The input is evaluated as a template or code, which often allows running commands.",
				"Never put input into a template that is then compiled. Pass it as data to a fixed template.")
		}
	}
	return nil
}

var marker = "sqrtx" // plus random, to find reflection

func reflectedXSS(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	tag := marker + strings.ToLower(rand.Text()[:6])
	payload := tag + `"'<svg/onload>`
	r := send(ctx, s.set(payload))
	body := bodyText(r)
	ct := ""
	if r.Headers != nil {
		ct = r.Headers.Get("Content-Type")
	}
	if strings.Contains(ct, "json") { // a browser will not run script in JSON
		return nil
	}
	if strings.Contains(body, tag+`"'<svg/onload>`) || strings.Contains(body, tag) && strings.Contains(body, "<svg/onload>") {
		return finding("B4", "reflected-xss", "Input is reflected into the page unescaped", model.Likely, model.Medium,
			"the marker "+tag+" came back with its angle brackets unescaped",
			"Input placed in a page without escaping lets an attacker run script in a visitor's browser. No browser was used, so this is not proven.",
			"Escape input for HTML when it is written into a page, or set a content type that is not HTML.")
	}
	return nil
}

var passwdLine = regexp.MustCompile(`root:.*?:0:0:[^\n]*`)

func pathTraversal(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	if s.In.Place != "path" && s.In.Place != "query" && s.In.Place != "form" && s.In.Place != "json" {
		return nil
	}
	for _, p := range []string{"../../../../../../etc/passwd", "....//....//....//....//etc/passwd", "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd"} {
		r := send(ctx, s.set(p))
		if line := passwdLine.FindString(bodyText(r)); line != "" && passwdLine.MatchString(bodyText(send(ctx, s.set(p)))) {
			return finding("B6", "path-traversal", "Input chooses which file to read", model.Confirmed, model.High,
				"a line of a standard system file was returned: "+line,
				"The input selects a file path, so an attacker can read files outside the intended folder.",
				"Do not build file paths from input. Map input to a fixed set of allowed files.")
		}
	}
	return nil
}

func serverSideRequest(ctx context.Context, send Send, s Spot, cb Callback) *model.Finding {
	if cb == nil {
		return skip("B7", "server-side requests: only an app on this computer can be checked, because it must call back")
	}
	if s.In.Place == "path" {
		return nil
	}
	id := strings.ToLower(rand.Text()[:16])
	send(ctx, s.set(cb.URL(id)))
	if cb.Seen(id) {
		return finding("B7", "server-side-request", "Input makes the server fetch a URL", model.Confirmed, model.High,
			"the app fetched a one-time address on this computer that was given in "+s.In.Name,
			"The server fetches a URL from the input, so an attacker can reach internal services.",
			"Do not fetch URLs built from input. Allow only a fixed list of addresses.")
	}
	if nameLooksURL(s.In) {
		a := send(ctx, s.set("http://127.0.0.1:1/"))
		b := send(ctx, s.set("http://"+marker+".invalid/"))
		if differs(a, b) {
			return finding("B7", "server-side-request", "Input may make the server fetch a URL", model.Likely, model.Medium,
				"the answer changed with the address given in "+s.In.Name+", but no callback arrived",
				"The input looks like a URL the server fetches, which can reach internal services.",
				"Do not fetch URLs built from input. Allow only a fixed list of addresses.")
		}
	}
	return nil
}

func headerInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	tag := "X-Sqrt-" + strings.ToLower(rand.Text()[:6])
	r := send(ctx, s.set(s.Value+"\r\n"+tag+": 91"))
	if r.Headers != nil && r.Headers.Get(tag) == "91" {
		return finding("B10", "header-injection", "Input can add response headers", model.Confirmed, model.High,
			"a header given inside the input "+s.In.Name+" appeared in the answer",
			"A line break in the input adds headers to the answer, which can poison caches or set cookies.",
			"Reject line breaks in values that become response headers.")
	}
	return nil
}

var outside = marker + "-redirect.invalid"

func redirectTo(r Reply) string {
	if r.Status >= 300 && r.Status < 400 && r.Headers != nil {
		return r.Headers.Get("Location")
	}
	return ""
}

func openRedirect(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	if s.In.Place == "path" {
		return nil
	}
	for _, p := range []string{"http://" + outside + "/", "https://" + outside, "//" + outside} {
		if loc := redirectTo(send(ctx, s.set(p))); strings.Contains(loc, outside) {
			return finding("B12", "open-redirect", "Input controls where the app redirects", model.Confirmed, model.Medium,
				"the app redirected to an outside address given in "+s.In.Name+": "+loc,
				"An attacker can send a visitor a trusted link that redirects to a harmful site.",
				"Allow redirects only to a fixed list of paths on your own site.")
		}
	}
	return nil
}

func itoa(n int) string { return string(rune('0' + n)) }
