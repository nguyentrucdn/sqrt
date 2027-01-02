package attack

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"sqrt/internal/model"
)

// Every attack string the tool sends lives in this file, so a reviewer can see them
// all. None writes, deletes, installs or runs a shell. A calculation of two random
// numbers is used as a marker, so a number already on the page cannot be mistaken for it.

var dbError = regexp.MustCompile(`(?i)sql syntax|sqlstate|unclosed quotation|quoted string not properly terminated|ORA-\d{5}|psql:|pg_query|mysqli?|sqlite3?\.|syntax error at or near|unterminated|MongoError|unexpected token.*JSON`)

// sqlInjection sends a true and a false condition joined with AND, and a value that may
// cause an error. With AND, the true form should look like the normal answer and the
// false form should differ, which an ordinary search term cannot fake.
func sqlInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	quoted := send(ctx, s.set(s.Value+"'"))
	base := send(ctx, s.Base)
	pairs := [][2]string{
		{s.Value + "' AND '1'='1", s.Value + "' AND '1'='2"},
		{s.Value + " AND 1=1", s.Value + " AND 1=2"},
		{s.Value + "') AND ('1'='1", s.Value + "') AND ('1'='2"},
		{s.Value + "%' AND '1'='1' AND '%'='", s.Value + "%' AND '1'='2' AND '%'='"}, // LIKE '%tea%'
	}
	for _, p := range pairs {
		if followsCondition(ctx, send, s, p[0], p[1], base) {
			return finding("B1", "sql-injection", "Input reaches a database query", model.Confirmed, model.High,
				"an always-true condition returned the normal answer, while an always-false one returned a different one",
				"The input changes which rows a database query returns, so an attacker can read or skip data.",
				"Use parameters or a query builder, never string building, for database queries.")
		}
	}
	// No proof, but an error that the input caused is still a sign.
	if dbError.MatchString(bodyText(quoted)) && !dbError.MatchString(bodyText(base)) {
		return finding("B1", "sql-injection", "Input reaches a database query", model.Likely, model.High,
			"a database error appeared after a single quote was added to "+s.In.Name,
			"A database error from added punctuation suggests the input is put straight into a query.",
			"Use parameters or a query builder, never string building, for database queries.")
	}
	return nil
}

// followsCondition checks three times that the true condition resembles the normal answer
// and the false condition diverges from it. The order changes each time, so that servers
// which take turns are not mistaken for it.
func followsCondition(ctx context.Context, send Send, s Spot, truth, falsehood string, base Reply) bool {
	if base.Err != nil || base.Status >= 500 {
		return false
	}
	for i := range 3 {
		var t, f Reply
		if i%2 == 0 {
			t, f = send(ctx, s.set(truth)), send(ctx, s.set(falsehood))
		} else {
			f, t = send(ctx, s.set(falsehood)), send(ctx, s.set(truth))
		}
		if t.Err != nil || f.Err != nil || t.Status >= 500 || f.Status >= 500 {
			return false
		}
		// A small difference counts only if the true condition changes nothing at all.
		exact := bodyText(t) == bodyText(base) && bodyText(f) != bodyText(base)
		if differs(t, base) || !differs(f, base) && !exact {
			return false
		}
	}
	return true
}

// factors returns two random four-digit numbers and their product as text. The product
// is seven or eight digits, so a number already on the page is very unlikely to match.
func factors() (expr, product string) {
	a, b := 1000+randN(9000), 1000+randN(9000)
	return strconv.Itoa(a) + "*" + strconv.Itoa(b), strconv.Itoa(a * b)
}

func randN(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func commandInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	base := bodyText(send(ctx, s.Base))
	confirm := func(make func(expr string) string) bool {
		expr, product := factors()
		p := make(expr)
		if strings.Contains(base, product) {
			return false
		}
		return appears(send(ctx, s.set(p)), product, p) && appears(send(ctx, s.set(p)), product, p)
	}
	for _, shell := range []func(string) string{
		func(e string) string { return s.Value + "; expr " + spaced(e) },
		func(e string) string { return s.Value + "| expr " + spaced(e) },
		func(e string) string { return s.Value + "`expr " + spaced(e) + "`" },
		func(e string) string { return s.Value + "$(expr " + spaced(e) + ")" },
	} {
		if confirm(shell) {
			return cmdFinding("the app returned the product of two random numbers sent as a shell calculation")
		}
	}
	quick := normalTime(ctx, send, s)
	if delayed(ctx, send, s, func(sec int) string { return s.Value + "; sleep " + strconv.Itoa(sec) }, quick) {
		return cmdFinding("the app waited the number of seconds that the input asked a shell to sleep")
	}
	return nil
}

func cmdFinding(evidence string) *model.Finding {
	return finding("B2", "command-injection", "Input reaches a system command", model.Confirmed, model.Critical,
		evidence, "The input is run as a system command, so an attacker can run programs on the server.",
		"Never build a shell command from input. Call the program directly with a fixed argument list.")
}

// spaced turns 1234*5678 into "1234 \* 5678" for expr.
func spaced(e string) string {
	a, b, _ := strings.Cut(e, "*")
	return a + " \\* " + b
}

func templateInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	base := bodyText(send(ctx, s.Base))
	for _, wrap := range []string{"${%s}", "{{%s}}", "<%%=%s%%>", "#{%s}", "${{%s}}"} {
		expr, product := factors()
		piece := strings.Replace(wrap, "%s", expr, 1)
		piece = strings.ReplaceAll(piece, "%%", "%")
		payload := s.Value + piece
		if strings.Contains(base, product) {
			continue
		}
		r := send(ctx, s.set(payload))
		if appears(r, product, payload) && !strings.Contains(bodyText(r), piece) && appears(send(ctx, s.set(payload)), product, payload) {
			return finding("B3", "template-injection", "Input is treated as template or code", model.Confirmed, model.Critical,
				"the app returned the product of two random numbers written in template syntax",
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
	if kind := strings.ToLower(hget(r.Headers, "Content-Type")); kind != "" && !strings.Contains(kind, "html") && !strings.Contains(kind, "xml") {
		return nil // a browser runs script only in a page or in XML, such as an SVG image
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
	up := func(step string) string { return strings.Repeat(step, 16) } // going above the top folder is harmless
	for _, p := range []string{up("../") + "etc/passwd", up("....//") + "etc/passwd", up("..%2f") + "etc%2fpasswd", "/etc/passwd"} {
		r := send(ctx, s.setFile(p))
		if line := passwdLine.FindString(bodyText(r)); line != "" && passwdLine.MatchString(bodyText(send(ctx, s.setFile(p)))) {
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

var outside = marker + "-redirect.invalid"

// leaves reports an answer that sends the visitor to our outside address. An address of
// the app that only holds ours, such as /login?next=..., does not count.
func leaves(r Reply) bool {
	if r.Status < 300 || r.Status > 399 {
		return false
	}
	to, err := url.Parse(strings.TrimSpace(hget(r.Headers, "Location")))
	return err == nil && strings.EqualFold(to.Hostname(), outside)
}

func openRedirect(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	if s.In.Place == "path" {
		return nil
	}
	for _, p := range []string{"http://" + outside + "/", "https://" + outside, "//" + outside} {
		if leaves(send(ctx, s.set(p))) && leaves(send(ctx, s.set(p))) {
			return finding("B12", "open-redirect", "Input controls where the app redirects", model.Confirmed, model.Medium,
				"the app redirected to an outside address given in "+s.In.Name, // the address itself may hold private values
				"An attacker can send a visitor a trusted link that redirects to a harmful site.",
				"Allow redirects only to a fixed list of paths on your own site.")
		}
	}
	return nil
}
