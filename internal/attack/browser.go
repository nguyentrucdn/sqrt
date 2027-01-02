package attack

import (
	"context"
	"regexp"
	"strings"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// This file holds the checks of what the app tells a browser (C2).

const foreignOrigin = "https://evil.sqrt-test.invalid"

// sharesWith reports an answer that lets another website read it together with cookies.
func sharesWith(r Reply) bool {
	return hget(r.Headers, "Access-Control-Allow-Origin") == foreignOrigin &&
		strings.EqualFold(hget(r.Headers, "Access-Control-Allow-Credentials"), "true")
}

// corsOpen looks for a private answer that other websites may read. Another website can
// do that only with a login that the browser sends by itself. So the proof is a private
// answer to a request that holds nothing but the cookies a browser would send.
func corsOpen(ctx context.Context, send Send, req Request, auth Auth, valid, anon Reply) *model.Finding {
	r := withHeaders(req, auth.Headers)
	r.Headers["Origin"] = foreignOrigin
	first, second := send(ctx, r), send(ctx, r)
	if hget(first.Headers, "Access-Control-Allow-Origin") == "*" {
		return finding("C2", "wide-cors", "This data is shared with every website", model.Likely, model.Medium,
			"the app sets Access-Control-Allow-Origin to * on a route that needs a login",
			"Any website can read this answer, though not with the user's credentials.",
			"Share only with origins you trust, not with *.")
	}
	if !sharesWith(first) || !sharesWith(second) {
		return nil
	}
	const fix = "Put only origins you trust in Access-Control-Allow-Origin, never whatever the request names."
	sent, unknown := crossSite(hget(oneValue(auth.Headers), "Cookie"), auth.SetCookies)
	if sent != "" {
		bare := withHeaders(req, map[string]string{"Origin": foreignOrigin, "Cookie": sent})
		proved := true
		for range 2 {
			reply := send(ctx, bare)
			proved = proved && sharesWith(reply) && accepted(reply, valid, anon)
		}
		if proved {
			return finding("C2", "open-cors", "Another website can read this data with the user's login", model.Confirmed, model.High,
				"the app gave user A's private answer to "+foreignOrigin+", for only the cookies that a browser sends from other sites (SameSite=None and Secure)",
				"Any website can read a logged-in user's data from this app, in a browser that allows cookies from other sites.", fix)
		}
	}
	const evidence = "the app told the browser to share this answer with " + foreignOrigin + " together with cookies"
	switch {
	case hget(oneValue(auth.Headers), "Authorization") != "":
		return finding("C2", "open-cors", "The app lets every website read answers sent with cookies", model.Likely, model.Low,
			evidence+", but the test login was a token, which a browser does not send by itself",
			"Another website does not have the token, so this alone does not show its data. It would if the app also accepted a cookie.", fix)
	case unknown:
		return finding("C2", "open-cors", "Another website may be able to read this data with the user's login", model.Likely, model.Medium,
			evidence+". It is not known whether a browser would send the login cookie from another site, because sqrt did not see its SameSite setting",
			"If a browser sends the login cookie from other sites, any website can read a logged-in user's data.", fix+" Also set SameSite on the login cookie.")
	}
	return finding("C2", "open-cors", "The app lets every website read answers sent with cookies", model.Likely, model.Low,
		evidence+", but a browser would not send the login cookie from another site, because of the cookie's settings",
		"Only the cookie's settings protect this data now. They do not stop other addresses under the same main domain.", fix)
}

// oneValue gives our own headers the form of an answer's headers.
func oneValue(h map[string]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		out[k] = []string{v}
	}
	return out
}

// crossSite returns the part of a Cookie header that a browser would also send with a
// request from another site, as far as the Set-Cookie lines tell. unknown reports a
// cookie without a line or without SameSite, which browsers do not treat alike.
func crossSite(cookies string, setCookies []string) (sent string, unknown bool) {
	settings := map[string]map[string]string{}
	for _, line := range setCookies {
		parts := strings.Split(line, ";")
		name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
		s := map[string]string{}
		for _, p := range parts[1:] {
			k, v, _ := strings.Cut(p, "=")
			s[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
		settings[name] = s // a later line replaces an earlier one
	}
	var out []string
	for _, c := range strings.Split(cookies, ";") {
		c = strings.TrimSpace(c)
		name, _, ok := strings.Cut(c, "=")
		if !ok {
			continue
		}
		s := settings[name]
		_, secure := s["secure"]
		_, partitioned := s["partitioned"] // kept apart for each website
		switch s["samesite"] {
		case "none":
			if secure && !partitioned {
				out = append(out, c)
			}
		case "lax", "strict":
		default:
			unknown = true
		}
	}
	return strings.Join(out, "; "), unknown
}

// maxPages is how many routes BrowserHeaders opens to find an HTML page.
const maxPages = 10

var frameRule = regexp.MustCompile(`(?i)(^|[;,])\s*frame-ancestors\s`)

// missingHeaders names the browser protections that an answer does not ask for.
func missingHeaders(r Reply, https bool) (missing []string) {
	if !strings.EqualFold(strings.TrimSpace(hget(r.Headers, "X-Content-Type-Options")), "nosniff") {
		missing = append(missing, "nosniff")
	}
	if hget(r.Headers, "X-Frame-Options") == "" && !frameRule.MatchString(hall(r.Headers, "Content-Security-Policy")) {
		missing = append(missing, "frame protection")
	}
	if https && hget(r.Headers, "Strict-Transport-Security") == "" {
		missing = append(missing, "HSTS")
	}
	return missing
}

// BrowserHeaders (C2) opens routes as user A until one answers with an HTML page, and
// reports the protections that are missing there, seen twice. One page stands for the
// whole app. why says why nothing could be judged.
func BrowserHeaders(ctx context.Context, send Send, auth map[string]string, routes []access.Route, https bool) (f *model.Finding, why string) {
	send, ended := watch(send)
	tried := 0
	for _, r := range routes {
		path, _, ok := r.Concrete()
		if r.Method != "GET" || !ok {
			continue
		}
		if tried++; tried > maxPages || ended() != "" {
			break
		}
		req := withHeaders(Request{Method: "GET", Path: path}, auth)
		page := func(r Reply) bool {
			return r.Err == nil && r.Status >= 200 && r.Status < 300 && strings.HasPrefix(strings.ToLower(hget(r.Headers, "Content-Type")), "text/html")
		}
		first := send(ctx, req)
		if !page(first) {
			continue
		}
		second := send(ctx, req)
		if !page(second) {
			continue
		}
		var missing []string
		again := " " + strings.Join(missingHeaders(second, https), ", ") + ","
		for _, m := range missingHeaders(first, https) {
			if strings.Contains(again, " "+m+",") {
				missing = append(missing, m)
			}
		}
		if len(missing) == 0 {
			return nil, ""
		}
		f = finding("C2", "missing-headers", "A page does not ask the browser for basic protections", model.Confirmed, model.Low,
			"two answers of one HTML page lacked: "+strings.Join(missing, ", "),
			"These headers stop a browser from guessing file types, from showing the page inside another site, and from using http. Without them, other flaws are easier to use.",
			"Send X-Content-Type-Options: nosniff, X-Frame-Options or a frame-ancestors rule, and Strict-Transport-Security on https. Set them for the whole app.")
		f.Location = model.Location{File: r.Name()}
		return f, ""
	}
	if ended() != "" {
		return nil, ended()
	}
	return nil, "no route in the map answered with an HTML page"
}
