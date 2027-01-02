package attack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

// Auth holds user A's valid credentials and the cookies A's login set.
type Auth struct {
	Headers    map[string]string
	SetCookies []string
}

// RunAuth runs the login, session and token tests on the routes that need a login.
// send must NOT add A's credentials: RunAuth adds them only where it means to.
func RunAuth(ctx context.Context, send Send, auth Auth, routes []access.Route) (found []model.Finding, notTested map[string]string) {
	notTested = map[string]string{}
	send, ended := watch(send)
	seen := map[string]bool{}
	add := func(f *model.Finding, at string) {
		if f == nil {
			return
		}
		key := f.Class + " " + at
		if seen[key] {
			return
		}
		seen[key] = true
		f.Location = model.Location{File: at}
		found = append(found, *f)
	}
	if f := cookieFlags(auth.SetCookies); f != nil {
		add(f, "login")
	}
	scannedLeak := false
	for _, r := range routes {
		if r.Method != "GET" && r.Method != "HEAD" {
			continue
		}
		if r.Who == access.Public || r.Who == access.Unknown {
			continue
		}
		path, _, ok := r.Concrete()
		if !ok {
			continue
		}
		at := r.Name()
		if len(auth.Headers) == 0 {
			notTested[at] = "the login tests need user A's account, such as SQRT_A_TOKEN"
			continue
		}
		if ctx.Err() != nil {
			notTested[at] = interrupted
			continue
		}
		if ended() != "" {
			notTested[at] = ended()
			continue
		}
		if len(jwtParts(auth.Headers)) == 0 {
			notTested["A7 token tests"] = "user A's login is not a JWT bearer token, so changed and unsigned tokens were not tried"
		}
		req := Request{Method: r.Method, Path: path, Headers: map[string]string{}}
		valid := send(ctx, withHeaders(req, auth.Headers))
		anon := send(ctx, req)
		anon2 := send(ctx, req)
		if ended() != "" {
			notTested[at] = ended()
			continue
		}
		if busy(anon) || busy(anon2) {
			notTested[at] = "a stranger was rate-limited or the app errored, so a baseline could not be set"
			continue
		}
		if !needsLogin(valid, anon) || !differs(valid, anon2) {
			notTested[at] = "user A and a stranger get the same answer, so there is nothing to prove here"
			continue
		}
		add(loginBypass(ctx, send, req, valid, anon), at)
		add(tokenTamper(ctx, send, req, auth.Headers, valid, anon), at)
		add(corsOpen(ctx, send, req, auth, valid, anon), at)
		add(secretFields(valid), at)
		if !scannedLeak {
			if f := errorLeak(valid); f != nil {
				add(f, at)
				scannedLeak = true
			}
		}
		if ended() != "" {
			notTested[at] = ended()
		}
	}
	return found, notTested
}

func withHeaders(r Request, h map[string]string) Request {
	out := r
	out.Headers = map[string]string{}
	for k, v := range r.Headers {
		out.Headers[k] = v
	}
	for k, v := range h {
		out.Headers[k] = v
	}
	return out
}

// busy reports an answer that says the app is overloaded or broke, not what a user sees.
func busy(r Reply) bool { return r.Err != nil || r.Status == 429 || r.Status >= 500 }

// needsLogin reports that user A sees a successful answer a stranger does not.
func needsLogin(valid, anon Reply) bool {
	return valid.Err == nil && valid.Status >= 200 && valid.Status < 300 && !busy(anon) && differs(valid, anon)
}

// accepted reports that a credential's answer looks like A's and unlike a stranger's.
func accepted(bad, valid, anon Reply) bool {
	return !busy(bad) && bad.Status >= 200 && bad.Status < 300 && !differs(bad, valid) && differs(bad, anon)
}

// acceptedTwice repeats the request to be sure.
func acceptedTwice(ctx context.Context, send Send, req Request, valid, anon Reply) bool {
	for range 2 {
		if !accepted(send(ctx, req), valid, anon) {
			return false
		}
	}
	return true
}

var bypassHeaders = []string{"X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For", "X-Forwarded-Host", "X-Custom-IP-Authorization"}

func loginBypass(ctx context.Context, send Send, req Request, valid, anon Reply) *model.Finding {
	path, _, _ := strings.Cut(req.Path, "?")
	try := []Request{}
	for _, h := range bypassHeaders {
		r := withHeaders(req, map[string]string{h: path})
		if h == "X-Forwarded-For" || h == "X-Custom-IP-Authorization" {
			r.Headers[h] = "127.0.0.1"
		}
		try = append(try, r)
	}
	for _, variant := range []string{path + "/", path + "/.", strings.ToUpper(path), path + "/%2e"} {
		r := req
		r.Guess = true
		r.Path = variant + queryOf(req.Path)
		try = append(try, r)
	}
	for _, r := range try {
		if accepted(send(ctx, r), valid, anon) && acceptedTwice(ctx, send, r, valid, anon) {
			return finding("A4", "login-bypass", "A login check can be skipped", model.Confirmed, model.High,
				"a private answer of user A came back without a login, using a changed path or header",
				"The login check can be avoided, so anyone can reach data meant for a logged-in user.",
				"Check the login on every route the same way, after any path rewriting or proxy headers.")
		}
	}
	return nil
}

func queryOf(path string) string {
	if _, q, ok := strings.Cut(path, "?"); ok {
		return "?" + q
	}
	return ""
}

// jwtParts returns the three parts of a JWT bearer token, or nothing for another login.
func jwtParts(auth map[string]string) []string {
	for k, v := range auth {
		if strings.EqualFold(k, "Authorization") && strings.HasPrefix(v, "Bearer ") {
			if parts := strings.Split(strings.TrimPrefix(v, "Bearer "), "."); len(parts) == 3 {
				return parts
			}
		}
	}
	return nil
}

func tokenTamper(ctx context.Context, send Send, req Request, auth map[string]string, valid, anon Reply) *model.Finding {
	parts := jwtParts(auth)
	if parts == nil {
		return nil // other tokens cannot be changed in a way that should be noticed
	}
	for _, bad := range jwtVariants(parts) {
		r := withHeaders(req, map[string]string{"Authorization": "Bearer " + bad})
		if accepted(send(ctx, r), valid, anon) && acceptedTwice(ctx, send, r, valid, anon) {
			return finding("A7", "token-not-checked", "A changed or unsigned token is accepted", model.Confirmed, model.High,
				"the app returned user A's private answer for a token whose signature was removed or altered",
				"The app does not verify the token's signature, so an attacker can forge one and act as any user.",
				"Verify the token's signature with a fixed algorithm and a secret the client never sees.")
		}
	}
	return nil
}

// jwtVariants returns tampered forms that must all be rejected.
func jwtVariants(parts []string) []string {
	var out []string
	// alg: none
	var head map[string]any
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil && json.Unmarshal(raw, &head) == nil {
		head["alg"] = "none"
		if b, err := json.Marshal(head); err == nil {
			none := base64.RawURLEncoding.EncodeToString(b)
			out = append(out, none+"."+parts[1]+".", none+"."+parts[1]+"."+parts[2])
		}
	}
	// signature removed, and signature damaged (flip a decoded byte, so the change is
	// real and not lost in base64 padding bits)
	out = append(out, parts[0]+"."+parts[1]+".")
	if raw, err := base64.RawURLEncoding.DecodeString(parts[2]); err == nil && len(raw) > 0 {
		raw[0] ^= 0xff
		out = append(out, parts[0]+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(raw))
	}
	return out
}

func cookieFlags(setCookies []string) *model.Finding {
	for _, c := range setCookies {
		name, _, _ := strings.Cut(c, "=")
		lower := strings.ToLower(c)
		if !looksLikeSession(name) {
			continue
		}
		var missing []string
		if !strings.Contains(lower, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(lower, "secure") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(lower, "samesite") {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			return finding("A7", "cookie-flags", "A session cookie is missing protections", model.Likely, model.Medium,
				"the session cookie "+strings.TrimSpace(name)+" is missing: "+strings.Join(missing, ", "),
				"A session cookie without these can be stolen by script or sent from other sites.",
				"Set HttpOnly, Secure and SameSite on session cookies.")
		}
	}
	return nil
}

var (
	sessionName = regexp.MustCompile(`(?i)sess|sid|jsessionid|phpsessid|connect\.sid|jwt|^auth$|auth[_-]?(token|session|cookie)|login`)
	csrfName    = regexp.MustCompile(`(?i)csrf|xsrf|authenticity`)
)

// looksLikeSession reports a name that holds a login session, not a CSRF token a page
// must read.
func looksLikeSession(name string) bool {
	name = strings.TrimSpace(name)
	return sessionName.MatchString(name) && !csrfName.MatchString(name)
}

var secretShape = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|secret|api[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|ssn)"\s*:\s*"[^"]{6,})|(-----BEGIN [A-Z ]*PRIVATE KEY-----)`)

func secretFields(valid Reply) *model.Finding {
	if secretShape.MatchString(bodyText(valid)) {
		return finding("A5", "secret-in-answer", "An answer may contain a secret", model.Likely, model.Medium,
			"a field shaped like a password, key or token appeared in a logged-in answer",
			"The app may be returning secrets to the client that it does not need.",
			"Remove secrets from answers. Send only what the page needs.")
	}
	return nil
}

var stackTrace = regexp.MustCompile(`(?i)traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.(java|kt):\d+\)|goroutine \d+ \[|\bat /[\w./-]+\.(js|ts|rb|py):\d+|Exception in thread|stack trace:|\.java:\d+\)\s*at `)

func errorLeak(valid Reply) *model.Finding {
	if m := stackTrace.FindString(bodyText(valid)); m != "" {
		return errorLeakFinding("an answer contained what looks like a stack trace")
	}
	return nil
}

func errorLeakFinding(evidence string) *model.Finding {
	return finding("C6", "error-leak", "An answer reveals internal details", model.Likely, model.Low, evidence,
		"Internal details in answers help an attacker learn how the app is built.",
		"Return a short error to users and keep the details in server logs only.")
}

// Places in source code, as error messages show them. Without a line number, the folder
// must be one that only a server has.
var (
	codePlace  = regexp.MustCompile(`(?:^|[\s"'(=])((?:/|[A-Za-z]:\\)[\w./\\-]*\.(?:py|rb|erb|php|[cm]?js|ts|go|java|kt|cs|cshtml))(?:"?,? (?:on )?line \d|:line \d|:\d|\(\d)`)
	serverPath = regexp.MustCompile(`(?:^|[\s"'(=])(/(?:Users|var/www|srv|usr/src|(?:home|opt|app)/[\w./-]+\.(?:py|rb|php|[cm]?js|ts|go|java|cs))\b[\w./-]*)`)
)

// internals returns the part of an answer that shows a stack trace or, in an error, a
// path on the server. What the request itself named does not count.
func internals(req Request, r Reply) string {
	text := bodyText(r)
	if m := stackTrace.FindString(text); m != "" {
		return m
	}
	asked, _ := url.PathUnescape(req.Path)
	for _, re := range []*regexp.Regexp{codePlace, serverPath} {
		if m := re.FindStringSubmatch(text); m != nil && r.Status >= 400 && !strings.Contains(req.Path+" "+asked, m[1]) {
			return m[1]
		}
	}
	return ""
}

// watchErrors looks for internal details (C6) in the answers that the tests of one input
// cause. The normal answer must not have any.
func watchErrors(send Send, s Spot) (watched Send, leaks func() *model.Finding) {
	var f *model.Finding
	checked := false
	return func(ctx context.Context, r Request) Reply {
		reply := send(ctx, r)
		if !checked && reply.Err == nil && internals(r, reply) != "" {
			checked = true
			if normal := send(ctx, s.Base); normal.Err == nil && internals(s.Base, normal) == "" {
				f = errorLeakFinding("an answer to a test of " + s.In.Name + " showed what looks like a stack trace or a path on the server")
			}
		}
		return reply
	}, func() *model.Finding { return f }
}
