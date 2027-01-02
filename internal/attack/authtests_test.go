package attack

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"sqrt/internal/access"
	"sqrt/internal/model"
)

func jwt(header, payload, sig string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(header)) + "." + e([]byte(payload)) + "." + sig
}

func runAuth(t *testing.T, auth Auth, routes []access.Route, handle func(Request) Reply) []model.Finding {
	t.Helper()
	a := &app{handle: handle, hits: map[string]bool{}}
	found, _ := RunAuth(context.Background(), a.send, auth, routes)
	return found
}

var meRoute = []access.Route{{Method: "GET", Path: "/me", Who: access.Login}}

func bearerOf(r Request) string {
	return strings.TrimPrefix(r.Headers["Authorization"], "Bearer ")
}

func payloadUser(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	if strings.Contains(string(raw), `"ann"`) {
		return "ann"
	}
	return ""
}

func TestTokenNotChecked(t *testing.T) {
	good := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"user":"ann"}`, "goodsig")
	private := strings.Repeat("your private profile ", 20)
	// Vulnerable: trusts the payload without checking the signature.
	vuln := func(r Request) Reply {
		if payloadUser(bearerOf(r)) == "ann" {
			return html(200, private)
		}
		return html(401, "log in")
	}
	auth := Auth{Headers: map[string]string{"Authorization": "Bearer " + good}}
	if found := runAuth(t, auth, meRoute, vuln); has(found, "A7") != model.Confirmed {
		t.Errorf("vulnerable token: %q", ids(found))
	}
	// Safe: accepts only the exact signed token.
	safe := func(r Request) Reply {
		if bearerOf(r) == good {
			return html(200, private)
		}
		return html(401, "log in")
	}
	if found := runAuth(t, auth, meRoute, safe); has(found, "A7") != "" {
		t.Errorf("safe token flagged: %q", ids(found))
	}
}

func TestLoginBypass(t *testing.T) {
	private := strings.Repeat("your private profile ", 20)
	token := "Bearer sometoken"
	vuln := func(r Request) Reply {
		if r.Headers["X-Original-URL"] != "" || r.Headers["Authorization"] == token {
			return html(200, private)
		}
		return html(401, "log in")
	}
	auth := Auth{Headers: map[string]string{"Authorization": token}}
	if found := runAuth(t, auth, meRoute, vuln); has(found, "A4") != model.Confirmed {
		t.Errorf("bypass: %q", ids(found))
	}
	safe := func(r Request) Reply {
		if r.Headers["Authorization"] == token {
			return html(200, private)
		}
		return html(401, "log in")
	}
	if found := runAuth(t, auth, meRoute, safe); has(found, "A4") != "" {
		t.Errorf("safe flagged for bypass: %q", ids(found))
	}
}

func TestOpenCORS(t *testing.T) {
	token := "Bearer t"
	vuln := func(r Request) Reply {
		h := http.Header{"Content-Type": {"text/html"}}
		if o := r.Headers["Origin"]; o != "" {
			h.Set("Access-Control-Allow-Origin", o) // reflects any origin
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Headers["Authorization"] == token {
			return Reply{Status: 200, Headers: h, Body: []byte(strings.Repeat("private ", 30))}
		}
		return Reply{Status: 401, Headers: h, Body: []byte("no")}
	}
	auth := Auth{Headers: map[string]string{"Authorization": token}}
	if found := runAuth(t, auth, meRoute, vuln); has(found, "C2") != model.Likely { // a browser does not send a token by itself
		t.Errorf("cors: %q", ids(found))
	}
}

func TestNoLoginNoFindings(t *testing.T) {
	// A route where A and a stranger see the same thing is not probed.
	same := func(r Request) Reply { return html(200, "public page for everyone") }
	auth := Auth{Headers: map[string]string{"Authorization": "Bearer t"}}
	if found := runAuth(t, auth, meRoute, same); len(found) != 0 {
		t.Errorf("public route produced findings: %q", ids(found))
	}
}

func TestCookieFlags(t *testing.T) {
	if cookieFlags([]string{"sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax"}) != nil {
		t.Error("a well-set cookie was flagged")
	}
	if f := cookieFlags([]string{"sid=abc; Path=/"}); f == nil || f.Class != "A7" {
		t.Errorf("missing flags not reported: %v", f)
	}
	if cookieFlags([]string{"theme=dark; Path=/"}) != nil {
		t.Error("a non-session cookie was flagged")
	}
}

func TestSecretAndErrorScans(t *testing.T) {
	if secretFields(html(200, `{"user":"ann","api_key":"sk-abcdef123456"}`)) == nil {
		t.Error("api_key not noticed")
	}
	if secretFields(html(200, `{"user":"ann","name":"Ann"}`)) != nil {
		t.Error("ordinary fields flagged")
	}
	if errorLeak(html(500, "Traceback (most recent call last):\n  File \"/app/x.py\", line 9")) == nil {
		t.Error("python traceback not noticed")
	}
	if errorLeak(html(200, "all good")) != nil {
		t.Error("ordinary page flagged as a leak")
	}
}

// An app that truly verifies the signature (decoding the bytes) must never be flagged,
// even when the signature's last base64 character carries discarded bits.
func TestSignatureVerifyingAppNotFlagged(t *testing.T) {
	var sig [32]byte // all zero: its base64url form ends in 'A'
	good := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"user":"ann"}`, base64.RawURLEncoding.EncodeToString(sig[:]))
	private := strings.Repeat("your private profile ", 20)
	app := func(r Request) Reply {
		parts := strings.Split(bearerOf(r), ".")
		if len(parts) != 3 || payloadUser(bearerOf(r)) != "ann" {
			return html(401, "log in")
		}
		got, err := base64.RawURLEncoding.DecodeString(parts[2])
		// Real verification compares the signature bytes, and requires alg != none.
		if err != nil || len(got) != 32 || string(got) != string(sig[:]) {
			return html(401, "bad signature")
		}
		hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
		if strings.Contains(string(hdr), `"none"`) {
			return html(401, "alg none refused")
		}
		return html(200, private)
	}
	auth := Auth{Headers: map[string]string{"Authorization": "Bearer " + good}}
	if found := runAuth(t, auth, meRoute, app); has(found, "A7") != "" {
		t.Errorf("a signature-verifying app was wrongly flagged: %q", ids(found))
	}
}

func TestCookieAndSecretNoise(t *testing.T) {
	// CSRF cookies are meant to be readable by script; do not flag them.
	if cookieFlags([]string{"XSRF-TOKEN=abc; Path=/"}) != nil {
		t.Error("XSRF-TOKEN flagged")
	}
	if cookieFlags([]string{"csrf_token=abc; Path=/"}) != nil {
		t.Error("csrf_token flagged")
	}
	// A real session cookie without flags is still flagged.
	if cookieFlags([]string{"JSESSIONID=abc; Path=/"}) == nil {
		t.Error("JSESSIONID not flagged")
	}
	// A CSRF token field in an answer is not a secret leak.
	if secretFields(html(200, `{"csrf_token":"abcdef123456","user":"ann"}`)) != nil {
		t.Error("csrf_token field flagged as a secret")
	}
	if secretFields(html(200, `{"access_token":"sk-abcdef123456"}`)) == nil {
		t.Error("access_token not noticed")
	}
}

// A public page is not private because a stranger was once told to slow down.
func TestBusyAnswersProveNothing(t *testing.T) {
	for _, status := range []int{429, 500, 503} {
		strangers := 0
		busy := func(r Request) Reply {
			if r.Headers["Authorization"] == "" {
				if strangers++; strangers == 1 {
					return html(status, "later")
				}
			}
			return html(200, strings.Repeat("a page for everyone ", 20))
		}
		auth := Auth{Headers: map[string]string{"Authorization": "Bearer " + jwt(`{"alg":"HS256"}`, `{"user":"ann"}`, "goodsig1")}}
		if found := runAuth(t, auth, meRoute, busy); len(found) != 0 {
			t.Errorf("%d: %q", status, ids(found))
		}
	}
	// A stranger who is refused only for a moment, with an ordinary status.
	n := 0
	once := func(r Request) Reply {
		if n++; n == 2 {
			return html(403, "no")
		}
		return html(200, strings.Repeat("a page for everyone ", 20))
	}
	if found := runAuth(t, Auth{Headers: map[string]string{"Authorization": "Bearer t"}}, meRoute, once); has(found, "A4") != "" {
		t.Errorf("one refusal: %q", ids(found))
	}
}
