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
	if found := runAuth(t, auth, meRoute, vuln); has(found, "C2") != model.Confirmed {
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
