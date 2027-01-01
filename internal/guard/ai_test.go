package guard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAIAddresses(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://api.anthropic.com":      true,
		"https://ai.example.com/v1":      true,
		"http://localhost:11434/v1":      true,
		"http://127.0.0.1:11434/v1":      true,
		"http://[::1]:8080":              true,
		"http://ai.example.com/v1":       false,
		"http://192.168.1.5:11434":       false,
		"http://localhost.evil.com/v1":   false,
		"https://me:key@ai.example.com":  false,
		"https://ai.example.com/?key=1":  false,
		"https://ai.example.com/v1#frag": false,
		"ftp://localhost":                false,
		"localhost:11434":                false,
		"":                               false,
	} {
		if _, err := AI(address); (err == nil) != ok {
			t.Errorf("AI(%q) = %v", address, err)
		}
	}
	local, _ := AI("http://localhost:1/v1")
	remote, _ := AI("https://ai.example.com")
	if !local.Local() || remote.Local() {
		t.Error("Local() is wrong")
	}
}

func TestAIPost(t *testing.T) {
	var got string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + r.Header.Get("X-Key") + " " + string(b)
		switch r.URL.Path {
		case "/v1/away":
			http.Redirect(w, r, "https://example.com/", http.StatusTemporaryRedirect)
		case "/v1/big":
			w.Write([]byte(strings.Repeat("x", 100)))
		case "/v1/busy":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			w.Write([]byte("later"))
		default:
			w.Write([]byte("hi"))
		}
	}))
	defer s.Close()
	c, err := AI(s.URL + "/v1/")
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string) (Reply, error) {
		return c.Post(context.Background(), path, map[string]string{"X-Key": "k"}, []byte("body"), 50)
	}
	if r, err := post("/chat"); err != nil || r.Status != 200 || string(r.Body) != "hi" || got != "POST /v1/chat k body" {
		t.Errorf("%+v %v %q", r, err, got)
	}
	if r, err := post("/busy"); err != nil || r.Status != 429 || r.RetryAfter.Seconds() != 7 || string(r.Body) != "later" {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := post("/away"); err != nil || r.Status != 307 {
		t.Errorf("a redirect must not be followed: %+v %v", r, err)
	}
	if _, err := post("/big"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v", err)
	}
}
