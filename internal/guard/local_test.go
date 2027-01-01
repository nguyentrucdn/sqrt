package guard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalAddresses(t *testing.T) {
	for address, ok := range map[string]bool{
		"http://localhost:3000": true, "http://localhost:3000/": true, "https://127.0.0.1:8443": true, "http://[::1]:80": true, "http://shop.localhost:3000": true,
		"http://192.168.1.2:3000": false, "http://example.com": false, "http://localhost.example.com": false, "http://10.0.0.1": false, "http://169.254.169.254": false,
		"http://me:pw@localhost": false, "http://localhost:3000/app": false, "http://localhost/?x=1": false, "localhost:3000": false, "file:///etc/passwd": false, "": false, "http://0.0.0.0:3000": false,
	} {
		if _, err := Local(address); (err == nil) != ok {
			t.Errorf("Local(%q) = %v", address, err)
		}
	}
}

func TestLocalSend(t *testing.T) {
	other := 0
	o := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other++ }))
	defer o.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, o.URL, http.StatusFound)
		}
	}))
	defer s.Close()
	c, err := Local(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Send(context.Background(), "GET", "/away", nil, nil, 1000); err != nil || r.Status != 302 || other != 0 {
		t.Errorf("%+v %v, other server asked %d times", r, err, other)
	}
	for _, p := range []string{"//example.com/", "http://example.com/", "/\\example.com", "x", "", "/a\r\nb", "@example.com/"} {
		if _, err := c.Send(context.Background(), "GET", p, nil, nil, 1000); !errors.Is(err, ErrBlocked) {
			t.Errorf("%q: %v", p, err)
		}
	}
}
