package guard

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func serve(t *testing.T, h http.HandlerFunc) (*Guard, string) {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return NewForTest(strings.TrimPrefix(s.URL, "http://")), s.URL
}

func TestBlocksUnwantedURLs(t *testing.T) {
	for _, u := range []string{
		"https://example.com/", "http://pypi.org/", "https://pypi.org:8443/",
		"https://user@pypi.org/", "file:///etc/passwd", "https://pypi.org.example.com/",
	} {
		if _, err := New().Get(context.Background(), u, 10); !errors.Is(err, ErrBlocked) {
			t.Errorf("Get(%q) error = %v; want ErrBlocked", u, err)
		}
	}
}

func TestBlocksRedirectToOtherHost(t *testing.T) {
	g, u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusFound)
	})
	if _, err := g.Get(context.Background(), u, 10); !errors.Is(err, ErrBlocked) {
		t.Errorf("error = %v; want ErrBlocked", err)
	}
}

func TestStopsRedirectLoop(t *testing.T) {
	hits := 0
	g, u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/", http.StatusFound)
	})
	if _, err := g.Get(context.Background(), u, 10); err == nil || hits > 6 {
		t.Errorf("error = %v after %d requests; want an error within 6", err, hits)
	}
}

func TestRejectsPrivateAddresses(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "::1", "fd00::1", "fe80::1", "::", "::ffff:10.0.0.1"} {
		if err := checkIP(netip.MustParseAddr(a)); !errors.Is(err, ErrBlocked) {
			t.Errorf("checkIP(%s) = %v; want ErrBlocked", a, err)
		}
	}
	for _, a := range []string{"1.1.1.1", "2606:4700::1111"} {
		if err := checkIP(netip.MustParseAddr(a)); err != nil {
			t.Errorf("checkIP(%s) = %v; want nil", a, err)
		}
	}
}

func TestDialRechecksResolvedAddress(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	g := New()
	g.hosts[strings.TrimPrefix(s.URL, "https://")] = true // allowed by name, but resolves to loopback
	if _, err := g.Get(context.Background(), s.URL, 10); !errors.Is(err, ErrBlocked) {
		t.Errorf("error = %v; want ErrBlocked", err)
	}
}

func TestSizeLimit(t *testing.T) {
	g, u := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("12345678901")) })
	if _, err := g.Get(context.Background(), u, 10); !errors.Is(err, ErrTooLarge) {
		t.Errorf("error = %v; want ErrTooLarge", err)
	}
	if b, err := g.Get(context.Background(), u, 11); err != nil || len(b) != 11 {
		t.Errorf("Get at the exact limit = %d bytes, %v; want 11, nil", len(b), err)
	}
	var buf bytes.Buffer
	if err := g.Download(context.Background(), u, &buf, 10); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Download error = %v; want ErrTooLarge", err)
	}
}

func TestStatusCodes(t *testing.T) {
	g, u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(500)
	})
	if _, err := g.Get(context.Background(), u+"/missing", 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("404 error = %v; want ErrNotFound", err)
	}
	if _, err := g.Get(context.Background(), u+"/broken", 10); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("500 error = %v; want a different error", err)
	}
}
