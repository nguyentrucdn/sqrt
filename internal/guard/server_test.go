package guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAddress(t *testing.T) {
	for in, want := range map[string]Address{
		"http://localhost:3000":       {"http://localhost:3000", "localhost", true},
		"https://Staging.MyApp.com/":  {"https://staging.myapp.com:443", "staging.myapp.com", false},
		"http://10.1.2.3":             {"http://10.1.2.3:80", "10.1.2.3", false},
		"https://[::1]":               {"https://[::1]:443", "::1", true},
		"https://staging.myapp.com:9": {"https://staging.myapp.com:9", "staging.myapp.com", false},
	} {
		if got, err := ParseAddress(in); err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "staging.myapp.com", "ftp://a.com", "https://me:pw@a.com", "https://a.com/app", "https://a.com?x", "https://a.com/?x=1", "https://a.com/#x", "https://a.com.", "https://ä.com", "https://a b.com", "https://a.com:0", "https://a.com:99999", "https://a.com:", "https://2130706433", "https://0x7f.1", "https://[fe80::1%25en0]"} {
		if got, err := ParseAddress(in); err == nil {
			t.Errorf("%q was accepted as %+v", in, got)
		}
	}
}

func TestServerIP(t *testing.T) {
	for a, want := range map[string]bool{
		"93.184.216.34": true, "10.0.0.5": true, "192.168.1.9": true, "100.64.1.2": true, "fd12::5": true, "2606:4700::1": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "0.0.0.0": false, "::": false, "169.254.169.254": false, "fe80::1": false,
		"224.0.0.1": false, "255.255.255.255": false, "240.0.0.1": false, "192.0.0.192": false, "198.18.0.1": false, "100.100.100.200": false,
		"168.63.129.16": false, "fd00:ec2::254": false, "64:ff9b::a9fe:a9fe": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false, "2001:0:1::1": false, "fec0::1": false, "::ffff:169.254.169.254": false, "::127.0.0.1": false,
	} {
		if err := checkServerIP(netip.MustParseAddr(a)); (err == nil) != want {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// site is a test server with a proof file.
type site struct {
	*httptest.Server
	proof   Proof
	address string
	get     func(w http.ResponseWriter, r *http.Request) bool // true if it answered
	asked   atomic.Int64
	gone    atomic.Bool
}

func newSite(t *testing.T, get func(http.ResponseWriter, *http.Request) bool) *site {
	s := &site{proof: NewProof(), get: get}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked.Add(1)
		switch {
		case s.get != nil && s.get(w, r):
		case r.URL.Path == s.proof.Path() && !s.gone.Load():
			fmt.Fprintln(w, s.proof.Content())
		case strings.HasPrefix(r.URL.Path, "/.well-known/"):
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.Close)
	s.address = strings.Replace(s.URL, "127.0.0.1", "example.com", 1) // the name in its certificate
	return s
}

func (s *site) network() network {
	n := testNetwork(map[string]string{"example.com": "127.0.0.1"}, s.Certificate())
	return n
}

func TestProof(t *testing.T) {
	ctx := context.Background()
	s := newSite(t, nil)
	c, err := server(ctx, s.address, s.proof, s.network())
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Send(ctx, "GET", "/", nil, nil, 100); err != nil || r.Status != 200 {
		t.Errorf("%+v %v", r, err)
	}
	if NewProof() == s.proof || len(s.proof.Secret) < 32 || strings.Contains(s.proof.Path(), s.proof.Secret) {
		t.Error("proofs must be random, and the path must not give the content away")
	}
	other := newSite(t, nil)
	for name, get := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"missing": func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(404); return true },
		"wrong":   func(w http.ResponseWriter, r *http.Request) bool { fmt.Fprint(w, "sqrt-proof 123"); return true },
		"repeats the request": func(w http.ResponseWriter, r *http.Request) bool {
			r.Write(w)
			return true
		},
		"redirects": func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, other.URL+r.URL.Path, 302)
			return true
		},
		"same for every address": func(w http.ResponseWriter, r *http.Request) bool { fmt.Fprint(w, s.proof.Content()); return true },
		"error page with proof": func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(500)
			fmt.Fprint(w, s.proof.Content())
			return true
		},
		"inside a page": func(w http.ResponseWriter, r *http.Request) bool {
			fmt.Fprint(w, "<html>"+s.proof.Content()+"</html>")
			return true
		},
	} {
		bad := newSite(t, get)
		bad.proof = s.proof
		if _, err := server(ctx, bad.address, s.proof, bad.network()); !errors.Is(err, ErrNoProof) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if other.asked.Load() != 0 {
		t.Error("a redirect was followed")
	}
	if _, err := server(ctx, s.address, Proof{}, s.network()); err == nil {
		t.Error("an empty proof was accepted")
	}
}

func TestServerConnection(t *testing.T) {
	ctx := context.Background()
	s := newSite(t, nil)
	n := s.network()
	lookups := 0
	find := n.lookup
	n.lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		if lookups++; lookups > 1 { // the name now leads somewhere else
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		return find(ctx, name)
	}
	c, err := server(ctx, s.address, s.proof, n)
	if err != nil {
		t.Fatal(err)
	}
	c.client.CloseIdleConnections()
	if _, err := c.Send(ctx, "GET", "/", nil, nil, 100); err != nil || lookups != 1 {
		t.Errorf("%v after %d lookups", err, lookups)
	}

	n = s.network()
	n.roots = nil // nothing trusts the certificate
	if _, err := server(ctx, s.address, s.proof, n); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("bad certificate: %v", err)
	}
	// The real rules, not the relaxed ones for tests.
	asked := s.asked.Load()
	n = s.network()
	n.check = checkServerIP
	if _, err := server(ctx, s.address, s.proof, n); !errors.Is(err, ErrBlocked) || s.asked.Load() != asked {
		t.Errorf("a name that leads to this computer: %v", err)
	}
	n.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, err := server(ctx, "https://example.com", s.proof, n); !errors.Is(err, ErrBlocked) {
		t.Errorf("one bad address among good ones: %v", err)
	}
	n.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("93.184.216.34")}, nil
	}
	if _, err := server(ctx, "http://example.com", s.proof, n); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("http to a public address: %v", err)
	}
	if _, err := server(ctx, "http://example.com", Proof{}, n); err == nil || errors.Is(err, ErrNoProof) {
		t.Errorf("a forbidden address must be refused before a proof is asked for: %v", err)
	}
	if _, err := server(ctx, "http://localhost:1", s.proof, n); err == nil {
		t.Error("this computer does not need a proof")
	}
}

var quick = QuickForTest

func TestLimits(t *testing.T) {
	ctx := context.Background()
	var now, most atomic.Int64
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) bool {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		now.Add(-1)
		return false
	})
	c, err := server(ctx, s.address, s.proof, s.network())
	if err != nil {
		t.Fatal(err)
	}
	if c.limits.every != 200*time.Millisecond || c.limits.atOnce != 2 || c.limits.total != 5000 || c.limits.length != 30*time.Minute {
		t.Errorf("%+v", c.limits)
	}
	l, _ := Local("http://localhost:1")
	if l.limits.every != 50*time.Millisecond || l.limits.atOnce != 4 || l.limits.total != 20000 {
		t.Errorf("%+v", l.limits)
	}

	c.limits.every = 20 * time.Millisecond
	c.limits.total = c.sent + 20
	start := time.Now()
	before := s.asked.Load()
	var wg sync.WaitGroup
	var stopped atomic.Int64
	for range 30 {
		wg.Go(func() {
			if _, err := c.Send(ctx, "GET", "/", nil, nil, 100); errors.Is(err, ErrStopped) {
				stopped.Add(1)
			}
		})
	}
	wg.Wait()
	if got := s.asked.Load() - before; got != 20 || stopped.Load() != 10 {
		t.Errorf("%d sent, %d stopped", got, stopped.Load())
	}
	if d := time.Since(start); d < 19*20*time.Millisecond {
		t.Errorf("too fast: %v", d)
	}
	if most.Load() > 2 {
		t.Errorf("%d at once", most.Load())
	}

	c, _ = server(ctx, s.address, s.proof, s.network())
	c.start = time.Now().Add(-31 * time.Minute)
	if _, err := c.Send(ctx, "GET", "/", nil, nil, 100); !errors.Is(err, ErrStopped) {
		t.Errorf("time: %v", err)
	}
}

func TestProofGoesAway(t *testing.T) {
	ctx := context.Background()
	var login atomic.Bool
	s := newSite(t, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") && r.Header.Get("Authorization") != "" {
			login.Store(true)
		}
		return false
	})
	c, err := server(ctx, s.address, s.proof, s.network())
	if err != nil {
		t.Fatal(err)
	}
	quick(c)
	h := map[string]string{"Authorization": "secret"}
	c.proved = time.Now().Add(-6 * time.Minute)
	if _, err := c.Send(ctx, "GET", "/", h, nil, 100); err != nil || time.Since(c.proved) > time.Minute {
		t.Errorf("checked again: %v", err)
	}
	s.gone.Store(true)
	if _, err := c.Send(ctx, "GET", "/", h, nil, 100); err != nil {
		t.Errorf("still inside the 5 minutes: %v", err)
	}
	c.proved = time.Now().Add(-6 * time.Minute)
	if _, err := c.Send(ctx, "GET", "/x", h, nil, 100); !errors.Is(err, ErrStopped) {
		t.Errorf("no proof: %v", err)
	}
	s.gone.Store(false)
	n := s.asked.Load()
	if _, err := c.Send(ctx, "GET", "/x", h, nil, 100); !errors.Is(err, ErrStopped) || s.asked.Load() != n {
		t.Errorf("a stopped run must stay stopped: %v", err)
	}
	if login.Load() {
		t.Error("the login went out with the proof check")
	}
}

func TestHealth(t *testing.T) {
	ctx := context.Background()
	var broken, slow, busy atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			time.Sleep(200 * time.Millisecond)
		}
		if busy.Load() {
			w.WriteHeader(429)
		} else if broken.Load() || r.URL.Path == "/bad" {
			w.WriteHeader(500)
		}
	}))
	send := func(c *AppClient, n int, path string) (err error) {
		for range n {
			if _, err = c.Send(ctx, "GET", path, nil, nil, 100); err != nil {
				return err
			}
		}
		return nil
	}
	c, _ := Local(s.URL)
	if err := send(quick(c), 60, "/bad"); err != nil {
		t.Errorf("one page that never worked is not new trouble: %v", err)
	}
	send(c, 10, "/")
	broken.Store(true)
	if err := send(c, 20, "/"); !errors.Is(err, ErrStopped) {
		t.Errorf("the app broke: %v", err)
	}
	broken.Store(false)

	c, _ = Local(s.URL)
	c.limits.every = time.Millisecond
	send(c, 10, "/")
	slow.Store(true)
	send(c, 10, "/")
	slow.Store(false)
	if c.limits.every != 2*time.Millisecond {
		t.Errorf("slow answers: %v", c.limits.every)
	}
	busy.Store(true)
	send(c, 1, "/")
	busy.Store(false)
	if c.limits.every != 4*time.Millisecond {
		t.Errorf("too many requests: %v", c.limits.every)
	}

	c, _ = Local(s.URL)
	quick(c)
	s.Close()
	var err error
	n := 0
	for ; n < 20 && !errors.Is(err, ErrStopped); n++ {
		err = send(c, 1, "/")
	}
	if n != 11 {
		t.Errorf("stopped at request %d after failed connections: %v", n, err)
	}
}
