package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Two computers can share a name. Only the one with the proof may be tested.
func TestOnlyTheProvedComputerIsTested(t *testing.T) {
	ctx := context.Background()
	p := NewProof()
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(first.Addr().String())
	second, err := net.Listen("tcp", "[::1]:"+port)
	if err != nil {
		t.Skip("no IPv6 here")
	}
	a := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == p.Path() {
			fmt.Fprint(w, p.Content())
			return
		}
		w.WriteHeader(404)
	})}
	var reached atomic.Int64
	b := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/.well-known/") {
			reached.Add(1)
		}
		w.WriteHeader(404)
	})}
	go a.Serve(first)
	go b.Serve(second)
	defer b.Close()
	n := testNetwork(nil, nil)
	n.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	c, err := server(ctx, "http://staging.test:"+port, p, n)
	if err != nil {
		t.Fatalf("the second address has the proof: %v", err)
	}
	a.Close()
	c.client.CloseIdleConnections()
	if _, err := c.Send(ctx, "GET", "/me", map[string]string{"Authorization": "x"}, nil, 100); err == nil || reached.Load() != 0 {
		t.Errorf("%v, the other computer was asked %d times", err, reached.Load())
	}
}

func TestHostIsWrittenAsBrowsersDo(t *testing.T) {
	for in, want := range map[string]string{"http://localhost": "localhost", "https://localhost:443": "localhost", "http://localhost:443": "localhost:443", "http://[::1]:80": "[::1]", "http://localhost:3000": "localhost:3000"} {
		c, err := Local(in)
		if err != nil || c.base.Host != want {
			t.Errorf("%s: %q %v", in, c.base.Host, err)
		}
	}
}

func TestSleepCounts(t *testing.T) {
	for _, c := range []struct {
		counted, clock time.Duration
		want           bool
	}{{0, 0, false}, {4 * time.Minute, 4 * time.Minute, false}, {6 * time.Minute, time.Second, true}, {time.Second, 6 * time.Minute, true}, {time.Second, -time.Hour, true}} {
		if got := over(c.counted, c.clock, proofAge); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestProofsAreOnlyOurs(t *testing.T) {
	good := NewProof()
	if !good.complete() {
		t.Error("our own proof")
	}
	for _, p := range []Proof{
		{File: "../../echo?q=sqrt-proof%20" + good.Secret + "#", Secret: good.Secret}, {File: good.File, Secret: good.Secret[1:]},
		{File: good.File + "a", Secret: good.Secret}, {File: good.File, Secret: good.Secret[:51] + " "}, {File: good.File + "\n", Secret: good.Secret},
	} {
		if p.complete() {
			t.Errorf("%+v", p)
		}
	}
}

func TestWaitingRequestsStopToo(t *testing.T) {
	ctx := context.Background()
	s := newSite(t, nil)
	for name, change := range map[string]func(*AppClient){
		"stopped":       func(c *AppClient) { c.stopped = ErrStopped },
		"proof expired": func(c *AppClient) { s.gone.Store(true); c.proved = time.Now().Add(-time.Hour) },
	} {
		s.gone.Store(false)
		c, err := server(ctx, s.address, s.proof, s.network())
		if err != nil {
			t.Fatal(err)
		}
		c.limits.every = 300 * time.Millisecond
		c.Send(ctx, "GET", "/", nil, nil, 100)
		done := make(chan error)
		go func() { _, err := c.Send(ctx, "GET", "/late", nil, nil, 100); done <- err }()
		time.Sleep(100 * time.Millisecond)
		c.mu.Lock()
		change(c)
		c.mu.Unlock()
		if err := <-done; !errors.Is(err, ErrStopped) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTimeoutsAreTrouble(t *testing.T) {
	h := &health{}
	for range 10 {
		h.pace(200, time.Millisecond, false)
		h.judge("GET /", 200, false)
	}
	slower, stopped := 0, false
	for i := range 100 {
		s, trouble := h.pace(200, 30*time.Second, i%10 != 0)
		trouble += h.judge("GET /", 200, i%10 != 0)
		if s {
			slower++
		}
		stopped = stopped || trouble != ""
	}
	if slower == 0 || !stopped {
		t.Errorf("slowed %d times, stopped %v", slower, stopped)
	}
}

func TestBadPathsAreNotFailures(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	c, _ := Local(s.URL)
	QuickForTest(c)
	for range 15 {
		if _, err := c.Send(context.Background(), "GET", "/100%", nil, nil, 100); !errors.Is(err, ErrBlocked) {
			t.Fatal(err)
		}
	}
	if _, err := c.Send(context.Background(), "GET", "/", nil, nil, 100); err != nil || c.sent != 1 {
		t.Errorf("%v, counted %d", err, c.sent)
	}
}

// These use the real rules, as the program does.
func TestRealRulesAreUsed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, a := range []string{"http://169.254.169.254", "https://[fd20:ce::254]", "https://0.0.0.0"} {
		if _, err := Server(ctx, a, Proof{}); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: %v", a, err)
		}
	}
	c, err := Local("http://app.localhost:80")
	if err != nil {
		t.Fatal(err)
	}
	c.base.Host = "192.0.2.1" // as if the name led to another computer
	if _, err := c.Send(ctx, "GET", "/", nil, nil, 100); !errors.Is(err, ErrBlocked) {
		t.Errorf("another computer: %v", err)
	}
	if c.limits.length != 30*time.Minute {
		t.Errorf("%+v", c.limits)
	}
}
