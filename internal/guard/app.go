package guard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrStopped means that no more requests may be sent in this run.
var ErrStopped = errors.New("stopped")

const appTimeout = 30 * time.Second

type limits struct {
	every  time.Duration // between two requests
	atOnce int
	total  int
	length time.Duration
}

// AppClient sends test requests to one app, and to nothing else. It keeps the
// limits itself, so that no test can pass them.
type AppClient struct {
	base   *url.URL
	client *http.Client
	plain  bool
	slots  chan struct{}

	mu      sync.Mutex // for everything below
	limits  limits
	start   time.Time
	next    time.Time
	sent    int
	stopped error
	full    error // the total was reached
	health  health
	good    *page // the first page that worked
	missing int   // the status for an address that the app cannot have; 0 if not asked
	remote  bool  // needs a proof
	proof   Proof
	proved  time.Time
}

// page is a request that can be sent again.
type page struct {
	path    string
	headers map[string]string
}

// AppReply is an answer with any status. Redirects are not followed.
type AppReply struct {
	Status  int
	Headers http.Header
	Body    []byte
	Tried   bool // the request went out, even if no answer came
}

// Local tests an app on this computer.
func Local(address string) (*AppClient, error) {
	a, err := ParseAddress(address)
	if err != nil {
		return nil, err
	}
	if !a.Local {
		return nil, fmt.Errorf("%w: %s is not this computer", ErrBlocked, a.Name)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, s string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !ap.Addr().Unmap().IsLoopback() {
			return fmt.Errorf("%w: %s is not this computer", ErrBlocked, s)
		}
		return nil
	}}
	// Apps under development often use certificates that nothing trusts. The
	// connection never leaves this computer.
	return newApp(a, dialer.DialContext, &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		limits{every: 50 * time.Millisecond, atOnce: 4, total: 20000, length: 30 * time.Minute}), nil
}

// network is what Server needs from the outside. Tests replace it.
type network struct {
	lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	check  func(netip.Addr) error
	roots  *x509.CertPool // nil for those of the system
}

// Server tests an app on another computer, after finding the user's proof there.
// Without a proof it only checks the address, and sends nothing.
func Server(ctx context.Context, address string, p Proof) (*AppClient, error) {
	return server(ctx, address, p, network{check: checkServerIP, lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}})
}

func server(ctx context.Context, address string, p Proof, n network) (*AppClient, error) {
	a, err := ParseAddress(address)
	if err != nil {
		return nil, err
	}
	if a.Local {
		return nil, fmt.Errorf("%w: %s is this computer, not a server", ErrBlocked, a.Name)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(a.Name); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if ips, err = n.lookup(ctx, a.Name); err != nil {
			return nil, fmt.Errorf("the address of %s was not found: %w", a.Name, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("the address of %s was not found", a.Name)
	}
	inside := true
	for _, ip := range ips {
		if err := n.check(ip); err != nil {
			return nil, err
		}
		inside = inside && private(ip)
	}
	u, _ := url.Parse(a.URL)
	if u.Scheme == "http" && !inside {
		return nil, fmt.Errorf("%w: a server on the internet must use https, or others could read the test passwords", ErrBlocked)
	}
	if !p.complete() {
		return nil, ErrNoProof
	}
	// The name is never looked up again, so it cannot lead anywhere else later.
	// Several computers can share it, so only the one that holds the proof is used.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var missing, failed error
	for _, ip := range ips {
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), u.Port()))
		}
		c := newApp(a, dial, &tls.Config{RootCAs: n.roots}, limits{every: 200 * time.Millisecond, atOnce: 2, total: 5000, length: 30 * time.Minute})
		c.remote, c.proof = true, p
		err := c.prove(ctx)
		switch {
		case err == nil:
			return c, nil
		case errors.Is(err, ErrNoProof):
			missing = err
		default:
			failed = err
		}
	}
	if missing != nil {
		return nil, missing
	}
	return nil, fmt.Errorf("%s could not be reached: %w", a.Name, failed)
}

func newApp(a Address, dial func(context.Context, string, string) (net.Conn, error), t *tls.Config, l limits) *AppClient {
	u, _ := url.Parse(a.URL)
	if p := u.Port(); u.Scheme == "http" && p == "80" || u.Scheme == "https" && p == "443" {
		u.Host = strings.TrimSuffix(u.Host, ":"+p) // as browsers do, because some sites compare it
	}
	return &AppClient{
		base: u, plain: u.Scheme == "http" && !a.Local, limits: l, slots: make(chan struct{}, l.atOnce),
		client: &http.Client{
			Timeout: appTimeout,
			// Proxy stays nil: a proxy would make the address check meaningless.
			Transport: &http.Transport{
				DialContext: dial, TLSClientConfig: t, TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConnsPerHost: l.atOnce, IdleConnTimeout: 30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Plain reports that others on the network can read what is sent.
func (c *AppClient) Plain() bool { return c.plain }

// Send makes one request, as soon as the limits allow. path must begin with a single slash.
// DELETE is always refused.
func (c *AppClient) Send(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error) {
	return c.send(ctx, method, path, headers, body, max, false)
}

// SendGuess is Send for an address that the app may not have, such as /.env. Some apps
// answer every missing address with an error (5xx), which is not new trouble. So an
// error does not count if a made-up address also gets one, and if a page that worked
// before still works now. In all other cases it counts as it does in Send.
func (c *AppClient) SendGuess(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error) {
	r, err := c.send(ctx, method, path, headers, body, max, true)
	if err == nil && r.Status >= 500 && !c.usualError(ctx, max) && ctx.Err() == nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.stop(c.health.judge(method+" "+withoutQuery(path), r.Status, false))
	}
	return r, err
}

// usualError reports that an error for a missing address says nothing about the app.
func (c *AppClient) usualError(ctx context.Context, max int64) bool {
	c.mu.Lock()
	good, missing := c.good, c.missing
	c.mu.Unlock()
	if good == nil {
		return false
	}
	if missing == 0 {
		r, _ := c.Send(ctx, http.MethodGet, "/sqrt-"+strings.ToLower(rand.Text()), nil, nil, max)
		missing = r.Status
		c.mu.Lock()
		c.missing = missing
		c.mu.Unlock()
	}
	if missing < 500 {
		return false
	}
	r, _ := c.Send(ctx, http.MethodGet, good.path, good.headers, nil, max)
	return r.Status > 0 && r.Status < 500
}

// send makes one request. An error (5xx) for a guess is left for the caller to judge.
func (c *AppClient) send(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64, guess bool) (AppReply, error) {
	if !goodPath(path) {
		return AppReply{}, fmt.Errorf("%w: %q", ErrBlocked, withoutQuery(path))
	}
	if strings.EqualFold(method, http.MethodDelete) { // the last line of defence
		return AppReply{}, fmt.Errorf("%w: nothing is ever deleted", ErrBlocked)
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return AppReply{}, ctx.Err()
	}
	wait, err := c.turn(ctx)
	if err != nil {
		return AppReply{}, err
	}
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return AppReply{}, ctx.Err()
	}
	c.mu.Lock()
	err = c.ready(ctx) // things may have changed meanwhile
	c.mu.Unlock()
	if err != nil {
		return AppReply{}, err
	}
	start := time.Now()
	r, err := c.do(ctx, method, path, headers, body, max)
	r.Tried = true
	if ctx.Err() != nil { // says nothing about the app
		return r, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.good == nil && !guess && method == http.MethodGet && r.Status > 0 && r.Status < 500 {
		c.good = &page{path, maps.Clone(headers)}
	}
	failed := err != nil && !errors.Is(err, ErrTooLarge)
	slower, trouble := c.health.pace(r.Status, time.Since(start), failed)
	if slower {
		c.limits.every = min(2*c.limits.every, maxPause)
	}
	if trouble == "" && !(guess && r.Status >= 500) {
		trouble = c.health.judge(method+" "+withoutQuery(path), r.Status, failed)
	}
	c.stop(trouble)
	return r, err
}

// stop ends the run if there is trouble. The caller holds the lock.
func (c *AppClient) stop(trouble string) {
	if trouble != "" && c.stopped == nil {
		c.stopped = fmt.Errorf("%w: %s", ErrStopped, trouble)
	}
}

// withoutQuery leaves out the part of a path that may be private.
func withoutQuery(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return path
}

// Stopped says why no more requests may be sent, or nil.
func (c *AppClient) Stopped() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cmp.Or(c.stopped, c.full)
}

// turn checks that one more request may be sent, and says how long to wait for it.
func (c *AppClient) turn(ctx context.Context) (time.Duration, error) {
	c.mu.Lock() // also during a proof check, so that nothing is sent meanwhile
	defer c.mu.Unlock()
	if c.start.IsZero() { // not before the user has answered any questions
		c.start = time.Now()
	}
	if err := c.ready(ctx); err != nil {
		return 0, err
	}
	if c.sent >= c.limits.total { // those already counted may still go out
		c.full = fmt.Errorf("%w: reached %d requests, the limit for one run", ErrStopped, c.limits.total)
		return 0, c.full
	}
	c.sent++
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(c.limits.every)
	return at.Sub(now), nil
}

// ready checks the time and the proof. The caller holds the lock.
func (c *AppClient) ready(ctx context.Context) error {
	if c.stopped == nil && olderThan(c.start, c.limits.length) {
		c.stopped = fmt.Errorf("%w: reached %v, the limit for one run", ErrStopped, c.limits.length)
	}
	if c.stopped == nil && c.remote && olderThan(c.proved, proofAge) {
		c.client.CloseIdleConnections() // the network may have changed
		if err := c.prove(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.stopped = fmt.Errorf("%w: the proof of control could not be checked again: %w", ErrStopped, err)
		}
	}
	return c.stopped
}

func goodPath(path string) bool {
	u, err := url.Parse(path)
	return err == nil && u.Host == "" && u.Scheme == "" && strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.ContainsAny(path, "\\\r\n\x00")
}

func (c *AppClient) do(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error) {
	u, err := url.Parse(path)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return AppReply{}, fmt.Errorf("%w: %q", ErrBlocked, path)
	}
	u.Scheme, u.Host = c.base.Scheme, c.base.Host
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return AppReply{}, err
	}
	req.Header.Set("User-Agent", "sqrt-scanner")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		var e *url.Error
		if errors.As(err, &e) {
			err = e.Err // the address may hold an ID
		}
		return AppReply{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return AppReply{}, err
	}
	if int64(len(b)) > max {
		return AppReply{Status: resp.StatusCode}, ErrTooLarge
	}
	return AppReply{Status: resp.StatusCode, Headers: resp.Header, Body: b}, nil
}

const (
	maxPause  = 5 * time.Second
	sample    = 10                    // answers that show how fast the app is
	quickest  = 50 * time.Millisecond // below this, slower answers mean nothing
	maxFailed = 10                    // connections in a row
	lastSeen  = 50
	maxBroken = lastSeen * 30 / 100
)

// health notices when an app suffers.
type health struct {
	normal time.Duration
	recent []time.Duration
	failed int
	seen   map[string]bool // routes, and whether they ever worked
	broken []bool          // for each of the last answers
}

// pace takes the time of one answer. It says whether to slow down, and why to stop, if
// the app no longer answers.
func (h *health) pace(status int, took time.Duration, failed bool) (slower bool, trouble string) {
	if h.failed++; !failed {
		h.failed = 0
	}
	if h.failed >= maxFailed {
		return false, fmt.Sprintf("the app did not answer %d times in a row", maxFailed)
	}
	if !failed || took > quickest { // a quick refusal does not mean that the app is fast
		h.recent = append(h.recent, took)
	}
	if len(h.recent) > sample {
		h.recent = h.recent[1:]
	}
	if len(h.recent) == sample {
		s := slices.Sorted(slices.Values(h.recent))
		switch middle := s[sample/2]; {
		case h.normal == 0:
			h.normal, h.recent = max(middle, quickest), nil
		case middle > 3*h.normal:
			slower, h.recent = true, nil
		}
	}
	if status == http.StatusTooManyRequests {
		slower = true
	}
	return slower, ""
}

// judge takes the status of one answer. It says why to stop, if too many are new errors.
func (h *health) judge(route string, status int, failed bool) (trouble string) {
	// One page that never worked is not new trouble, however often it is asked.
	worked, known := h.seen[route]
	if h.seen == nil {
		h.seen = map[string]bool{}
	}
	if !failed {
		h.seen[route] = worked || status < 500
	}
	if h.broken = append(h.broken, failed || status >= 500 && (worked || !known)); len(h.broken) > lastSeen {
		h.broken = h.broken[1:]
	}
	n := 0
	for _, b := range h.broken {
		if b {
			n++
		}
	}
	if n > maxBroken {
		trouble = fmt.Sprintf("the app failed in %d of its last %d answers", n, len(h.broken))
	}
	return trouble
}
