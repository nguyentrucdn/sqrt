// Package guard is the only part of the program that may use the network.
package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

var (
	ErrBlocked  = errors.New("address not allowed")
	ErrTooLarge = errors.New("response is too large")
	ErrNotFound = errors.New("not found")
)

const (
	getTimeout      = 60 * time.Second
	downloadTimeout = 5 * time.Minute
	maxRedirects    = 5
)

var allowedHosts = []string{
	"registry.npmjs.org",
	"pypi.org",
	"files.pythonhosted.org",
	"api.github.com",
	"codeload.github.com",
	"raw.githubusercontent.com",
	"github.com",
	"release-assets.githubusercontent.com",
	"objects.githubusercontent.com",
	"api.deps.dev",
	"www.cisa.gov",
	"osv-vulnerabilities.storage.googleapis.com",
}

// Guard fetches URLs from a fixed list of hosts.
type Guard struct {
	hosts  map[string]bool // "host", or "host:port" for a non-default port
	local  bool            // tests only: allow http and loopback
	client *http.Client
}

// New returns a guard for the public services the scanner uses.
func New() *Guard { return newGuard(false, allowedHosts) }

// Offline returns a guard that allows nothing.
func Offline() *Guard { return newGuard(false, nil) }

func newGuard(local bool, hosts []string) *Guard {
	g := &Guard{hosts: map[string]bool{}, local: local}
	for _, h := range hosts {
		g.hosts[h] = true
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, Control: g.checkDial}
	g.client = &http.Client{
		// Proxy stays nil: a proxy would make the address check meaningless.
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errors.New("too many redirects")
			}
			return g.checkURL(r.URL)
		},
	}
	return g
}

func (g *Guard) checkURL(u *url.URL) error {
	schemeOK := u.Scheme == "https" || (g.local && u.Scheme == "http")
	if !schemeOK || u.User != nil || !g.hosts[u.Host] {
		return fmt.Errorf("%w: %s://%s", ErrBlocked, u.Scheme, u.Host)
	}
	return nil
}

// checkDial runs after name lookup, so a changed DNS answer cannot bypass it.
func (g *Guard) checkDial(_, address string, _ syscall.RawConn) error {
	if g.local {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlocked, address)
	}
	return checkIP(ap.Addr())
}

var (
	nat64    = netip.MustParsePrefix("64:ff9b::/96")
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

func checkIP(a netip.Addr) error {
	a = a.Unmap()
	if nat64.Contains(a) { // the last four bytes are an IPv4 address
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	blocked := !a.IsGlobalUnicast() || a.IsPrivate()
	for _, p := range reserved {
		blocked = blocked || p.Contains(a)
	}
	if blocked {
		return fmt.Errorf("%w: %s is not a public address", ErrBlocked, a)
	}
	return nil
}

// Get returns the body at rawURL, or ErrTooLarge if it exceeds max bytes.
func (g *Guard) Get(ctx context.Context, rawURL string, max int64) ([]byte, error) {
	var b bytes.Buffer
	err := g.fetch(ctx, rawURL, &b, max, getTimeout)
	if err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Download writes the body at rawURL to w. On error, w may hold part of it.
func (g *Guard) Download(ctx context.Context, rawURL string, w io.Writer, max int64) error {
	return g.fetch(ctx, rawURL, w, max, downloadTimeout)
}

func (g *Guard) fetch(ctx context.Context, rawURL string, w io.Writer, max int64, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	if err := g.checkURL(req.URL); err != nil {
		return err
	}
	req.Header.Set("User-Agent", "sqrt-scanner")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", ErrNotFound, rawURL)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned status %d", req.URL.Host, resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return err
	}
	if n > max {
		return fmt.Errorf("%w: %s is over %d bytes", ErrTooLarge, rawURL, max)
	}
	return nil
}
