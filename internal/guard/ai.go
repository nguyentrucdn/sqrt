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
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Hard questions can take a model many minutes.
const aiTimeout = 10 * time.Minute

// AIClient sends requests to the one AI service the user chose.
type AIClient struct {
	base   string
	host   string
	local  bool
	client *http.Client
}

// Reply is an answer with any status.
type Reply struct {
	Status     int
	Body       []byte
	RetryAfter time.Duration // 0 if the service did not say
}

// AI allows one address: https anywhere, or http on this computer.
func AI(base string) (*AIClient, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, errors.New("the AI address must look like https://host/v1")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the AI address must not contain a name, password, ? or #")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("%w: use https, or http on this computer", ErrBlocked)
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil || local && !a.Addr().Unmap().IsLoopback() {
			return fmt.Errorf("%w: %s", ErrBlocked, address)
		}
		return nil
	}}
	return &AIClient{base: strings.TrimRight(base, "/"), host: strings.ToLower(u.Hostname()), local: local, client: &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true},
		// A redirect could carry code and the key to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Local reports whether the service runs on this computer.
func (c *AIClient) Local() bool { return c.local }

// Host returns the name of the service's computer.
func (c *AIClient) Host() string { return c.host }

// Post sends body to path below the chosen address.
func (c *AIClient) Post(ctx context.Context, path string, headers map[string]string, body []byte, max int64) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, aiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return Reply{}, err
	}
	req.Header.Set("User-Agent", "sqrt-scanner")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Reply{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return Reply{}, err
	}
	if int64(len(b)) > max {
		return Reply{}, fmt.Errorf("%w: over %d bytes", ErrTooLarge, max)
	}
	r := Reply{Status: resp.StatusCode, Body: b}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
		r.RetryAfter = time.Duration(n) * time.Second
	}
	return r, nil
}
