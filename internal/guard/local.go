package guard

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const localTimeout = 30 * time.Second

// LocalClient talks to one app that runs on this computer, and to nothing else.
type LocalClient struct {
	base   *url.URL
	client *http.Client
}

// LocalReply is an answer with any status. Redirects are not followed.
type LocalReply struct {
	Status  int
	Headers http.Header
	Body    []byte
}

// Local allows one address on this computer.
func Local(address string) (*LocalClient, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("the address must look like http://localhost:3000")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return nil, errors.New("give only the address, such as http://localhost:3000, without a path, name or password")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	// Browsers and systems send names below localhost to this computer. It is checked again when connecting.
	host := strings.ToLower(u.Hostname())
	if !(host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && ip.Unmap().IsLoopback()) {
		return nil, fmt.Errorf("%w: only apps on this computer can be tested, such as http://localhost:3000", ErrBlocked)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, a string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || !ap.Addr().Unmap().IsLoopback() {
			return fmt.Errorf("%w: %s is not this computer", ErrBlocked, a)
		}
		return nil
	}}
	return &LocalClient{base: &url.URL{Scheme: u.Scheme, Host: u.Host}, client: &http.Client{
		Timeout: localTimeout,
		Transport: &http.Transport{
			DialContext: dialer.DialContext, DisableCompression: false, MaxIdleConnsPerHost: 2,
			// Apps under development often use certificates that nothing trusts. The
			// connection never leaves this computer.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Send makes one request. path must begin with a single slash.
func (c *LocalClient) Send(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (LocalReply, error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n\x00") {
		return LocalReply{}, fmt.Errorf("%w: %q", ErrBlocked, path)
	}
	u, err := url.Parse(path)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return LocalReply{}, fmt.Errorf("%w: %q", ErrBlocked, path)
	}
	u.Scheme, u.Host = c.base.Scheme, c.base.Host
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return LocalReply{}, err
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
		return LocalReply{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return LocalReply{}, err
	}
	if int64(len(b)) > max {
		return LocalReply{}, ErrTooLarge
	}
	return LocalReply{Status: resp.StatusCode, Headers: resp.Header, Body: b}, nil
}
