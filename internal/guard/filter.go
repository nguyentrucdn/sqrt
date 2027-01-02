package guard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SendFunc sends one request to the app under test, as AppClient.Send does.
type SendFunc func(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error)

const maxFiltered = 5 << 20 // bytes of one answer

// Only these headers pass. Login, forwarding and Host headers are therefore dropped,
// and so are cookies and redirects from the app.
var (
	requestHeaders = []string{"Accept", "Accept-Language"}
	replyHeaders   = []string{"Content-Type", "Content-Disposition", "Server"}
)

var plainPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

// Filter is a small server on this computer that stands in for the app under test. A
// sealed program can reach only the filter, and the filter passes on only harmless
// requests, through the caller's sender.
type Filter struct {
	ln    net.Listener
	srv   *http.Server
	host  string
	allow func(path string) bool
	send  SendFunc

	mu      sync.Mutex
	results map[string]error // by path: nil when the app gave an answer that counts
	denied  map[string]bool  // by path: answered with 401, 403 or a redirect
	refused int
}

// ErrNotAsked means that the filter never got a request for a path.
var ErrNotAsked = errors.New("not asked")

// ErrNotJudged means that the app was too busy (429) or broken (5xx), so its answer says
// nothing about a path.
var ErrNotJudged = errors.New("not judged")

// NewFilter starts a filter on 127.0.0.1 and a random port. allow decides about each
// path that is plain. Close it when done, or cancel ctx.
func NewFilter(ctx context.Context, allow func(path string) bool, send SendFunc) (*Filter, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &Filter{ln: ln, host: ln.Addr().String(), allow: allow, send: send, results: map[string]error{}, denied: map[string]bool{}}
	f.srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           http.HandlerFunc(f.handle),
		ErrorLog:          log.New(io.Discard, "", 0), // it would repeat what the program sent
	}
	go f.srv.Serve(ln)
	context.AfterFunc(ctx, func() { f.Close() })
	return f, nil
}

// passes says whether a request is harmless enough to send on.
func (f *Filter) passes(r *http.Request) bool {
	path := r.RequestURI // as it was sent, before any decoding
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.ContentLength == 0 && len(r.TransferEncoding) == 0 && r.Header.Get("Upgrade") == "" &&
		r.Host == f.host &&
		plainPath.MatchString(path) && !strings.Contains(path, "//") && !slices.Contains(parts, ".") && !slices.Contains(parts, "..") &&
		f.allow(path)
}

func (f *Filter) handle(w http.ResponseWriter, r *http.Request) {
	if !f.passes(r) {
		f.mu.Lock()
		f.refused++
		f.mu.Unlock()
		w.Header().Set("Connection", "close") // do not read a body
		w.WriteHeader(http.StatusForbidden)
		return
	}
	headers := map[string]string{}
	for _, h := range requestHeaders {
		if v := r.Header.Get(h); v != "" && len(v) < 200 {
			headers[h] = v
		}
	}
	reply, err := f.send(r.Context(), r.Method, r.RequestURI, headers, nil, maxFiltered)
	if err == nil && len(reply.Body) > maxFiltered {
		err = ErrTooLarge
	}
	if err == nil && (reply.Status < 200 || reply.Status > 599) {
		err = fmt.Errorf("status %d", reply.Status)
	}
	if err == nil && (reply.Status == http.StatusTooManyRequests || reply.Status >= 500) {
		err = fmt.Errorf("%w: status %d", ErrNotJudged, reply.Status)
	}
	f.mu.Lock()
	f.results[r.RequestURI] = err
	f.denied[r.RequestURI] = err == nil && (reply.Status == http.StatusUnauthorized || reply.Status == http.StatusForbidden || reply.Status/100 == 3)
	f.mu.Unlock()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	for _, h := range replyHeaders {
		if v := reply.Headers.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if reply.Headers.Get("Content-Type") == "" {
		w.Header()["Content-Type"] = nil // do not guess one
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Length", strconv.Itoa(len(reply.Body)))
	}
	w.WriteHeader(reply.Status)
	w.Write(reply.Body)
}

// Port is where the filter listens.
func (f *Filter) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// URL is the address of the filter, without a slash at the end.
func (f *Filter) URL() string { return "http://" + f.host }

// Result is nil when the app gave an answer that counts for a path. Otherwise it is
// ErrNotAsked, ErrNotJudged, or the sender's last error, which may quote the app.
func (f *Filter) Result(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err, ok := f.results[path]
	if !ok {
		return ErrNotAsked
	}
	return err
}

// Denied says whether the app answered a path with 401, 403 or a redirect, which often
// leads to a login page.
func (f *Filter) Denied(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.denied[path]
}

// Refused counts the requests that were not passed on.
func (f *Filter) Refused() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refused
}

// Close stops the filter.
func (f *Filter) Close() error { return f.srv.Close() }
