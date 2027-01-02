package guard

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Listener is a small web server on this computer. A server-side-request test gives an
// app a one-time address here; if the app fetches it, we know the input reached a
// network call. It is reachable only from this computer.
type Listener struct {
	base string
	ln   net.Listener
	srv  *http.Server

	mu  sync.Mutex
	hit map[string]bool
}

// Listen starts the listener on 127.0.0.1 and a random port. Close it when done,
// or cancel ctx.
func Listen(ctx context.Context) (*Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	l := &Listener{base: "http://" + ln.Addr().String(), ln: ln, hit: map[string]bool{}}
	l.srv = &http.Server{
		ReadTimeout:       5 * time.Second,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      5 * time.Second,
		MaxHeaderBytes:    16 << 10,
		Handler:           http.HandlerFunc(l.handle),
	}
	go l.srv.Serve(ln)
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	return l, nil
}

func (l *Listener) handle(w http.ResponseWriter, r *http.Request) {
	// Defence in depth: the socket is already loopback-only.
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip, err := net.ResolveIPAddr("ip", host); err != nil || !ip.IP.IsLoopback() {
			http.Error(w, "", http.StatusForbidden)
			return
		}
	}
	id := strings.Trim(r.URL.Path, "/")
	if i := strings.IndexByte(id, '/'); i >= 0 {
		id = id[:i]
	}
	io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20)) // read a little, so the client is not cut off rudely
	if id != "" {
		l.mu.Lock()
		l.hit[id] = true
		l.mu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

// URL returns the one-time address for id.
func (l *Listener) URL(id string) string { return l.base + "/" + id }

// Seen reports whether the app fetched the address for id.
func (l *Listener) Seen(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hit[id]
}

// Close stops the listener.
func (l *Listener) Close() error {
	l.srv.Close()
	return l.ln.Close()
}
