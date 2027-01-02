package guard

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !strings.HasPrefix(l.URL("x"), "http://127.0.0.1:") {
		t.Errorf("binds to this computer only: %s", l.URL("x"))
	}
	id := "abc123"
	if l.Seen(id) {
		t.Error("seen before any request")
	}
	// Something on this computer fetches the one-time address.
	resp, err := http.Get(l.URL(id))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if !l.Seen(id) {
		t.Error("the fetch was not noticed")
	}
	if l.Seen("guessed-other-id") {
		t.Error("a different id must not count")
	}
	// A large body does not hang or exhaust memory.
	http.Post(l.URL("big"), "application/octet-stream", io.LimitReader(neverEnds{}, 50<<20))
	if !l.Seen("big") {
		t.Error("the post was not noticed")
	}
	// Only loopback may connect.
	if a, ok := l.ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		t.Errorf("not loopback: %v", l.ln.Addr())
	}
	l.Close()
	if _, err := http.Get(l.URL("after")); err == nil {
		t.Error("still answering after close")
	}
}

type neverEnds struct{}

func (neverEnds) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return len(p), nil
}
