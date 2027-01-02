package guard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type sentRequest struct {
	method, path string
	headers      map[string]string
	body         []byte
}

// filterFor returns a filter that answers with reply, and the requests it passed on.
func filterFor(t *testing.T, reply AppReply, fail error) (*Filter, *[]sentRequest) {
	t.Helper()
	var sent []sentRequest
	f, err := NewFilter(context.Background(), func(p string) bool { return p != "/forbidden" },
		func(_ context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error) {
			sent = append(sent, sentRequest{method, path, headers, body})
			return reply, fail
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, &sent
}

// raw sends text exactly as written. {host} becomes the filter's address.
func raw(t *testing.T, f *Filter, text string) *http.Response {
	t.Helper()
	c, err := net.Dial("tcp4", f.host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, strings.ReplaceAll(text, "{host}", f.host))
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return r
}

func TestFilterRefuses(t *testing.T) {
	f, sent := filterFor(t, AppReply{Status: 200}, nil)
	requests := []string{
		"POST / HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"PUT / HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"DELETE / HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"OPTIONS / HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"TRACE / HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\nhi",
		"GET / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET http://example.com/ HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n",
		"GET //example.com/ HTTP/1.1\r\nHost: {host}\r\n\r\n",
	}
	for _, p := range []string{"/a//b", "/../x", "/a/..", "/a/./b", "/.", "/%2e%2e/x", "/a;b", "/a?b=c", "/?", "/a\\b", "/a@b", "/forbidden"} {
		requests = append(requests, "GET "+p+" HTTP/1.1\r\nHost: {host}\r\n\r\n")
	}
	for i, text := range requests {
		if r := raw(t, f, text); r.StatusCode != http.StatusForbidden {
			t.Errorf("%q: status %d", text, r.StatusCode)
		}
		if f.Refused() != i+1 {
			t.Errorf("%q: counted %d; want %d", text, f.Refused(), i+1)
		}
	}
	// The server itself refuses what is not valid HTTP.
	for _, text := range []string{"GET /a b HTTP/1.1\r\nHost: {host}\r\n\r\n", "hello\r\n\r\n", "GET / HTTP/1.1\r\nHost: {host}\r\nA b: c\r\n\r\n"} {
		if r := raw(t, f, text); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d", text, r.StatusCode)
		}
	}
	if len(*sent) > 0 {
		t.Errorf("passed on %+v", *sent)
	}
}

func TestFilterPassesOnlyListedHeaders(t *testing.T) {
	f, sent := filterFor(t, AppReply{Status: 302, Body: []byte("moved"), Headers: http.Header{
		"Content-Type": {"text/x-test"}, "Set-Cookie": {"session=1"}, "Location": {"http://example.com/"}, "X-Secret": {"1"}}}, nil)
	r := raw(t, f, "GET /.git/a_b~c-d HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nAuthorization: Basic eDp5\r\nCookie: a=b\r\n"+
		"Proxy-Authorization: x\r\nProxy-Connection: x\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Host: example.com\r\nForwarded: for=1\r\nUser-Agent: nuclei\r\nX-Other: 1\r\n\r\n")
	b, _ := io.ReadAll(r.Body)
	if len(*sent) != 1 {
		t.Fatalf("sent %+v", *sent) // and the redirect was not followed
	}
	s := (*sent)[0]
	if s.method != "GET" || s.path != "/.git/a_b~c-d" || len(s.body) > 0 || len(s.headers) != 1 || s.headers["Accept"] != "*/*" {
		t.Errorf("sent %+v", s)
	}
	if r.StatusCode != 302 || string(b) != "moved" || r.Header.Get("Content-Type") != "text/x-test" {
		t.Errorf("got %d %q %v", r.StatusCode, b, r.Header)
	}
	for _, h := range []string{"Set-Cookie", "Location", "X-Secret"} {
		if r.Header.Get(h) != "" {
			t.Errorf("%s came back", h)
		}
	}
	if f.Refused() != 0 || f.Result("/.git/a_b~c-d") != nil || !errors.Is(f.Result("/other"), ErrNotAsked) {
		t.Errorf("refused %d, result %v, other %v", f.Refused(), f.Result("/.git/a_b~c-d"), f.Result("/other"))
	}
	if r := raw(t, f, "HEAD /x HTTP/1.1\r\nHost: {host}\r\n\r\n"); r.StatusCode != 302 || (*sent)[1].method != "HEAD" {
		t.Errorf("HEAD: %d %+v", r.StatusCode, *sent)
	}
}

func TestFilterLimitsAnswers(t *testing.T) {
	big, _ := filterFor(t, AppReply{Status: 200, Body: make([]byte, maxFiltered+1)}, nil)
	stopped, _ := filterFor(t, AppReply{}, ErrStopped)
	for f, want := range map[*Filter]error{big: ErrTooLarge, stopped: ErrStopped} {
		r := raw(t, f, "GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n")
		if b, _ := io.ReadAll(r.Body); r.StatusCode != http.StatusBadGateway || len(b) > 0 || !errors.Is(f.Result("/x"), want) {
			t.Errorf("%v: status %d, %d bytes, result %v", want, r.StatusCode, len(b), f.Result("/x"))
		}
	}
}

func TestFilterKnowsWhatIsNoAnswer(t *testing.T) {
	for status, want := range map[int]struct{ judged, denied bool }{
		200: {true, false}, 301: {true, true}, 302: {true, true}, 404: {true, false}, 401: {true, true}, 403: {true, true},
		429: {false, false}, 500: {false, false}, 503: {false, false}, 599: {false, false},
	} {
		f, _ := filterFor(t, AppReply{Status: status, Body: []byte("text")}, nil)
		r := raw(t, f, "GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n")
		b, _ := io.ReadAll(r.Body)
		if judged := f.Result("/x") == nil; judged != want.judged || !judged && !errors.Is(f.Result("/x"), ErrNotJudged) || f.Denied("/x") != want.denied {
			t.Errorf("%d: result %v, denied %v", status, f.Result("/x"), f.Denied("/x"))
		}
		// A program must not see a page that does not count, or it could match it.
		if want.judged != (string(b) == "text") {
			t.Errorf("%d: passed on %q", status, b)
		}
	}
}

func TestFilterStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f, err := NewFilter(ctx, func(string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range 50 {
		c, err := net.Dial("tcp4", f.host)
		if err != nil {
			return
		}
		c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("still listening")
}

func TestDecoyCountsConnections(t *testing.T) {
	d, err := OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Reach(); err != nil || d.Hits() != 1 {
		t.Errorf("%d hits, %v", d.Hits(), err)
	}
	d.Close()
	if err := d.Reach(); err == nil {
		t.Error("reached a closed port")
	}
}
