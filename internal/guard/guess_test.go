package guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Some apps answer 500 for every address they do not have. Looking for files there is no
// trouble, but an app that worked and starts to fail must still stop the run.
func TestGuesses(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		missing int  // the answer for an address that the app does not have
		listed  int  // the answer for the addresses that are guessed
		opened  bool // a page was opened before
		breaks  bool // the whole app fails after ten guesses
		stops   bool
	}{
		"500 for missing pages":              {500, 500, true, false, false},
		"500 for missing pages, then broken": {500, 500, true, true, true},
		"404 for missing pages":              {404, 404, true, false, false},
		"404 for missing pages, then broken": {404, 404, true, true, true},
		"only the guesses fail":              {404, 500, true, false, true},
		"nothing ever worked":                {500, 500, false, false, true},
	} {
		var broken atomic.Bool
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case broken.Load():
				w.WriteHeader(500)
			case strings.HasPrefix(r.URL.Path, "/guess"):
				w.WriteHeader(c.listed)
			case r.URL.Path != "/" || r.Header.Get("Cookie") != "sid=1":
				w.WriteHeader(c.missing)
			}
		}))
		app, _ := Local(s.URL)
		quick(app)
		if c.opened {
			if _, err := app.Send(ctx, "GET", "/", map[string]string{"Cookie": "sid=1"}, nil, 100); err != nil {
				t.Fatal(err)
			}
		}
		n := 0
		for ; n < 60 && app.Stopped() == nil; n++ {
			broken.Store(c.breaks && n >= 10)
			if r, err := app.SendGuess(ctx, "GET", fmt.Sprint("/guess", n), nil, nil, 100); err != nil && !errors.Is(err, ErrStopped) || err == nil && r.Status == 0 {
				t.Errorf("%s: %+v %v", name, r, err)
			}
		}
		if stopped := app.Stopped() != nil; stopped != c.stops || stopped && n > 35 {
			t.Errorf("%s: stopped %v after %d guesses: %v", name, stopped, n, app.Stopped())
		}
		s.Close()
	}
}

// Two guesses at once must not wait for each other on a server that takes two requests.
func TestGuessesAtOnce(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.WriteHeader(500)
		}
	}))
	defer s.Close()
	app, _ := Local(s.URL)
	quick(app)
	app.slots = make(chan struct{}, 1)
	app.Send(context.Background(), "GET", "/", nil, nil, 100)
	done := make(chan error, 40)
	for i := range 40 {
		go func() {
			_, err := app.SendGuess(context.Background(), "GET", fmt.Sprint("/guess", i), nil, nil, 100)
			done <- err
		}()
	}
	for range 40 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
