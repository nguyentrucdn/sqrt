package attack

import (
	"context"
	"errors"
	"strings"
	"testing"

	"sqrt/internal/model"
)

// An app that gives no useful answer is not clean.
func TestExposureSilenceIsNotSafety(t *testing.T) {
	always := func(r Reply) func(string) Reply { return func(string) Reply { return r } }
	for name, c := range map[string]struct {
		by   func(path string) Reply
		want string // in the reason; empty if everything was tested
		n    int    // paths not tested
	}{
		"no answer":   {always(Reply{Err: errors.New("gone")}), "no answer", len(exposures)},
		"busy":        {always(Reply{Status: 429}), "busy", len(exposures)},
		"broken":      {always(Reply{Status: 503}), "busy", len(exposures)},
		"login":       {always(Reply{Status: 401}), "login or a firewall", len(exposures)},
		"firewall":    {always(Reply{Status: 403}), "login or a firewall", len(exposures)},
		"redirects":   {always(Reply{Status: 302}), "login or a firewall", len(exposures)},
		"not there":   {always(Reply{Status: 404}), "", 0},
		"other pages": {always(Reply{Status: 200, Body: []byte("<html>hello</html>")}), "", 0},
		"one is forbidden": {func(p string) Reply {
			if p == "/.env" {
				return Reply{Status: 403}
			}
			return Reply{Status: 404}
		}, "", 0},
		"one is busy": {func(p string) Reply {
			if p == "/.env" {
				return Reply{Status: 503}
			}
			return Reply{Status: 404}
		}, "busy", 1},
		"busy when compared": {func(p string) Reply {
			if p == "/.git/HEAD" {
				return Reply{Status: 200, Body: []byte("ref: refs/heads/main\n")}
			}
			if strings.HasPrefix(p, "/.git/HEAD-sqrt-") {
				return Reply{Status: 503}
			}
			return Reply{Status: 404}
		}, "compared", 1},
	} {
		found, not := RunExposure(context.Background(), func(_ context.Context, r Request) Reply { return c.by(r.Path) })
		if len(found) != 0 || len(not) != c.n {
			t.Errorf("%s: %v, %v", name, found, not)
		}
		for at, why := range not {
			if !strings.Contains(why, c.want) {
				t.Errorf("%s: %s: %q, want %q", name, at, why, c.want)
			}
		}
	}
}

func TestExposureFindsSpringSettings(t *testing.T) {
	for body, want := range map[string]int{
		`{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"******"}}}]}`: 1,
		`{"activeProfiles":[]}`: 0,
		`<html><code>{"activeProfiles":[],"propertySources":[]}</code></html>`: 0,
	} {
		found, _ := RunExposure(context.Background(), func(_ context.Context, r Request) Reply {
			if r.Path == "/actuator/env" {
				return Reply{Status: 200, Body: []byte(body)}
			}
			return Reply{Status: 404}
		})
		if len(found) != want || want == 1 && (found[0].Class != "C1" || found[0].Confidence != model.Confirmed || strings.Contains(found[0].Evidence, "DB_")) {
			t.Errorf("%s: %+v", body, found)
		}
	}
}
