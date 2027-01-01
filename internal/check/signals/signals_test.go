package signals

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

type sink struct {
	found []string
	cov   []model.Coverage
}

func (s *sink) AddFinding(f model.Finding) {
	s.found = append(s.found, f.Class+" "+f.ID+" "+string(f.Severity))
}
func (s *sink) AddCoverage(c model.Coverage) { s.cov = append(s.cov, c) }
func (s *sink) AddIgnored(int)               {}

var today = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

type version struct {
	days             int // before today
	by               string
	signed, installs bool
}

// check serves versions 1.0.0, 1.0.1 and so on, and looks at the last one.
func check(t *testing.T, kind, name string, vs ...version) *sink {
	t.Helper()
	times, versions, releases := map[string]any{"created": "x"}, map[string]any{}, map[string]any{}
	for i, v := range vs {
		n := fmt.Sprintf("1.0.%d", i)
		at := today.Add(-time.Duration(v.days) * 24 * time.Hour).Format(time.RFC3339)
		dist := map[string]any{}
		if v.signed {
			dist["attestations"] = map[string]string{"url": "x"}
		}
		times[n] = at
		versions[n] = map[string]any{"_npmUser": map[string]string{"name": v.by}, "dist": dist, "hasInstallScript": v.installs}
		releases[n] = []map[string]string{{"upload_time_iso_8601": at}}
	}
	times["2.0.0-beta.1"], versions["2.0.0-beta.1"] = today.Format(time.RFC3339), map[string]any{"_npmUser": map[string]string{"name": "robot"}}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"time": times, "versions": versions, "releases": releases})
	}))
	defer s.Close()
	c := Check{Guard: guard.NewForTest(strings.TrimPrefix(s.URL, "http://")), NPMURL: s.URL, PyPIURL: s.URL, Now: func() time.Time { return today }}
	out := &sink{}
	if err := c.Run(context.Background(), &model.Snapshot{Target: model.Target{Kind: kind, Name: name, Version: fmt.Sprintf("1.0.%d", len(vs)-1)}}, model.Vet, out); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out.found)
	return out
}

func times(n int, v version) (out []version) {
	for i := range n {
		v.days = 1000 - i
		out = append(out, v)
	}
	return out
}

func TestSignals(t *testing.T) {
	usual := version{by: "ann", signed: true}
	for name, tt := range map[string]struct {
		vs   []version
		want string
	}{
		"ordinary":           {append(times(6, usual), version{days: 30, by: "ann", signed: true}), ""},
		"new":                {append(times(6, usual), version{days: 2, by: "ann", signed: true}), "E6 release-is-new LOW"},
		"hijacked":           {append(times(6, usual), version{days: 1, by: "eve", installs: true}), "E6 release-is-new LOW|E6 release-new-install-script MEDIUM|E6 release-new-publisher LOW|E6 release-record-missing MEDIUM"},
		"hijacked twice":     {append(times(6, usual), version{days: 1, by: "eve", installs: true}, version{days: 1, by: "eve", installs: true}), "E6 release-is-new LOW|E6 release-new-install-script MEDIUM|E6 release-new-publisher LOW|E6 release-record-missing MEDIUM"},
		"always had scripts": {append(times(6, version{by: "ann", installs: true}), version{days: 30, by: "ann", installs: true}), ""},
		"short history":      {append(times(2, usual), version{days: 30, by: "bob", installs: true}), ""},
		"first release":      {[]version{{days: 1, by: "ann"}}, "E6 package-is-new LOW"},
		"never signed":       {append(times(6, version{by: "ann"}), version{days: 30, by: "ann"}), ""},
	} {
		if got := strings.Join(check(t, "npm", "some-tool", tt.vs...).found, "|"); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
	if got := check(t, "pypi", "some-tool", append(times(6, usual), version{days: 2})...).found; len(got) != 1 {
		t.Errorf("%v", got)
	}
}

func TestNames(t *testing.T) {
	for _, tt := range []struct{ kind, name, want string }{
		{"npm", "expres", "express"}, {"npm", "expresss", "express"}, {"npm", "epxress", "express"}, {"npm", "cross_env", "cross-env"}, {"npm", "crossenv", "cross-env"},
		{"npm", "express", ""}, {"npm", "@me/expres", ""}, {"npm", "react-dom", ""}, {"npm", "preact", ""}, {"npm", "ws2", ""}, {"npm", "somethingelse", ""},
		{"pypi", "reqeusts", "requests"}, {"pypi", "python_dateutil", ""}, {"pypi", "Requests", ""}, {"pypi", "beautifulsoup", "beautifulsoup4"}, {"pypi", "expres", ""},
	} {
		if got := lookalike(tt.kind, tt.name); got != tt.want {
			t.Errorf("%s %s: %q, want %q", tt.kind, tt.name, got, tt.want)
		}
	}
	if got := check(t, "npm", "expres", version{days: 20}).found; !slices.Contains(got, "E4 name-like-popular MEDIUM") {
		t.Errorf("%v", got)
	}
	if got := check(t, "npm", "expres", version{days: 3000}).found; len(got) != 0 {
		t.Errorf("a name that has existed for years is no trap: %v", got)
	}
}

func TestOnlyForPackages(t *testing.T) {
	out := &sink{}
	if err := (Check{}).Run(context.Background(), &model.Snapshot{Target: model.Target{Kind: "folder"}}, model.Own, out); err != nil || len(out.cov)+len(out.found) != 0 {
		t.Errorf("%+v %v", out, err)
	}
}
