package nuclei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// pages is an app. An empty answer is a 404, and "*" answers every other address.
func pages(app map[string]string) guard.SendFunc {
	return func(_ context.Context, method, path string, _ map[string]string, _ []byte, _ int64) (guard.AppReply, error) {
		body, ok := app[path]
		if !ok {
			body = app["*"]
		}
		if body == "" {
			return guard.AppReply{Status: 404}, nil
		}
		return guard.AppReply{Status: 200, Body: []byte(body)}, nil
	}
}

func line(id, at string) string {
	b, _ := json.Marshal(map[string]any{"template-id": id, "type": "http", "matched-at": at, "matcher-status": true,
		"info": map[string]string{"name": "SECRET from nuclei"}, "extracted-results": []string{"SECRET from the app"}})
	return string(b) + "\n"
}

// fake stands in for Nuclei: a check matches when a page says "yes". It asks for real,
// through the filter.
func fake(t *testing.T, checks []check) runner {
	return func(_ context.Context, port int, files map[string][]byte, target string) ([]byte, error) {
		if !strings.HasPrefix(target, fmt.Sprintf("http://127.0.0.1:%d", port)) {
			t.Errorf("target %s, port %d", target, port)
		}
		var out string
		for _, c := range checks {
			if files[c.ID+".yaml"] == nil {
				continue
			}
			for _, p := range c.paths {
				r, err := http.Get(target + p)
				if err != nil {
					t.Error(err)
					continue
				}
				b := make([]byte, 10)
				n, _ := r.Body.Read(b)
				r.Body.Close()
				if string(b[:n]) == "yes" {
					out += line(c.ID, target+p)
				}
			}
		}
		return []byte(out), nil
	}
}

var two = []check{
	{ID: "one", Class: "C3", Severity: model.High, Title: "One is public", Why: "why", Fix: "fix", paths: []string{"/one", "/1"}, text: []byte("x")},
	{ID: "two", Class: "C1", Severity: model.Low, Title: "Two is public", Why: "why", Fix: "fix", paths: []string{"/two"}, text: []byte("x")},
}

func TestRun(t *testing.T) {
	found, notTested, err := run(context.Background(), two, pages(map[string]string{"/1": "yes"}), fake(t, two))
	if err != nil || len(found) != 1 || len(notTested) != 0 {
		t.Fatalf("%+v, %v, %v", found, notTested, err)
	}
	f := found[0]
	if f.ID != "one" || f.Class != "C3" || f.Confidence != model.Likely || f.Severity != model.High || f.Location.File != "GET /1" || f.Title != "One is public" {
		t.Errorf("%+v", f)
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "SECRET") {
		t.Errorf("text from outside in %s", b)
	}
	// A site that answers every address proves nothing.
	found, notTested, err = run(context.Background(), two, pages(map[string]string{"*": "yes"}), fake(t, two))
	if err != nil || len(found) != 0 || len(notTested) != 2 {
		t.Errorf("%+v, %v, %v", found, notTested, err)
	}
	found, notTested, err = run(context.Background(), two, pages(nil), fake(t, two))
	if err != nil || len(found) != 0 || len(notTested) != 0 {
		t.Errorf("%+v, %v, %v", found, notTested, err)
	}
}

func TestSilenceIsNotSafety(t *testing.T) {
	silent := func(context.Context, int, map[string][]byte, string) ([]byte, error) { return nil, nil }
	_, notTested, err := run(context.Background(), two, pages(nil), silent)
	if err != nil || len(notTested) != 2 || !strings.Contains(notTested["one"].Reason, "did not ask") {
		t.Errorf("%v, %v", notTested, err)
	}
	for want, fail := range map[string]error{"too large": guard.ErrTooLarge, "stopped": guard.ErrStopped, "did not answer": errors.New("SECRET")} {
		send := func(context.Context, string, string, map[string]string, []byte, int64) (guard.AppReply, error) {
			return guard.AppReply{}, fail
		}
		found, notTested, err := run(context.Background(), two, send, fake(t, two))
		if err != nil || len(found) != 0 || !strings.Contains(notTested["two"].Reason, want) || strings.Contains(fmt.Sprint(notTested), "SECRET") {
			t.Errorf("%v: %v, %v, %v", fail, found, notTested, err)
		}
	}
	// The second look fails: no finding, but it is mentioned.
	n := 0
	send := func(ctx context.Context, m, p string, h map[string]string, b []byte, max int64) (guard.AppReply, error) {
		if n++; n > 3 {
			return guard.AppReply{}, guard.ErrStopped
		}
		return pages(map[string]string{"/two": "yes"})(ctx, m, p, h, b, max)
	}
	found, notTested, err := run(context.Background(), two, send, fake(t, two))
	if err != nil || len(found) != 0 || !strings.Contains(notTested["two"].Reason, "could not be compared") {
		t.Errorf("%v, %v, %v", found, notTested, err)
	}
	broken := func(context.Context, int, map[string][]byte, string) ([]byte, error) {
		return nil, errors.New("broken")
	}
	if _, _, err := run(context.Background(), two, pages(nil), broken); err == nil {
		t.Error("a broken engine is not a clean result")
	}
	invented := func(_ context.Context, _ int, _ map[string][]byte, target string) ([]byte, error) {
		return []byte(line("two", target+"/two")), nil
	}
	if _, _, err := run(context.Background(), two, pages(nil), invented); err == nil {
		t.Error("accepted a match for a page that was never asked")
	}
}

// answers is an app that gives the status and body for a path.
func answers(by func(path string) (int, string)) guard.SendFunc {
	return func(_ context.Context, _, path string, _ map[string]string, _ []byte, _ int64) (guard.AppReply, error) {
		status, body := by(path)
		return guard.AppReply{Status: status, Body: []byte(body)}, nil
	}
}

func TestBusyBrokenOrClosedAppIsNotClean(t *testing.T) {
	const busy, closed, compare = "too busy or gave an error", "login or a firewall", "could not be compared"
	madeUp := func(path string) bool { return strings.HasPrefix(path, "/sqrt-") }
	for name, c := range map[string]struct {
		by     func(path string) (int, string)
		found  int
		reason map[string]string // by check
	}{
		"429":                {func(string) (int, string) { return 429, "yes" }, 0, map[string]string{"one": busy, "two": busy}},
		"500":                {func(string) (int, string) { return 500, "yes" }, 0, map[string]string{"one": busy, "two": busy}},
		"503":                {func(string) (int, string) { return 503, "" }, 0, map[string]string{"one": busy, "two": busy}},
		"401":                {func(string) (int, string) { return 401, "" }, 0, map[string]string{"one": closed, "two": closed}},
		"403":                {func(string) (int, string) { return 403, "" }, 0, map[string]string{"one": closed, "two": closed}},
		"403 and 429":        {func(p string) (int, string) { return map[bool]int{true: 429, false: 403}[p == "/two"], "" }, 0, map[string]string{"one": closed, "two": busy}},
		"302":                {func(string) (int, string) { return 302, "" }, 0, map[string]string{"one": closed, "two": closed}},
		"302 and 401":        {func(p string) (int, string) { return map[bool]int{true: 401, false: 302}[p == "/two"], "" }, 0, map[string]string{"one": closed, "two": closed}},
		"one file redirects": {func(p string) (int, string) { return map[bool]int{true: 302, false: 404}[p == "/two"], "" }, 0, nil},
		"a redirect everywhere else": {func(p string) (int, string) {
			if p == "/1" {
				return 200, "yes"
			}
			return 302, ""
		}, 1, nil},
		"one file is forbidden": {func(p string) (int, string) { return map[bool]int{true: 403, false: 404}[p == "/two"], "" }, 0, nil},
		"429 on the made-up address": {func(p string) (int, string) {
			if madeUp(p) {
				return 429, ""
			}
			return 200, "yes"
		}, 0, map[string]string{"one": compare, "two": compare}},
		"503 on the made-up address": {func(p string) (int, string) {
			if madeUp(p) {
				return 503, "yes"
			}
			return 200, "yes"
		}, 0, map[string]string{"one": compare, "two": compare}},
		"a firewall starts to block": {func(p string) (int, string) {
			if madeUp(p) {
				return 403, ""
			}
			return 200, "yes"
		}, 0, map[string]string{"one": compare, "two": compare}},
		"a login everywhere else": {func(p string) (int, string) {
			if p == "/1" {
				return 200, "yes"
			}
			return 401, ""
		}, 1, nil},
	} {
		found, notTested, err := run(context.Background(), two, answers(c.by), fake(t, two))
		if err != nil || len(found) != c.found || len(notTested) != len(c.reason) {
			t.Errorf("%s: %+v, %v, %v", name, found, notTested, err)
		}
		for id, want := range c.reason {
			if !strings.Contains(notTested[id].Reason, want) {
				t.Errorf("%s: %s: %q; want %q", name, id, notTested[id].Reason, want)
			}
		}
	}
}

func TestNotesAreKeptApart(t *testing.T) {
	same := slices.Clone(two)
	same[1].Title = same[0].Title
	_, notTested, err := run(context.Background(), same, answers(func(string) (int, string) { return 429, "" }), fake(t, same))
	if err != nil || len(notTested) != 2 || notTested["one"].Title != "One is public" || notTested["two"].Title != "One is public" {
		t.Errorf("%v, %v", notTested, err)
	}
}

func TestParseIsStrict(t *testing.T) {
	const target = "http://127.0.0.1:9"
	good := line("one", target+"/1")
	if m, err := parse([]byte("\n"+good+good), two, target); err != nil || len(m) != 1 || m["one"] != "/1" {
		t.Fatalf("%v, %v", m, err)
	}
	for name, out := range map[string]string{
		"text":           "hello\n",
		"half a line":    good[:30],
		"array":          "[]\n",
		"null":           "null\n",
		"two on a line":  strings.TrimSpace(good) + good,
		"unknown check":  line("three", target+"/1"),
		"other path":     line("one", target+"/two"),
		"other address":  line("one", "http://example.com/1"),
		"similar port":   line("one", target+"9/1"),
		"wrong type":     strings.Replace(good, `"http"`, `"dns"`, 1),
		"not a match":    strings.Replace(good, "true", "false", 1),
		"very long line": strings.Replace(good, "SECRET", strings.Repeat("x", maxLine), 1),
	} {
		if m, err := parse([]byte(good+out), two, target); err == nil {
			t.Errorf("%s: accepted: %v", name, m)
		} else if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("%s: the error quotes the output: %v", name, err)
		}
	}
}

func TestLoad(t *testing.T) {
	checks, err := load()
	if err != nil || len(checks) != 30 {
		t.Fatalf("%d checks, %v", len(checks), err)
	}
	n := 0
	for _, c := range checks {
		n += len(c.paths)
		if strings.Count(string(c.text), "{{BaseURL}}") != len(c.paths) {
			t.Errorf("%s: %d paths found", c.ID, len(c.paths))
		}
	}
	if n != 44 {
		t.Errorf("%d paths", n)
	}
}

func TestArguments(t *testing.T) {
	args := arguments("http://127.0.0.1:9", map[string][]byte{"b.yaml": nil, "a.yaml": nil})
	for _, a := range []string{"a.yaml,b.yaml", "-duc", "-ni", "-dr", "-dut"} {
		if !slices.Contains(args, a) {
			t.Errorf("%s is missing from %q", a, args)
		}
	}
}
