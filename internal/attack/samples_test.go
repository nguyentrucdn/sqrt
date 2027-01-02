package attack

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"strings"
	"testing"

	"sqrt/internal/model"
)

// These mistakes were found with the sample apps in test/testdata/apps.

// at runs every test on one query input, as sqrt test does with a route and its example.
func at(path, name, value string, handle func(Request) Reply) []model.Finding {
	a := &app{handle: handle, hits: map[string]bool{}}
	found, _ := Run(context.Background(), a.send, Spot{Base: Request{Method: "GET", Path: path}, In: q(name), Value: value}, a)
	return found
}

func plain(status int, body string) Reply {
	return Reply{Status: status, Body: []byte(body), Headers: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}}
}

func TestTheNormalRequestHoldsTheExample(t *testing.T) {
	rows := strings.Repeat("row ", 40)
	shop := func(r Request) Reply {
		if v := attacked(r, "q"); v == "" || strings.Contains(v, "'1'='2") {
			return html(200, "nothing")
		}
		return html(200, rows)
	}
	if found := at("/search", "q", "tea", shop); has(found, "B1") != model.Confirmed {
		t.Errorf("%q", ids(found))
	}
}

func TestSQLProofAfterAnError(t *testing.T) {
	rows := strings.Repeat("row ", 40)
	shop := func(r Request) Reply {
		v := attacked(r, "q")
		switch {
		case strings.Count(v, "'")%2 == 1:
			return html(500, "sqlite3.OperationalError: unrecognized token")
		case strings.Contains(v, "'1'='2"):
			return html(200, "")
		}
		return html(200, rows)
	}
	if found := at("/search", "q", "tea", shop); ids(found) != "B1:CONFIRMED" {
		t.Errorf("%q", ids(found))
	}
}

// A search often puts the term between percent signs: name LIKE '%tea%'. The Python
// sample does this with a real database.
func TestSQLInjectionInsideLike(t *testing.T) {
	shop := func(r Request) Reply {
		switch attacked(r, "q") {
		case "tea", "tea%' AND '1'='1' AND '%'='":
			return html(200, strings.Repeat("row ", 40))
		}
		return html(200, "")
	}
	if found := at("/search", "q", "tea", shop); has(found, "B1") != model.Confirmed {
		t.Errorf("%q", ids(found))
	}
}

// A short answer, such as one row, differs by a few bytes only.
func TestSQLInjectionWithAShortAnswer(t *testing.T) {
	shop := func(r Request) Reply {
		if strings.Contains(attacked(r, "q"), "'1'='2") {
			return html(200, "[]")
		}
		return html(200, `[["tea",4]]`)
	}
	if found := at("/search", "q", "tea", shop); has(found, "B1") != model.Confirmed {
		t.Errorf("%q", ids(found))
	}
	// Two servers that take turns are not a database that answers a condition.
	for _, longer := range []string{"", strings.Repeat("row ", 40)} {
		for skip := range 2 {
			n := skip
			turns := func(Request) Reply {
				if n++; n%2 == 0 {
					return html(200, "from server 1")
				}
				return html(200, "from server two"+longer)
			}
			if found := at("/search", "q", "tea", turns); has(found, "B1") != "" {
				t.Errorf("taking turns: %q", ids(found))
			}
		}
	}
}

func TestPlainTextIsNotAPage(t *testing.T) {
	for kind, want := range map[string]model.Confidence{"text/plain; charset=utf-8": "", "text/csv": "", "application/json": "",
		"text/html": model.Likely, "image/svg+xml": model.Likely, "application/xhtml+xml": model.Likely, "": model.Likely} {
		echo := func(r Request) Reply {
			return Reply{Status: 200, Body: []byte(attacked(r, "q")), Headers: http.Header{"Content-Type": {kind}}}
		}
		if found := at("/page", "q", "hi", echo); has(found, "B4") != want {
			t.Errorf("%q: %q", kind, ids(found))
		}
	}
}

func TestRedirectToAPageOfItsOwn(t *testing.T) {
	to := func(make func(next string) string) func(Request) Reply {
		return func(r Request) Reply {
			return Reply{Status: 302, Headers: http.Header{"Location": {make(attacked(r, "next"))}}}
		}
	}
	for name, safe := range map[string]func(string) string{
		"encoded": func(s string) string { return "/leaving?to=" + url.QueryEscape(s) },
		"raw":     func(s string) string { return "/leaving?to=" + s },
		"path":    func(s string) string { return "https://shop.example/out/" + s },
	} {
		if found := at("/go", "next", "/home", to(safe)); has(found, "B12") != "" {
			t.Errorf("%s: %q", name, ids(found))
		}
	}
	for name, open := range map[string]func(string) string{
		"as sent":  func(s string) string { return s },
		"no check": func(s string) string { return strings.Replace(s, "http:", "HTTPS:", 1) + "?from=shop" },
	} {
		if found := at("/go", "next", "/home", to(open)); has(found, "B12") != model.Confirmed {
			t.Errorf("%s: %q", name, ids(found))
		}
	}
}

func TestPathTraversalFromADeepFolder(t *testing.T) {
	shop := func(r Request) Reply {
		file := path.Join("/private/var/folders/5f/long-name/T/shop/releases/42/public/files", attacked(r, "name"))
		if file == "/etc/passwd" {
			return plain(200, "root:*:0:0:System Administrator:/var/root:/bin/sh\n")
		}
		return plain(404, "no such file")
	}
	if found := at("/file", "name", "notes.txt", shop); has(found, "B6") != model.Confirmed {
		t.Errorf("%q", ids(found))
	}
}

func TestErrorLeakCausedByATest(t *testing.T) {
	const trace = "Traceback (most recent call last):\n  File \"/srv/shop/app.py\", line 7, in item\nValueError: invalid literal"
	item := func(bad string) func(Request) Reply {
		return func(r Request) Reply {
			if attacked(r, "id") == "7" {
				return plain(200, "blue teapot")
			}
			return plain(500, bad)
		}
	}
	if found := at("/item", "id", "7", item(trace)); ids(found) != "C6:LIKELY" || found[0].Location.File != "GET /item" {
		t.Errorf("%+v", found)
	}
	if found := at("/item", "id", "7", item("something went wrong")); len(found) != 0 {
		t.Errorf("%+v", found)
	}
	lesson := func(Request) Reply { return plain(200, trace) } // a page about errors
	if found := at("/lesson", "id", "7", lesson); len(found) != 0 {
		t.Errorf("%+v", found)
	}
}
