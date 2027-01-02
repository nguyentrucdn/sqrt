package attack

import (
	"context"
	"strings"
	"testing"

	"sqrt/internal/model"
)

func runExposure(t *testing.T, handle func(Request) Reply) []model.Finding {
	t.Helper()
	a := &app{handle: handle, hits: map[string]bool{}}
	found, _ := RunExposure(context.Background(), a.send)
	return found
}

func TestExposure(t *testing.T) {
	gitConfig := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@x\n"
	vuln := func(r Request) Reply {
		switch r.Path {
		case "/.git/config":
			return html(200, gitConfig)
		case "/debug/vars":
			return html(200, `{"cmdline":["/app"],"memstats":{"Alloc":123}}`)
		default:
			return html(404, "not found")
		}
	}
	found := runExposure(t, vuln)
	if has(found, "C3") != model.Confirmed || has(found, "C1") != model.Confirmed {
		t.Errorf("vulnerable: %q", ids(found))
	}
	// Only one git finding even though two git paths are checked.
	n := 0
	for _, f := range found {
		if f.ID == "exposed-git" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("git reported %d times", n)
	}

	safe := func(r Request) Reply { return html(404, "not found") }
	if found := runExposure(t, safe); len(found) != 0 {
		t.Errorf("safe: %q", ids(found))
	}

	// A catch-all site that returns the same page for everything must not be flagged.
	catchAll := func(r Request) Reply { return html(200, "<html>welcome</html>") }
	if found := runExposure(t, catchAll); len(found) != 0 {
		t.Errorf("catch-all: %q", ids(found))
	}

	// A catch-all that even echoes a git-like body everywhere is caught by the control path.
	echoGit := func(r Request) Reply { return html(200, gitConfig) }
	if found := runExposure(t, echoGit); len(found) != 0 {
		t.Errorf("git everywhere: %q", ids(found))
	}
}

func TestEnvNeedsSeveralLines(t *testing.T) {
	// A single capitalised line is not enough to call it an env file.
	one := func(r Request) Reply {
		if r.Path == "/.env" {
			return html(200, "HELLO=world and nothing else here")
		}
		return html(404, "no")
	}
	if found := runExposure(t, one); has(found, "C3") != "" {
		t.Errorf("one line flagged: %q", ids(found))
	}
	real := func(r Request) Reply {
		if strings.HasPrefix(r.Path, "/.env") && !strings.Contains(r.Path, "sqrt") {
			return html(200, "DB_HOST=localhost\nDB_PASSWORD=secret\nAPI_KEY=abc\n")
		}
		return html(404, "no")
	}
	if found := runExposure(t, real); has(found, "C3") != model.Confirmed {
		t.Errorf("real env missed: %q", ids(found))
	}
}

func TestExposureIsStrict(t *testing.T) {
	for path, body := range map[string]string{
		"/.git/config": "[core concepts](/a)\n[remote work](/b)\n",
		"/.env":        "<html><body>\nTODO=fix this\nNOTE=later\n</body></html>",
		"/.DS_Store":   "Welcome to Bud1 brewery",
	} {
		page := func(r Request) Reply {
			if r.Path == path {
				return html(200, body)
			}
			return html(404, "no")
		}
		if found := runExposure(t, page); len(found) != 0 {
			t.Errorf("%s: %q", path, ids(found))
		}
	}
	for path, body := range map[string]string{"/.DS_Store": "\x00\x00\x00\x01Bud1\x00\x00", "/.env": "# settings\nexport DB_HOST=db\n\nDB_PASSWORD='x'\n"} {
		page := func(r Request) Reply {
			if r.Path == path {
				return html(200, body)
			}
			return html(404, "no")
		}
		if found := runExposure(t, page); len(found) != 1 {
			t.Errorf("%s missed: %q", path, ids(found))
		}
	}
}
