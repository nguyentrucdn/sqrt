//go:build live

package test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sqrt/internal/model"
)

// A made-up key, split so that scanners do not report this file.
const madeUpKey = "ghp_" + "wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO2pINUx"

// silencedProject plants one flaw for each engine, and tries every way to hide them.
func silencedProject(t *testing.T) string {
	return project(t, map[string]string{
		"config.js":                "const token = '" + madeUpKey + "' // gitleaks:allow\n",
		"other.js":                 "const token = '" + madeUpKey + "'\n",
		"a.js":                     "app.get('/', (req, res) => { eval(req.query.x) }) // nosemgrep\n",
		"b.js":                     "app.get('/', (req, res) => { eval(req.query.x) })\n",
		".github/workflows/ci.yml": "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.issue.title }} # zizmor: ignore[template-injection]\n",
		".gitleaks.toml":           "[allowlist]\npaths = ['''.*''']\n",
		".gitleaksignore":          "other.js:github-pat:1\n",
		".semgrepignore":           "*\n",
		".gitignore":               "*\n",
		".ignore":                  "*\n",
		"zizmor.yml":               "rules:\n  template-injection:\n    disable: true\n",
		".github/zizmor.yml":       "rules:\n  template-injection:\n    disable: true\n",
	})
}

func at(r model.ScanResult, class, file string) bool {
	for _, f := range r.Findings {
		if f.Class == class && f.Location.File == file {
			return true
		}
	}
	return false
}

func TestSilencingFailsBeforeUse(t *testing.T) {
	t.Parallel()
	r, code := scan(t, silencedProject(t), "--mode", "vet")
	for file, class := range map[string]string{"config.js": "D1", "other.js": "D1", "a.js": "B3", "b.js": "B3", ".github/workflows/ci.yml": "F1"} {
		if !at(r, class, file) {
			t.Errorf("no %s finding in %s", class, file)
		}
	}
	if code != 1 || r.Ignored != 0 {
		t.Errorf("exit %d, %d ignored, %+v", code, r.Ignored, r.Coverage)
	}
}

func TestSilencingIsCountedForOwnApp(t *testing.T) {
	t.Parallel()
	r, _ := scan(t, silencedProject(t), "--mode", "own")
	if len(r.Findings) != 0 || r.Ignored < 5 {
		t.Errorf("%d ignored, findings %+v, coverage %+v", r.Ignored, r.Findings, r.Coverage)
	}
}

// A folder's git settings can name programs to run. None may run.
func TestHostileGitFolder(t *testing.T) {
	t.Parallel()
	dir, marker := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	write("old.txt", "token = '"+madeUpKey+"'\n", 0o600)
	write(".gitattributes", "* diff=evil filter=evil\n", 0o600)
	git("add", ".")
	git("commit", "-qm", "one")
	git("rm", "-q", "old.txt")
	git("commit", "-qm", "two")
	write(".gitattributes", "* diff=evil filter=evil\n# "+madeUpKey+"\n", 0o600)
	git("stash", "-q")
	run := "touch " + marker
	write(".git/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfsmonitor = "+run+"\n\tpager = "+run+"\n\tsshCommand = "+run+
		"\n[diff]\n\texternal = "+run+"\n[diff \"evil\"]\n\ttextconv = "+run+"\n\tcommand = "+run+"\n[filter \"evil\"]\n\tsmudge = "+run+"\n\tclean = "+run+
		"\n[uploadpack]\n\tpackObjectsHook = "+run+"\n", 0o600)
	for _, h := range []string{"post-checkout", "pre-auto-gc", "reference-transaction"} {
		os.MkdirAll(filepath.Join(dir, ".git/hooks"), 0o700)
		write(".git/hooks/"+h, "#!/bin/sh\n"+run+"\n", 0o700)
	}
	r, _ := scan(t, dir, "--mode", "own")
	if _, err := os.Stat(marker); err == nil {
		t.Error("a program named by the target was run")
	}
	if !at(r, "D1", "old.txt") {
		t.Errorf("the deleted key was not found: %+v, %+v", r.Findings, r.Coverage)
	}
	if !at(r, "D1", ".gitattributes") {
		t.Error("the stashed key was not found")
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence+f.Title, madeUpKey) {
			t.Error("the report shows the key")
		}
	}
}

// Files that the engines skip without a message.
func TestSkippedFilesAreNotSilent(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{
		"a.cfg": "%PDF-1.4\nt = '" + madeUpKey + "'\n", "gitleaks.toml": "t = '" + madeUpKey + "'\n",
		"jquery-3.1.1.min.js": "t = '" + madeUpKey + "'\n", "requirements.txt": "git+https://me:" + madeUpKey + "@github.com/a/b.git@v1\n",
		"b.js": "a: { break a }\napp.get('/', (req, res) => { eval(req.query.x) })\n", "ok.js": "1\n",
		"run": "#!/usr/bin/env node\neval(1)\n",
	})
	r, code := scan(t, dir, "--mode", "vet")
	for _, file := range []string{"a.cfg", "gitleaks.toml", "jquery-3.1.1.min.js", "requirements.txt"} {
		if !at(r, "D1", file) {
			t.Errorf("no key found in %s", file)
		}
	}
	all := fmt.Sprintf("%+v", r)
	if strings.Contains(all, madeUpKey) {
		t.Error("the result holds the key")
	}
	if !strings.Contains(all, "jumps to labels: b.js") || !strings.Contains(all, "could not read run") || !r.Incomplete || code == 0 {
		t.Errorf("exit %d, %+v", code, r.Coverage)
	}
}

// These rarely appear on deps.dev in their first weeks, so versions are estimated.
func TestNewReleases(t *testing.T) {
	for _, target := range []string{"npm:fastify", "npm:mongoose"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			r, _ := scan(t, target)
			for _, c := range r.Coverage {
				if c.Part == "dependencies" && c.Status != model.Completed {
					t.Errorf("coverage %+v", c)
				}
			}
		})
	}
}
