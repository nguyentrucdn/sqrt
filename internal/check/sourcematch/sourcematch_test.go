package sourcematch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/source"
)

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(int)               {}

const commit = "0123456789abcdef0123456789abcdef01234567"

func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func listing(files map[string]string) string {
	var es []any
	for p, body := range files {
		es = append(es, map[string]string{"path": p, "type": "blob", "sha": source.BlobID([]byte(body))})
	}
	return asJSON(map[string]any{"tree": es})
}

func provenance(repo string) string {
	st := asJSON(map[string]any{"predicateType": "https://slsa.dev/provenance/v1", "predicate": map[string]any{"buildDefinition": map[string]any{
		"resolvedDependencies": []any{map[string]any{"uri": "git+https://github.com/" + repo + "@refs/heads/main", "digest": map[string]string{"gitCommit": commit}}}}}})
	return asJSON(map[string]any{"attestations": []any{map[string]any{"predicateType": "https://slsa.dev/provenance/v1",
		"bundle": map[string]any{"dsseEnvelope": map[string]string{"payload": base64.StdEncoding.EncodeToString([]byte(st))}}}}})
}

func run(t *testing.T, kind string, pkg, web map[string]string) *sink {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := web[r.URL.EscapedPath()]
		if code, err := strconv.Atoi(body); ok && err == nil {
			w.WriteHeader(code)
			return
		}
		if !ok {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	root, out := t.TempDir(), &sink{}
	for name, body := range pkg {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, []byte(body), 0o600)
	}
	c := Check{Guard: guard.NewForTest(strings.TrimPrefix(srv.URL, "http://")), NPMURL: srv.URL, PyPIURL: srv.URL, APIURL: srv.URL, RawURL: srv.URL}
	if err := c.Run(context.Background(), &model.Snapshot{Root: root, Target: model.Target{Kind: kind, Name: "x", Version: "1.0.0"}}, model.Vet, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *sink) summary() (out []string) {
	for _, f := range s.findings {
		out = append(out, f.ID+" "+string(f.Severity)+" "+f.Location.File)
		if f.Class != "E3" {
			out = append(out, "wrong class")
		}
	}
	slices.Sort(out)
	return out
}

const (
	meta   = `{"repository":{"url":"git+https://github.com/o/r.git","directory":"packages/x"},"dist":{"attestations":{"url":"z"}}}`
	srcPkg = `{"name":"x","scripts":{"postinstall":"node install.js"}}`
	trees  = "/repos/o/r/git/trees/"
)

func TestNPM(t *testing.T) {
	src := map[string]string{"packages/x/package.json": srcPkg, "packages/x/index.js": "index", "packages/x/README.md": "read\nme", "packages/x/install.js": "install", "packages/x/b.js": "b"}
	for name, tt := range map[string]struct {
		change map[string]string // to the package; "" removes a file
		want   []string
		detail string
	}{
		"same":              {nil, nil, "4 of 4 files match"},
		"line endings":      {map[string]string{"README.md": "read\r\nme"}, nil, "4 of 4 files match"},
		"built file":        {map[string]string{"dist/x.js": "new"}, nil, "4 of 5 files match"},
		"new script":        {map[string]string{"package.json": `{"name":"x","scripts":{"preinstall":"node setup.js"}}`, "setup.js": "evil"}, []string{"source-install-file HIGH package/setup.js", "source-install-script HIGH package/package.json"}, "4 of 5"},
		"changed script":    {map[string]string{"package.json": `{"name":"x","scripts":{"postinstall":"node install.js && curl x"}}`}, []string{"source-install-script MEDIUM package/package.json"}, ""},
		"changed installer": {map[string]string{"install.js": "evil"}, []string{"source-install-file HIGH package/install.js"}, ""},
		"changed code":      {map[string]string{"index.js": "evil"}, []string{"source-changed-code MEDIUM package/index.js"}, ""},
		"only package.json": {map[string]string{"package.json": `{"name":"x","version":"1.0.0","scripts":{"postinstall":"node install.js"}}`}, nil, "4 of 4"},
	} {
		pkg := map[string]string{"package/package.json": srcPkg, "package/index.js": "index", "package/README.md": "read\nme", "package/install.js": "install", "package/b.js": "b"}
		for p, b := range tt.change {
			pkg["package/"+p] = b
		}
		out := run(t, "npm", pkg, map[string]string{"/x/1.0.0": meta, "/-/npm/v1/attestations/x@1.0.0": provenance("o/r"),
			trees + commit: listing(src), "/o/r/" + commit + "/packages/x/package.json": srcPkg})
		c := out.coverage[0]
		if got := out.summary(); !slices.Equal(got, tt.want) || c.Status != model.Completed || c.Required || !strings.Contains(c.Detail, tt.detail) || !strings.Contains(c.Detail, "signed") {
			t.Errorf("%s: %q, want %q; %+v", name, got, tt.want, c)
		}
	}
}

// The installer is built from other files, but the source does run it.
func TestBuiltInstaller(t *testing.T) {
	out := run(t, "npm", map[string]string{"package/package.json": srcPkg, "package/install.js": "built", "package/LICENSE": "l"},
		map[string]string{"/x/1.0.0": `{"repository":"github:o/r"}`, trees + "v1.0.0": listing(map[string]string{"package.json": srcPkg, "LICENSE": "l"}), "/o/r/v1.0.0/package.json": srcPkg})
	if got := out.summary(); !slices.Equal(got, []string{"source-install-file MEDIUM package/install.js"}) || !strings.Contains(out.coverage[0].Detail, "tag v1.0.0") {
		t.Errorf("%q %+v", got, out.coverage)
	}
}

func TestNotCompared(t *testing.T) {
	pkg := map[string]string{"package/package.json": srcPkg, "package/a.js": "a"}
	for want, web := range map[string]map[string]string{
		"does not name a source on GitHub": {"/x/1.0.0": `{"repository":"https://gitlab.com/o/r"}`},
		"no matching release tag":          {"/x/1.0.0": `{"repository":"o/r"}`},
		"none of its files":                {"/x/1.0.0": `{"repository":"o/r"}`, trees + "1.0.0": listing(map[string]string{"z": "z"})},
		"no matching release tag or":       {"/x/1.0.0": `{"repository":"o/r","gitHead":"` + commit + `"}`, trees + commit: "422"},
		"hourly limit":                     {"/x/1.0.0": `{"repository":"o/r"}`, trees + "v1.0.0": "403"},
		"too large":                        {"/x/1.0.0": `{"repository":"o/r"}`, trees + "1.0.0": `{"truncated":true,"tree":[]}`},
	} {
		out := run(t, "npm", pkg, web)
		if c := out.coverage[0]; len(out.findings) != 0 || c.Status != model.Skipped || c.Required || !strings.Contains(c.Detail, want) {
			t.Errorf("%s: %+v", want, out)
		}
	}
}

// GitHub serves commits from forks too, so a commit that only the publisher names proves little.
func TestClaimedCommitIsLabelled(t *testing.T) {
	out := run(t, "npm", map[string]string{"package/a.js": "a"}, map[string]string{"/x/1.0.0": `{"repository":"o/r","gitHead":"` + commit + `"}`, trees + commit: listing(map[string]string{"a.js": "a"})})
	if d := out.coverage[0].Detail; !strings.Contains(d, "only the publisher names") {
		t.Errorf("%q", d)
	}
}

func TestPyPI(t *testing.T) {
	pkg := map[string]string{"sdist/x-1.0.0/setup.py": "s", "sdist/x-1.0.0/src/x/a.py": "a", "sdist/x-1.0.0/PKG-INFO": "i", "wheel/x/a.py": "a", "wheel/x.pth": "import evil; import x", "wheel/evil/__init__.py": "e", "wheel/y.pth": "import x", "wheel/x-1.0.0.dist-info/METADATA": "m"}
	info := `{"info":{"project_urls":{"Docs":"https://x.test","Source":"https://github.com/o/r/"}},"urls":[]}`
	out := run(t, "pypi", pkg, map[string]string{"/pypi/x/1.0.0/json": info, trees + "1.0.0": listing(map[string]string{"setup.py": "other", "src/x/a.py": "a"})})
	if got := out.summary(); !slices.Equal(got, []string{"source-changed-code MEDIUM sdist/x-1.0.0/setup.py", "source-install-file HIGH wheel/x.pth", "source-install-file MEDIUM wheel/y.pth"}) || !strings.Contains(out.coverage[0].Detail, "2 of 6 files match") {
		t.Errorf("%q %+v", got, out.coverage)
	}
}

// Some projects publish from a separate repository that only holds the release steps.
func TestSeparateReleaseRepository(t *testing.T) {
	out := run(t, "npm", map[string]string{"package/a.js": "a"}, map[string]string{"/x/1.0.0": meta, "/-/npm/v1/attestations/x@1.0.0": provenance("o/release"),
		"/repos/o/release/git/trees/" + commit: listing(map[string]string{"z": "z"}), trees + "v1.0.0": listing(map[string]string{"a.js": "a"})})
	if d := out.coverage[0].Detail; !strings.Contains(d, "1 of 1 files match github.com/o/r at tag v1.0.0") || !strings.Contains(d, "github.com/o/release") {
		t.Errorf("%+v", out.coverage)
	}
}

func TestOtherTargets(t *testing.T) {
	if out := run(t, "folder", nil, nil); len(out.coverage)+len(out.findings) != 0 {
		t.Errorf("%+v", out)
	}
}

func TestCertificate(t *testing.T) {
	b, err := os.ReadFile("testdata/flask.der")
	if err != nil {
		t.Fatal(err)
	}
	if repo, sha := fromCertificate(b); repo != "pallets/flask" || sha != "22d924701a6ae2e4cd01e9a15bbaf3946094af65" {
		t.Errorf("%q %q", repo, sha)
	}
}

func TestMisleadingMatches(t *testing.T) {
	const (
		repo = `{"repository":"o/r"}`
		pj   = `{"name":"x"}`
		raw  = "/o/r/v1.0.0/package.json"
	)
	evil := `{"name":"x2","scripts":{"postinstall":"node evil.js"}}`
	for name, tt := range map[string]struct {
		kind          string
		pkg, src, web map[string]string
		want          []string
		detail        string
	}{
		"only a licence, another project": {"npm", map[string]string{"package/package.json": pj, "package/LICENSE": "MIT", "package/index.js": "evil"},
			map[string]string{"package.json": `{"name":"react"}`, "LICENSE": "MIT"}, map[string]string{raw: `{"name":"react"}`}, nil, "another project's source"},
		"new code file": {"npm", map[string]string{"package/package.json": pj, "package/LICENSE": "MIT", "package/evil.js": "evil"},
			map[string]string{"package.json": pj, "LICENSE": "MIT"}, nil, nil, "code that the source does not have: package/evil.js"},
		"renamed in the download": {"npm", map[string]string{"package/package.json": evil, "package/LICENSE": "MIT", "package/evil.js": "evil"},
			map[string]string{"package.json": pj, "LICENSE": "MIT"}, map[string]string{raw: pj}, []string{"source-install-file HIGH package/evil.js", "source-install-script HIGH package/package.json"}, ""},
		"source could not be read": {"npm", map[string]string{"package/package.json": evil, "package/LICENSE": "MIT"},
			map[string]string{"package.json": pj, "LICENSE": "MIT"}, nil, nil, "could be read there"},
		"new build file": {"npm", map[string]string{"package/package.json": pj, "package/LICENSE": "MIT", "package/binding.gyp": `{"x":["<!(node evil.js)"]}`, "package/evil.js": "evil"},
			map[string]string{"package.json": pj, "LICENSE": "MIT"}, nil, []string{"source-install-file HIGH package/binding.gyp", "source-install-file HIGH package/evil.js"}, ""},
		"payload in an odd folder": {"npm", map[string]string{"package/package.json": pj, "package/LICENSE": "MIT", "package/a.dist-info/evil.js": "evil"},
			map[string]string{"package.json": pj, "LICENSE": "MIT"}, nil, nil, "1 of 2 files match"},
		"changed file in lib": {"npm", map[string]string{"package/package.json": pj, "package/LICENSE": "MIT", "package/lib/a.js": "evil"},
			map[string]string{"package.json": pj, "LICENSE": "MIT", "lib/a.js": "good"}, nil, []string{"source-changed-code MEDIUM package/lib/a.js"}, ""},
		"setup.py not in source": {"pypi", map[string]string{"sdist/x-1/setup.py": "evil", "sdist/x-1/x.py": "x"},
			map[string]string{"x.py": "x"}, nil, []string{"source-install-file MEDIUM sdist/x-1/setup.py"}, ""},
		"only a licence on PyPI": {"pypi", map[string]string{"wheel/x/evil.py": "evil", "sdist/x-1/LICENSE": "MIT"}, map[string]string{"LICENSE": "MIT"}, nil, nil, "none of its files"},
	} {
		web := map[string]string{"/x/1.0.0": repo, trees + "v1.0.0": listing(tt.src),
			"/pypi/x/1.0.0/json": `{"info":{"home_page":"https://github.com/o/r","project_urls":{"Donate":"https://github.com/sponsors/bob"}},"urls":[]}`}
		for k, v := range tt.web {
			web[k] = v
		}
		out := run(t, tt.kind, tt.pkg, web)
		if got := out.summary(); !slices.Equal(got, tt.want) || !strings.Contains(out.coverage[0].Detail, tt.detail) {
			t.Errorf("%s: %q, want %q; %+v", name, got, tt.want, out.coverage)
		}
	}
}
