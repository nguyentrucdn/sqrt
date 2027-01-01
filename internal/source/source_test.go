package source

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// fake serves fixed responses by escaped path and records every request.
type fake struct {
	URL      string
	Guard    *guard.Guard
	routes   map[string][]byte
	requests []string
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{routes: map[string][]byte{}}
	var mu sync.Mutex // requests can arrive together
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		f.requests = append(f.requests, r.URL.EscapedPath())
		mu.Unlock()
		b, ok := f.routes[r.URL.EscapedPath()]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	f.URL = s.URL
	f.Guard = guard.NewForTest(strings.TrimPrefix(s.URL, "http://"))
	t.Setenv("TMPDIR", t.TempDir())
	return f
}

func (f *fake) json(path string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	f.routes[path] = b
}

func noTempLeft(t *testing.T) {
	t.Helper()
	if es, _ := os.ReadDir(os.Getenv("TMPDIR")); len(es) != 0 {
		t.Errorf("temporary files remain: %v", es)
	}
}

func cleanup(t *testing.T, s *model.Snapshot) {
	t.Helper()
	if err := s.Cleanup(); err != nil {
		t.Error(err)
	}
	noTempLeft(t)
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

func TestFind(t *testing.T) {
	for ref, want := range map[string]string{
		"npm:x": "NPM", "npm:@s/x@1.0.0": "NPM", "pypi:x@1.0": "PyPI",
		"github.com/o/r": "GitHub", "https://github.com/o/r": "GitHub", "github.com/o/r/tree/main": "GitHub",
		"./github.com/o/r": "Folder", ".": "Folder", "my-app": "Folder",
	} {
		s, err := Find(ref, Default())
		if got := strings.TrimPrefix(fmt.Sprintf("%T", s), "source."); err != nil || got != want {
			t.Errorf("Find(%q) = %s, %v; want %s", ref, got, err, want)
		}
	}
	for _, ref := range []string{"ftp://x", "https://example.com/x", "gem:rails", ""} {
		if s, err := Find(ref, Default()); err == nil {
			t.Errorf("Find(%q) = %T; want an error", ref, s)
		}
	}
}

func TestDefaultMode(t *testing.T) {
	if DefaultMode("folder") != model.Own || DefaultMode("npm") != model.Vet {
		t.Error("folders should default to own, and remote targets to vet")
	}
}

func TestFolder(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
	s, err := Folder{}.Acquire(context.Background(), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Target.Kind != "folder" || s.Target.Name != filepath.Base(d) {
		t.Errorf("target = %+v", s.Target)
	}
	s.Cleanup()
	read(t, d, "f") // the user's files must survive cleanup
	for _, bad := range []string{filepath.Join(d, "f"), filepath.Join(d, "none")} {
		if _, err := (Folder{}).Acquire(context.Background(), bad, nil); err == nil {
			t.Errorf("Acquire(%q) succeeded; want an error", bad)
		}
	}
}

func npmMeta(f *fake, name, version string, tgz []byte) map[string]any {
	f.routes["/file.tgz"] = tgz
	sum := sha512.Sum512(tgz)
	return map[string]any{"name": name, "version": version, "dist": map[string]any{
		"tarball": f.URL + "/file.tgz", "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:])}}
}

func TestNPM(t *testing.T) {
	f := newFake(t)
	tgz := tarGz(t, entry{name: "package/index.js", body: "hi"})
	f.json("/@s%2Fx/latest", npmMeta(f, "@s/x", "1.2.3", tgz))
	s, err := NPM{f.URL}.Acquire(context.Background(), "npm:@s/x", f.Guard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Target.Kind != "npm" || s.Target.Name != "@s/x" || s.Target.Version != "1.2.3" {
		t.Errorf("target = %+v", s.Target)
	}
	if got := read(t, s.Root, "package/index.js"); got != "hi" {
		t.Errorf("index.js = %q", got)
	}
	cleanup(t, s)
}

func TestNPMVersion(t *testing.T) {
	f := newFake(t)
	f.json("/x/1.0.0", npmMeta(f, "x", "1.0.0", tarGz(t, entry{name: "package/a", body: "a"})))
	s, err := NPM{f.URL}.Acquire(context.Background(), "npm:x@1.0.0", f.Guard)
	if err != nil {
		t.Fatal(err)
	}
	cleanup(t, s)
}

func TestNPMWrongChecksum(t *testing.T) {
	f := newFake(t)
	m := npmMeta(f, "x", "1.0.0", tarGz(t, entry{name: "package/a", body: "a"}))
	f.routes["/file.tgz"] = tarGz(t, entry{name: "package/a", body: "changed"})
	f.json("/x/latest", m)
	_, err := NPM{f.URL}.Acquire(context.Background(), "npm:x", f.Guard)
	if err == nil || !strings.Contains(err.Error(), "checksum does not match") {
		t.Errorf("error = %v", err)
	}
	noTempLeft(t)
}

func TestNPMOldPackageWithShasumOnly(t *testing.T) {
	f := newFake(t)
	tgz := tarGz(t, entry{name: "package/a", body: "a"})
	m := npmMeta(f, "x", "1.0.0", tgz)
	sum := sha1.Sum(tgz)
	m["dist"] = map[string]any{"tarball": f.URL + "/file.tgz", "shasum": hex.EncodeToString(sum[:])}
	f.json("/x/latest", m)
	s, err := NPM{f.URL}.Acquire(context.Background(), "npm:x", f.Guard)
	if err != nil || !slices.Contains(s.Notes, NoteWeakChecksum) {
		t.Fatalf("snapshot %+v, error %v", s, err)
	}
	cleanup(t, s)

	m["dist"] = map[string]any{"tarball": f.URL + "/file.tgz"}
	f.json("/x/latest", m)
	if _, err := (NPM{f.URL}).Acquire(context.Background(), "npm:x", f.Guard); err == nil {
		t.Error("accepted a package with no checksum")
	}
}

func TestRejectsBadNamesBeforeAnyRequest(t *testing.T) {
	f := newFake(t)
	for _, ref := range []string{"npm:../x", "npm:x?y", "npm:x/y", "npm:@s", "npm:", "npm:x@1/2", "npm:x@",
		"pypi:../x", "pypi:x/y", "pypi:", "pypi:x@1?2",
		"github.com/o", "github.com/o/r/tree/main", "github.com/../r", "github.com/o/..", "github.com/o/r?x"} {
		s, err := Find(ref, []Source{NPM{f.URL}, PyPI{f.URL}, GitHub{f.URL, f.URL, f.URL}})
		if err != nil {
			t.Errorf("Find(%q): %v", ref, err)
			continue
		}
		if _, err := s.Acquire(context.Background(), ref, f.Guard); err == nil {
			t.Errorf("Acquire(%q) succeeded; want an error", ref)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("requests were sent: %v", f.requests)
	}
}

func TestNotFound(t *testing.T) {
	f := newFake(t)
	for ref, s := range map[string]Source{"npm:x": NPM{f.URL}, "pypi:x": PyPI{f.URL}, "github.com/o/r": GitHub{f.URL, f.URL, f.URL}} {
		_, err := s.Acquire(context.Background(), ref, f.Guard)
		if err == nil || err.Error() != "not found: "+ref || !errors.Is(err, guard.ErrNotFound) {
			t.Errorf("%s error = %v", ref, err)
		}
	}
	noTempLeft(t)
}

func TestPyPI(t *testing.T) {
	f := newFake(t)
	file := func(kind, name string, b []byte) map[string]any {
		f.routes["/"+name] = b
		sum := sha256.Sum256(b)
		return map[string]any{"packagetype": kind, "filename": name, "url": f.URL + "/" + name,
			"digests": map[string]string{"sha256": hex.EncodeToString(sum[:])}}
	}
	files := []any{
		file("bdist_wheel", "x-1.0-cp313-linux.whl", zipped(t, entry{name: "x/native.py", body: "n"})),
		file("bdist_wheel", "x-1.0-py3-none-any.whl", zipped(t, entry{name: "x/a.py", body: "wheel"})),
		file("sdist", "x-1.0.tar.gz", tarGz(t, entry{name: "x-1.0/setup.py", body: "sdist"})),
	}
	body := map[string]any{"info": map[string]string{"name": "X", "version": "1.0"}, "urls": files}
	f.json("/pypi/x/json", body)
	f.json("/pypi/x/1.0/json", body)
	for _, ref := range []string{"pypi:x", "pypi:x@1.0"} {
		s, err := PyPI{f.URL}.Acquire(context.Background(), ref, f.Guard)
		if err != nil {
			t.Fatal(err)
		}
		if s.Target.Version != "1.0" || s.Target.Name != "x" {
			t.Errorf("target = %+v", s.Target)
		}
		if read(t, s.Root, "sdist/x-1.0/setup.py") != "sdist" || read(t, s.Root, "wheel/x/a.py") != "wheel" {
			t.Error("wrong contents")
		}
		if len(s.Notes) != 0 || read(t, s.Root, "wheel-2/x/native.py") != "n" {
			t.Errorf("notes = %q", s.Notes)
		}
		cleanup(t, s)
	}

	f.routes["/x-1.0.tar.gz"] = []byte("changed")
	if _, err := (PyPI{f.URL}).Acquire(context.Background(), "pypi:x", f.Guard); err == nil || !strings.Contains(err.Error(), "checksum does not match") {
		t.Errorf("error = %v", err)
	}
	f.json("/pypi/x/json", map[string]any{"info": map[string]string{"version": "1.0"}, "urls": []any{}})
	if _, err := (PyPI{f.URL}).Acquire(context.Background(), "pypi:x", f.Guard); err == nil {
		t.Error("accepted a release with no files")
	}
	noTempLeft(t)
}

// blob returns a git tree entry for a file.
func blob(path, body string) map[string]any {
	sum := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(body), body)))
	return map[string]any{"path": path, "type": "blob", "mode": "100644", "sha": hex.EncodeToString(sum[:])}
}

func TestGitHub(t *testing.T) {
	f := newFake(t)
	sha := strings.Repeat("ab", 20)
	f.json("/repos/o/r/commits/HEAD", map[string]string{"sha": sha})
	f.json("/repos/o/r/git/trees/"+sha, map[string]any{"tree": []any{blob("main.go", "x")}})
	f.routes["/o/r/tar.gz/"+sha] = tarGz(t, entry{name: "r-" + sha + "/main.go", body: "x"})
	gh := GitHub{f.URL, f.URL, f.URL}
	for _, ref := range []string{"github.com/o/r", "https://github.com/o/r/", "https://github.com/o/r.git"} {
		s, err := gh.Acquire(context.Background(), ref, f.Guard)
		if err != nil {
			t.Fatal(err)
		}
		if s.Target.Commit != sha || s.Target.Name != "o/r" || len(s.Notes) != 0 {
			t.Errorf("snapshot = %+v", s)
		}
		read(t, s.Root, "main.go")
		cleanup(t, s)
	}
	f.json("/repos/o/r/commits/HEAD", map[string]string{"sha": "../../evil"})
	if _, err := gh.Acquire(context.Background(), "github.com/o/r", f.Guard); err == nil {
		t.Error("accepted a malformed commit ID")
	}
}

// .gitattributes can leave files out of GitHub's archive, or change them.
func TestGitHubRestoresHiddenDependencyFiles(t *testing.T) {
	f := newFake(t)
	sha := strings.Repeat("ab", 20)
	f.json("/repos/o/r/commits/HEAD", map[string]string{"sha": sha})
	sub := map[string]any{"path": "vendor/sub", "type": "commit", "mode": "160000", "sha": sha}
	link := map[string]any{"path": "yarn.lock", "type": "blob", "mode": "120000", "sha": sha}
	f.json("/repos/o/r/git/trees/"+sha, map[string]any{"tree": []any{
		blob("main.go", "x"), blob("a b/package-lock.json", "real"), blob("package.json", "original"),
		blob("docs/x.md", "x"), blob("gone/yarn.lock", "x"), blob(".github/workflows/ci.yml", "w"), blob("src/server.js", "js"), blob("gone/a.py", "x"), blob("tests/a.py", "x"), blob("../evil/package.json", "x"), sub, link,
	}})
	f.routes["/o/r/tar.gz/"+sha] = tarGz(t, entry{name: "r/main.go", body: "x"}, entry{name: "r/package.json", body: "changed"}, entry{name: "r/yarn.lock", link: "x"})
	f.routes["/o/r/"+sha+"/a%20b/package-lock.json"] = []byte("real")
	f.routes["/o/r/"+sha+"/package.json"] = []byte("original")
	f.routes["/o/r/"+sha+"/.github/workflows/ci.yml"] = []byte("w")
	f.routes["/o/r/"+sha+"/src/server.js"] = []byte("js")
	s, err := GitHub{f.URL, f.URL, f.URL}.Acquire(context.Background(), "github.com/o/r", f.Guard)
	if err != nil {
		t.Fatal(err)
	}
	if read(t, s.Root, "a b/package-lock.json") != "real" || read(t, s.Root, "package.json") != "original" ||
		read(t, s.Root, ".github/workflows/ci.yml") != "w" || read(t, s.Root, "src/server.js") != "js" {
		t.Error("the files were not restored")
	}
	want := map[string]bool{ // note: whether it makes the scan incomplete
		"link skipped: yarn.lock":                              true,
		"submodule not fetched: vendor/sub":                    true,
		"missing from GitHub's download: gone/yarn.lock":       true,
		"missing from GitHub's download: ../evil/package.json": true,
		"missing from GitHub's download: 2 other files":        false,
		"missing from GitHub's download: gone/a.py":            true,
	}
	for _, n := range s.Notes {
		hides, ok := want[n]
		if !ok || HidesContent(n) != hides {
			t.Errorf("note %q: known %v, hides content %v", n, ok, HidesContent(n))
		}
		delete(want, n)
	}
	if len(want) != 0 {
		t.Errorf("missing notes: %v", want)
	}
	cleanup(t, s)
}

func TestGitHubUnknownFileList(t *testing.T) {
	f := newFake(t)
	sha := strings.Repeat("ab", 20)
	f.json("/repos/o/r/commits/HEAD", map[string]string{"sha": sha})
	f.routes["/o/r/tar.gz/"+sha] = tarGz(t, entry{name: "r/main.go", body: "x"})
	for _, tree := range []map[string]any{nil, {"truncated": true, "tree": []any{blob("main.go", "x")}}} {
		if tree != nil {
			f.json("/repos/o/r/git/trees/"+sha, tree)
		}
		s, err := GitHub{f.URL, f.URL, f.URL}.Acquire(context.Background(), "github.com/o/r", f.Guard)
		if err != nil || len(s.Notes) != 1 || !HidesContent(s.Notes[0]) {
			t.Fatalf("snapshot %+v, %v; want one note that makes the scan incomplete", s, err)
		}
		cleanup(t, s)
	}
}

func TestHidesContent(t *testing.T) {
	for note, want := range map[string]bool{
		"name conflict: a": true, "link skipped: a/package-lock.json": true, "link skipped: a": false,
		NoteWeakChecksum: false, "not inspected: x.whl": false,
	} {
		if HidesContent(note) != want {
			t.Errorf("HidesContent(%q) = %v", note, !want)
		}
	}
}

// Each computer installs the wheel made for it, so all of them matter.
func TestPyPIKeepsOneCopy(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{"sdist/x-1/x/a.py": "same", "sdist/x-1/x/b.py": "one", "sdist/x-1/setup.py": "s", "wheel/x/a.py": "same", "wheel/x/b.py": "two", "wheel/setup.py": "s"} {
		os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700)
		os.WriteFile(filepath.Join(root, name), []byte(body), 0o600)
	}
	if err := dropCopies(filepath.Join(root, "sdist"), filepath.Join(root, "wheel")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "sdist/x-1/x/a.py")); err == nil {
		t.Error("the copy was kept")
	}
	read(t, root, "sdist/x-1/x/b.py")
	read(t, root, "sdist/x-1/setup.py")
	read(t, root, "wheel/x/a.py")
}

func TestPyPIReadsEveryWheel(t *testing.T) {
	f := newFake(t)
	file := func(name string, size int64, b []byte) map[string]any {
		f.routes["/"+name] = b
		sum := sha256.Sum256(b)
		return map[string]any{"packagetype": "bdist_wheel", "filename": name, "url": f.URL + "/" + name, "size": size, "digests": map[string]string{"sha256": hex.EncodeToString(sum[:])}}
	}
	f.json("/pypi/x/json", map[string]any{"info": map[string]string{"version": "1.0"}, "urls": []any{
		file("x-1.0-cp313-linux.whl", 5, zipped(t, entry{name: "x/a.py", body: "a"}, entry{name: "evil.pth", body: "import os"})),
		file("x-1.0-py3-none-any.whl", 5, zipped(t, entry{name: "x/a.py", body: "a"})),
		file("x-1.0-cp313-win.whl", 1<<40, nil),
	}})
	s, err := PyPI{f.URL}.Acquire(context.Background(), "pypi:x", f.Guard)
	if err != nil {
		t.Fatal(err)
	}
	if read(t, s.Root, "wheel/x/a.py") != "a" || read(t, s.Root, "wheel-2/evil.pth") != "import os" {
		t.Error("wrong contents")
	}
	if _, err := os.Stat(filepath.Join(s.Root, "wheel-2/x/a.py")); err == nil {
		t.Error("a file that is the same in both wheels was kept twice")
	}
	if !slices.Equal(s.Notes, []string{"not inspected: x-1.0-cp313-win.whl"}) {
		t.Errorf("notes = %q", s.Notes)
	}
	cleanup(t, s)
}
