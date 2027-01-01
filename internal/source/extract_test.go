package source

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type entry struct{ name, body, link string }

func tarGz(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.link != "" {
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.link
		} else if strings.HasSuffix(e.name, "/") {
			h.Typeflag = tar.TypeDir
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	w.Close()
	gz.Close()
	return b.Bytes()
}

func zipped(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range es {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(0o755)
		body := e.body
		if e.link != "" {
			h.SetMode(fs.ModeSymlink | 0o777)
			body = e.link
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(body))
	}
	w.Close()
	return b.Bytes()
}

// bothFormats runs fn for each archive format, with dest inside a parent folder.
func bothFormats(t *testing.T, es []entry, l Limits, fn func(t *testing.T, parent, dest string, notes []string, err error)) {
	t.Helper()
	for _, format := range []string{"tar.gz", "zip"} {
		t.Run(format, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "dest")
			if err := os.Mkdir(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			var notes []string
			var err error
			if format == "zip" {
				b := zipped(t, es...)
				notes, err = ExtractZip(bytes.NewReader(b), int64(len(b)), dest, l)
			} else {
				notes, err = ExtractTarGz(bytes.NewReader(tarGz(t, es...)), dest, l)
			}
			fn(t, parent, dest, notes, err)
		})
	}
}

func onlyDest(t *testing.T, parent string) {
	t.Helper()
	got, _ := os.ReadDir(parent)
	if len(got) != 1 || got[0].Name() != "dest" {
		t.Errorf("files were written outside dest: %v", got)
	}
}

func TestExtractNormalFiles(t *testing.T) {
	es := []entry{{name: "pkg/"}, {name: "pkg/a.js", body: "hello"}, {name: "./pkg/deep/b.js", body: "x"}}
	bothFormats(t, es, DefaultLimits, func(t *testing.T, _, dest string, notes []string, err error) {
		if err != nil || len(notes) != 0 {
			t.Fatalf("notes %v, error %v", notes, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dest, "pkg/a.js")); string(b) != "hello" {
			t.Errorf("a.js = %q", b)
		}
		st, err := os.Stat(filepath.Join(dest, "pkg/deep/b.js"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("b.js mode = %v, error %v; want 0600", st, err)
		}
	})
}

func TestExtractRejectsEscapes(t *testing.T) {
	for _, name := range []string{"../evil", "/tmp/sqrt-evil", "a/../../evil", `..\evil`, "a\x00b"} {
		if strings.Contains(name, "\x00") {
			continue // archive/tar cannot write it
		}
		t.Run(name, func(t *testing.T) {
			bothFormats(t, []entry{{name: name, body: "x"}}, DefaultLimits, func(t *testing.T, parent, _ string, _ []string, err error) {
				if !errors.Is(err, ErrUnsafeArchive) {
					t.Errorf("error = %v; want ErrUnsafeArchive", err)
				}
				onlyDest(t, parent)
			})
		})
	}
}

func TestExtractSkipsLinks(t *testing.T) {
	es := []entry{{name: "a", link: "/etc"}, {name: "a/x", body: "x"}}
	bothFormats(t, es, DefaultLimits, func(t *testing.T, parent, dest string, notes []string, err error) {
		if err != nil || !slices.Contains(notes, "link skipped: a") {
			t.Fatalf("notes %v, error %v", notes, err)
		}
		if st, err := os.Lstat(filepath.Join(dest, "a")); err != nil || st.Mode()&fs.ModeSymlink != 0 {
			t.Errorf("a = %v, %v; want a plain folder", st, err)
		}
		onlyDest(t, parent)
	})
}

func TestExtractLimits(t *testing.T) {
	big := strings.Repeat("x", 100)
	tests := map[string]struct {
		es []entry
		l  Limits
	}{
		"files": {[]entry{{name: "a"}, {name: "b"}, {name: "c"}}, Limits{2, 1000, 1000, 10}},
		"total": {[]entry{{name: "a", body: big}, {name: "b", body: big}}, Limits{10, 150, 1000, 10}},
		"file":  {[]entry{{name: "a", body: big}}, Limits{10, 1000, 99, 10}},
		"depth": {[]entry{{name: "1/2/3/4", body: "x"}}, Limits{10, 1000, 1000, 3}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			bothFormats(t, tt.es, tt.l, func(t *testing.T, _, _ string, _ []string, err error) {
				if !errors.Is(err, ErrUnsafeArchive) {
					t.Errorf("error = %v; want ErrUnsafeArchive", err)
				}
			})
		})
	}
}

func TestExtractNameConflicts(t *testing.T) {
	es := []entry{
		{name: "A.txt", body: "first"}, {name: "a.txt", body: "second"},
		{name: "b.txt", body: "first"}, {name: "b.txt", body: "second"},
		{name: "Dir/x", body: "x"}, {name: "dir/X", body: "y"},
		{name: "f", body: "file"}, {name: "f/g", body: "under a file"},
	}
	bothFormats(t, es, DefaultLimits, func(t *testing.T, _, dest string, notes []string, err error) {
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"name conflict: a.txt", "name conflict: b.txt", "name conflict: dir/X", "name conflict: f/g"}
		if !slices.Equal(notes, want) {
			t.Errorf("notes = %q; want %q", notes, want)
		}
		if b, _ := os.ReadFile(filepath.Join(dest, "b.txt")); string(b) != "first" {
			t.Errorf("b.txt = %q; want the first copy", b)
		}
	})
}

func TestExtractRejectsBrokenArchives(t *testing.T) {
	junk := []byte("not an archive")
	if _, err := ExtractTarGz(bytes.NewReader(junk), t.TempDir(), DefaultLimits); err == nil {
		t.Error("ExtractTarGz accepted junk")
	}
	if _, err := ExtractZip(bytes.NewReader(junk), int64(len(junk)), t.TempDir(), DefaultLimits); err == nil {
		t.Error("ExtractZip accepted junk")
	}
}

func TestExtractStopsEndlessStream(t *testing.T) {
	c := &cappedReader{strings.NewReader(strings.Repeat("x", 100)), 50}
	if _, err := io.Copy(io.Discard, c); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("error = %v; want ErrUnsafeArchive", err)
	}
	// Headers alone must not get past the limit either.
	var es []entry
	for i := range 3000 {
		es = append(es, entry{name: fmt.Sprintf("%d-%s", i, strings.Repeat("n", 900)), link: "x"})
	}
	if _, err := ExtractTarGz(bytes.NewReader(tarGz(t, es...)), t.TempDir(), Limits{100_000, 1, 1, 10}); err != nil {
		t.Errorf("links within the limits: %v", err)
	}
	if _, err := ExtractTarGz(bytes.NewReader(tarGz(t, es...)), t.TempDir(), Limits{10, 1, 1, 10}); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("error = %v; want ErrUnsafeArchive", err)
	}
}
