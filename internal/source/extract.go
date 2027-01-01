package source

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits bounds what an archive may unpack to.
type Limits struct {
	Files      int   // entries, including folders
	TotalBytes int64 // all unpacked files together
	FileBytes  int64 // one unpacked file
	Depth      int   // path parts
}

var DefaultLimits = Limits{Files: 50_000, TotalBytes: 500 << 20, FileBytes: 100 << 20, Depth: 40}

// ErrUnsafeArchive means an archive tried to escape its folder or broke a limit.
var ErrUnsafeArchive = errors.New("unsafe archive")

// extractor writes entries below root and records what it left out.
type extractor struct {
	root  *os.Root
	limit Limits
	files int
	total int64
	seen  map[string]bool // lowercased paths of files written
	notes []string
}

func newExtractor(dest string, l Limits) (*extractor, error) {
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, err
	}
	return &extractor{root: root, limit: l, seen: map[string]bool{}}, nil
}

func (x *extractor) note(format string, args ...any) {
	x.notes = append(x.notes, fmt.Sprintf(format, args...))
}

// clean checks an entry's path and returns it in a standard form.
func (x *extractor) clean(name string) (string, error) {
	x.files++
	if x.files > x.limit.Files {
		return "", fmt.Errorf("%w: more than %d files", ErrUnsafeArchive, x.limit.Files)
	}
	// Backslashes are checked as separators too, as some tools treat them so.
	if strings.ContainsRune(name, 0) || path.IsAbs(name) ||
		!filepath.IsLocal(strings.ReplaceAll(name, `\`, "/")) {
		return "", fmt.Errorf("%w: path leaves the folder: %q", ErrUnsafeArchive, name)
	}
	name = path.Clean(name)
	if strings.Count(name, "/")+1 > x.limit.Depth {
		return "", fmt.Errorf("%w: folders are nested too deeply: %q", ErrUnsafeArchive, name)
	}
	return name, nil
}

func (x *extractor) dir(name string) {
	if x.root.MkdirAll(name, 0o700) != nil {
		x.note("name conflict: %s", name)
	}
}

// file writes one file. Skipped files are still read, so they count towards limits.
func (x *extractor) file(name string, r io.Reader) error {
	w := io.Discard
	key := strings.ToLower(name)
	if x.seen[key] {
		x.note("name conflict: %s", name)
	} else if f, err := x.create(name); err != nil {
		x.note("name conflict: %s", name)
	} else {
		defer f.Close()
		x.seen[key] = true
		w = f
	}
	max := min(x.limit.FileBytes, x.limit.TotalBytes-x.total)
	n, err := io.Copy(w, io.LimitReader(r, max+1))
	x.total += n
	if err != nil {
		return fmt.Errorf("unpack %q: %w", name, err)
	}
	if n > max {
		return fmt.Errorf("%w: unpacks to too much data at %q", ErrUnsafeArchive, name)
	}
	return nil
}

func (x *extractor) create(name string) (*os.File, error) {
	if err := x.root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return nil, err
	}
	return x.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

// cappedReader stops a compressed stream that expands without end.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("%w: expands to too much data", ErrUnsafeArchive)
	}
	n, err := c.r.Read(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)
	return n, err
}

// ExtractTarGz unpacks r below dest. The notes list content it left out.
func ExtractTarGz(r io.Reader, dest string, l Limits) (notes []string, err error) {
	x, err := newExtractor(dest, l)
	if err != nil {
		return nil, err
	}
	defer x.root.Close()
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	overhead := int64(l.Files)*4096 + 1<<20 // headers and padding
	tr := tar.NewReader(&cappedReader{gz, l.TotalBytes + overhead})
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return x.notes, nil
		}
		if err != nil {
			return x.notes, fmt.Errorf("read archive: %w", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := x.clean(h.Name)
		if err != nil {
			return x.notes, err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			x.dir(name)
		case tar.TypeReg:
			if err := x.file(name, tr); err != nil {
				return x.notes, err
			}
		case tar.TypeSymlink, tar.TypeLink:
			x.note("link skipped: %s", name)
		default:
			x.note("special file skipped: %s", name)
		}
	}
}

// ExtractZip unpacks a zip below dest. The notes list content it left out.
func ExtractZip(r io.ReaderAt, size int64, dest string, l Limits) (notes []string, err error) {
	x, err := newExtractor(dest, l)
	if err != nil {
		return nil, err
	}
	defer x.root.Close()
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	for _, f := range zr.File {
		name, err := x.clean(f.Name)
		if err != nil {
			return x.notes, err
		}
		switch mode := f.Mode(); {
		case mode.IsDir():
			x.dir(name)
		case mode&fs.ModeSymlink != 0:
			x.note("link skipped: %s", name)
		case !mode.IsRegular():
			x.note("special file skipped: %s", name)
		default:
			if err := x.zipFile(name, f); err != nil {
				return x.notes, err
			}
		}
	}
	return x.notes, nil
}

func (x *extractor) zipFile(name string, f *zip.File) error {
	r, err := f.Open()
	if err != nil {
		return fmt.Errorf("unpack %q: %w", name, err)
	}
	defer r.Close()
	return x.file(name, r)
}
