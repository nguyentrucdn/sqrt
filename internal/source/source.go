// Package source fetches targets without running any of their code.
package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"regexp"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/guard"
	"sqrt/internal/manifest"
	"sqrt/internal/model"
)

const (
	maxMetadata = 20 << 20
	maxArchive  = 200 << 20

	// NoteWeakChecksum marks an old npm package that only has a SHA-1 checksum.
	NoteWeakChecksum = "weak checksum only"
)

var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_!-]*$`)

// Source fetches one kind of target.
type Source interface {
	Match(ref string) bool
	// Acquire returns a snapshot. The caller must call its Cleanup.
	Acquire(ctx context.Context, ref string, g *guard.Guard) (*model.Snapshot, error)
}

// Default returns the sources in the order they are tried.
func Default() []Source {
	return []Source{
		NPM{"https://registry.npmjs.org"},
		PyPI{"https://pypi.org"},
		GitHub{"https://api.github.com", "https://codeload.github.com", "https://raw.githubusercontent.com"},
		Folder{},
	}
}

// Find returns the first source that handles ref.
func Find(ref string, all []Source) (Source, error) {
	for _, s := range all {
		if s.Match(ref) {
			return s, nil
		}
	}
	return nil, fmt.Errorf("unknown target %q: use a folder, github.com/owner/repo, npm:name or pypi:name", ref)
}

// DefaultMode says why a kind of target is usually scanned.
func DefaultMode(kind string) model.Mode {
	if kind == "folder" {
		return model.Own
	}
	return model.Vet
}

// splitVersion splits "name@version". A leading @ belongs to an npm scope.
func splitVersion(s string) (name, version string, err error) {
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		return s, "", nil
	}
	name, version = s[:i], s[i+1:]
	if !versionPattern.MatchString(version) {
		return "", "", fmt.Errorf("invalid version %q", version)
	}
	return name, version, nil
}

func getJSON(ctx context.Context, g *guard.Guard, url, ref string, v any) error {
	b, err := g.Get(ctx, url, maxMetadata)
	if errors.Is(err, guard.ErrNotFound) {
		return notFound{ref}
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("read details of %s: %w", ref, err)
	}
	return nil
}

const (
	noteMissing   = "missing from GitHub's download: "
	noteSubmodule = "submodule not fetched: "
	noteNoList    = "GitHub's file list is not available"
)

var checked = regexp.MustCompile(`(?i)(^|/)\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$|\.([mc]?[jt]s|[jt]sx|py)$`)

// isChecked reports whether a check reads this kind of file. Tests are left out of
// many downloads on purpose, and matter less.
func isChecked(file string) bool {
	return manifest.IsDependencyFile(file) || checked.MatchString(file) && !place.IsExample(file)
}

// HidesContent reports whether a snapshot note means a check may have missed something.
func HidesContent(note string) bool {
	if file, ok := strings.CutPrefix(note, "link skipped: "); ok {
		return manifest.IsDependencyFile(file)
	}
	if file, ok := strings.CutPrefix(note, noteMissing); ok {
		return isChecked(file)
	}
	return strings.HasPrefix(note, "name conflict: ") || strings.HasPrefix(note, noteSubmodule) || note == noteNoList
}

type notFound struct{ ref string }

func (e notFound) Error() string { return "not found: " + e.ref }
func (e notFound) Unwrap() error { return guard.ErrNotFound }

// fetchArchive downloads url to a temporary file and passes it to unpack.
// If h is not nil, the file's checksum must equal want.
func fetchArchive(ctx context.Context, g *guard.Guard, url string, h hash.Hash, want []byte, unpack func(*os.File, int64) error) error {
	f, err := os.CreateTemp("", "sqrt-archive-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	var w io.Writer = f
	if h != nil {
		w = io.MultiWriter(f, h)
	}
	if err := g.Download(ctx, url, w, maxArchive); err != nil {
		return err
	}
	if h != nil && !bytes.Equal(h.Sum(nil), want) {
		return fmt.Errorf("checksum does not match for %s", url)
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return unpack(f, size)
}

// newSnapshot makes a temporary folder and fills it. It removes the folder on failure.
func newSnapshot(t model.Target, fill func(root string) (notes []string, err error)) (*model.Snapshot, error) {
	root, err := os.MkdirTemp("", "sqrt-target-")
	if err != nil {
		return nil, err
	}
	notes, err := fill(root)
	if err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	return &model.Snapshot{Root: root, Target: t, Notes: notes, Cleanup: func() error { return os.RemoveAll(root) }}, nil
}
