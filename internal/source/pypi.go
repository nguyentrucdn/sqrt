package source

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// PyPI fetches packages from the Python package index.
type PyPI struct{ BaseURL string }

var pypiName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

type pypiFile struct {
	PackageType string `json:"packagetype"`
	Filename    string
	URL         string
	Size        int64
	Digests     struct{ SHA256 string }
}

func (PyPI) Match(ref string) bool { return strings.HasPrefix(ref, "pypi:") }

func (p PyPI) Acquire(ctx context.Context, ref string, g *guard.Guard) (*model.Snapshot, error) {
	name, version, err := splitVersion(strings.TrimPrefix(ref, "pypi:"))
	if err != nil {
		return nil, err
	}
	if !pypiName.MatchString(name) {
		return nil, fmt.Errorf("invalid PyPI package name %q", name)
	}
	url := p.BaseURL + "/pypi/" + name
	if version != "" {
		url += "/" + version
	}
	var meta struct {
		Info struct{ Version string }
		URLs []pypiFile
	}
	if err := getJSON(ctx, g, url+"/json", ref, &meta); err != nil {
		return nil, err
	}
	if !versionPattern.MatchString(meta.Info.Version) {
		return nil, fmt.Errorf("the registry returned an invalid version for %s", ref)
	}
	sdist, wheel, others, skipped := choose(meta.URLs)
	if sdist == nil && wheel == nil {
		return nil, fmt.Errorf("%s has no files this tool can open", ref)
	}
	t := model.Target{Raw: ref, Kind: "pypi", Name: name, Version: meta.Info.Version}
	return newSnapshot(t, func(root string) ([]string, error) {
		notes := skipped
		for _, part := range []struct {
			dir  string
			file *pypiFile
		}{{"sdist", sdist}, {"wheel", wheel}} {
			if part.file == nil {
				continue
			}
			more, err := part.file.fetch(ctx, g, filepath.Join(root, part.dir))
			if err != nil {
				return nil, err
			}
			notes = append(notes, more...)
		}
		for i, f := range others {
			dir := filepath.Join(root, fmt.Sprintf("wheel-%d", i+2))
			more, err := f.fetch(ctx, g, dir)
			if err != nil {
				return nil, err
			}
			notes = append(notes, more...)
			if err := dropSame(dir, filepath.Join(root, "wheel")); err != nil {
				return nil, err
			}
		}
		if sdist != nil && wheel != nil {
			return notes, dropCopies(filepath.Join(root, "sdist"), filepath.Join(root, "wheel"))
		}
		return notes, nil
	})
}

// dropCopies deletes Python files from the source archive that the wheel holds too,
// so that they are read once. Files that only matter to the build are kept.
func dropCopies(sdist, wheel string) error {
	type content struct {
		name string
		sum  [sha256.Size]byte
	}
	python := func(dir string, each func(p string, c content) error) error {
		return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || filepath.Ext(p) != ".py" || d.Name() == "setup.py" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return each(p, content{d.Name(), sha256.Sum256(b)})
		})
	}
	have := map[content]bool{}
	if err := python(wheel, func(_ string, c content) error { have[c] = true; return nil }); err != nil {
		return err
	}
	return python(sdist, func(p string, c content) error {
		if have[c] {
			return os.Remove(p)
		}
		return nil
	})
}

const (
	maxWheels     = 12       // besides the first one
	maxWheelBytes = 60 << 20 // for these together
)

// dropSame deletes files from dir that are identical in first.
func dropSame(dir, first string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		other, err := os.Lstat(filepath.Join(first, rel))
		info, err2 := d.Info()
		if err != nil || err2 != nil || !other.Mode().IsRegular() || other.Size() != info.Size() {
			return nil
		}
		a, err1 := os.ReadFile(p)
		b, err2 := os.ReadFile(filepath.Join(first, rel))
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
			return nil
		}
		return os.Remove(p)
	})
}

// choose picks the source archive and a main wheel, preferring a pure Python one.
// It adds as many other wheels as the limits allow, smallest first.
func choose(files []pypiFile) (sdist, wheel *pypiFile, others []*pypiFile, skipped []string) {
	pure := func(f *pypiFile) bool { return strings.HasSuffix(f.Filename, "-none-any.whl") }
	for i := range files {
		f := &files[i]
		isZip := strings.HasSuffix(f.Filename, ".zip")
		switch {
		case f.PackageType == "sdist" && sdist == nil && (isZip || strings.HasSuffix(f.Filename, ".tar.gz")):
			sdist = f
		case f.PackageType == "bdist_wheel" && (wheel == nil || pure(f) && !pure(wheel)):
			wheel = f
		}
	}
	var wheels []*pypiFile
	for i := range files {
		if f := &files[i]; f == sdist || f == wheel {
			continue
		} else if f.PackageType == "bdist_wheel" {
			wheels = append(wheels, f)
		} else {
			skipped = append(skipped, "not inspected: "+f.Filename)
		}
	}
	slices.SortStableFunc(wheels, func(a, b *pypiFile) int { return cmp.Compare(a.Size, b.Size) })
	left := int64(maxWheelBytes)
	for _, f := range wheels {
		if left -= f.Size; left < 0 || len(others) == maxWheels {
			left = 0
			skipped = append(skipped, "not inspected: "+f.Filename)
			continue
		}
		others = append(others, f)
	}
	return sdist, wheel, others, skipped
}

func (f *pypiFile) fetch(ctx context.Context, g *guard.Guard, dest string) (notes []string, err error) {
	want, err := hex.DecodeString(f.Digests.SHA256)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return nil, err
	}
	err = fetchArchive(ctx, g, f.URL, sha256.New(), want, func(a *os.File, size int64) error {
		if strings.HasSuffix(f.Filename, ".tar.gz") {
			notes, err = ExtractTarGz(a, dest, DefaultLimits)
		} else {
			notes, err = ExtractZip(a, size, dest, DefaultLimits)
		}
		return err
	})
	return notes, err
}
