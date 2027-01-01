package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	sdist, wheel, skipped := choose(meta.URLs)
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
		return notes, nil
	})
}

// choose picks the source archive and one wheel, preferring a pure Python wheel.
func choose(files []pypiFile) (sdist, wheel *pypiFile, skipped []string) {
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
	for i := range files {
		if f := &files[i]; f != sdist && f != wheel {
			skipped = append(skipped, "not inspected: "+f.Filename)
		}
	}
	return sdist, wheel, skipped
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
