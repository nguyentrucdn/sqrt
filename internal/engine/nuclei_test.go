package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sqrt/internal/guard"
)

type entry struct {
	name, text string
	mode       os.FileMode
}

func zipped(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(e.mode)
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.text))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestNucleiIsPinnedAndOptional(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			p, err := Nuclei(goos, arch)
			if err != nil || len(p.SHA256) != 64 || len(p.Archive) != 64 || p.Version != "3.11.1" || !strings.HasSuffix(p.URL, arch+".zip") {
				t.Errorf("Nuclei(%s, %s) = %+v, %v", goos, arch, p, err)
			}
			all, err := All(goos, arch)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range all {
				if p.Name == "nuclei" {
					t.Error("setup must not depend on nuclei")
				}
			}
		}
	}
	if _, err := Nuclei("windows", "amd64"); err == nil {
		t.Error("windows is not supported in this release")
	}
}

func TestInstallFromZip(t *testing.T) {
	a := zipped(t, entry{"README.md", "read me", 0o644}, entry{"../nuclei", "evil", 0o755}, entry{"nuclei", "program", 0o755})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(a) }))
	defer s.Close()
	m := Manager{Dir: filepath.Join(t.TempDir(), "engines"), Guard: guard.NewForTest(strings.TrimPrefix(s.URL, "http://"))}
	p := Pin{Name: "nuclei", Version: "1", URL: s.URL + "/nuclei.zip", SHA256: sum([]byte("program")), Archive: sum(a)}
	if _, err := m.Program(p); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("error = %v; want ErrNotInstalled", err)
	}
	if err := m.Install(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	file, err := m.Program(p)
	if b, _ := os.ReadFile(file); err != nil || string(b) != "program" {
		t.Errorf("installed %q, %v", b, err)
	}
	os.WriteFile(file, []byte("changed"), 0o700)
	if _, err := m.Program(p); !errors.Is(err, ErrChecksum) {
		t.Errorf("error = %v; want ErrChecksum", err)
	}
	p.Version, p.Archive = "2", strings.Repeat("0", 64)
	if err := m.Install(context.Background(), p); !errors.Is(err, ErrChecksum) {
		t.Errorf("error = %v; want ErrChecksum", err)
	}
}

func TestUnzipRefusesTricks(t *testing.T) {
	old := maxUnpacked
	maxUnpacked = 100
	defer func() { maxUnpacked = old }()
	for name, entries := range map[string][]entry{
		"missing":   {{"other", "x", 0o644}},
		"in folder": {{"bin/nuclei", "x", 0o755}},
		"upwards":   {{"../nuclei", "x", 0o755}},
		"link":      {{"nuclei", "/etc/passwd", os.ModeSymlink | 0o777}},
		"twice":     {{"nuclei", "x", 0o755}, {"nuclei", "y", 0o755}},
		"too large": {{"nuclei", strings.Repeat("x", 101), 0o755}},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "a.zip")
		os.WriteFile(file, zipped(t, entries...), 0o600)
		if err := unzip(file, "nuclei", filepath.Join(dir, "out")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNucleiRunsOnlySealed(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	m, p := setup(t, "#!/bin/sh\n/usr/bin/touch '"+ran+"'\n")
	p.Name = "nuclei"
	if err := m.Install(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	real, err := Nuclei("darwin", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	real.Name = "renamed"
	for _, p := range []Pin{p, real} {
		if _, err := m.Run(context.Background(), p, t.TempDir()); !errors.Is(err, ErrOnlySealed) {
			t.Errorf("Run %s: error = %v; want ErrOnlySealed", p.Name, err)
		}
		if _, err := m.RunWith(context.Background(), Options{Git: true}, p, t.TempDir()); !errors.Is(err, ErrOnlySealed) {
			t.Errorf("RunWith %s: error = %v; want ErrOnlySealed", p.Name, err)
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("it ran")
	}
}
