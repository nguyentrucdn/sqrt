package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/guard"
)

// setup serves script as an engine download.
func setup(t *testing.T, script string) (Manager, Pin) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(script)) }))
	t.Cleanup(s.Close)
	sum := sha256.Sum256([]byte(script))
	return Manager{Dir: filepath.Join(t.TempDir(), "engines"), Guard: guard.NewForTest(strings.TrimPrefix(s.URL, "http://"))},
		Pin{Name: "fake", Version: "1", URL: s.URL + "/fake", SHA256: hex.EncodeToString(sum[:])}
}

func install(t *testing.T, script string) (Manager, Pin) {
	t.Helper()
	m, p := setup(t, script)
	if err := m.Install(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	return m, p
}

func TestPinFor(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			p, err := PinFor("osv-scanner", goos, arch)
			if err != nil || len(p.SHA256) != 64 || !strings.HasSuffix(p.URL, "/v2.8.1/osv-scanner_"+goos+"_"+arch) {
				t.Errorf("PinFor(%s, %s) = %+v, %v", goos, arch, p, err)
			}
		}
	}
	if _, err := PinFor("osv-scanner", "windows", "amd64"); err == nil {
		t.Error("windows is not supported in this release")
	}
	if _, err := PinFor("nope", "linux", "amd64"); err == nil {
		t.Error("unknown engine accepted")
	}
}

func TestInstallRejectsWrongChecksum(t *testing.T) {
	m, p := setup(t, "#!/bin/sh\n")
	p.SHA256 = strings.Repeat("0", 64)
	if err := m.Install(context.Background(), p); !errors.Is(err, ErrChecksum) {
		t.Errorf("error = %v; want ErrChecksum", err)
	}
	filepath.WalkDir(m.Dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			t.Errorf("file left behind: %s", path)
		}
		return nil
	})
}

func TestRunRejectsChangedEngine(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	m, p := install(t, "#!/bin/sh\n")
	if err := os.WriteFile(m.path(p), []byte("#!/bin/sh\n/usr/bin/touch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Run(context.Background(), p, t.TempDir()); !errors.Is(err, ErrChecksum) {
		t.Errorf("error = %v; want ErrChecksum", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the changed engine was run")
	}
}

func TestRunNotInstalled(t *testing.T) {
	m, p := setup(t, "")
	if _, err := m.Run(context.Background(), p, t.TempDir()); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("error = %v; want ErrNotInstalled", err)
	}
}

func TestRunHidesEnvironment(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "secret")
	m, p := install(t, "#!/bin/sh\n/usr/bin/env\n")
	out, err := m.Run(context.Background(), p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out.Stdout)), "\n") {
		name, value, _ := strings.Cut(line, "=")
		switch name {
		case "PWD", "SHLVL", "_", "OLDPWD", "__CF_USER_TEXT_ENCODING": // added by the shell or system
			continue
		case "HOME":
			if value == os.Getenv("HOME") {
				t.Error("the engine can see the real home folder path")
			}
			if _, err := os.Stat(value); err == nil {
				t.Error("the temporary home folder was not removed")
			}
		}
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"HOME", "PATH", "TMPDIR"}) {
		t.Errorf("environment = %v", names)
	}
}

func TestRunReturnsExitCodeAndOutput(t *testing.T) {
	m, p := install(t, "#!/bin/sh\necho \"$1\"; echo problem >&2; exit 3\n")
	out, err := m.Run(context.Background(), p, t.TempDir(), "hello; echo injected")
	if err != nil || out.ExitCode != 3 || string(out.Stdout) != "hello; echo injected\n" || string(out.Stderr) != "problem\n" {
		t.Errorf("Run = %+v, %v", out, err)
	}
}

func TestRunStopsChildren(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child")
	m, p := install(t, "#!/bin/sh\n(/bin/sleep 2; /usr/bin/touch \"$1\") &\n/bin/sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := m.Run(ctx, p, t.TempDir(), marker); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v; want DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v to stop", d)
	}
	time.Sleep(2200*time.Millisecond - time.Since(start).Truncate(time.Millisecond))
	if _, err := os.Stat(marker); err == nil {
		t.Error("a child process kept running")
	}
}

func TestRunLimitsOutput(t *testing.T) {
	old := maxOutput
	maxOutput = 1000
	defer func() { maxOutput = old }()
	m, p := install(t, "#!/bin/sh\n/usr/bin/head -c 5000 /dev/zero\n")
	if _, err := m.Run(context.Background(), p, t.TempDir()); err == nil {
		t.Error("output over the limit was accepted")
	}
}

func TestRunCannotFindOtherPrograms(t *testing.T) {
	m, p := install(t, "#!/bin/sh\ncommand -v git || command -v go || command -v ls\n")
	if out, err := m.Run(context.Background(), p, t.TempDir()); err != nil || len(out.Stdout) != 0 {
		t.Errorf("the engine can find %q, %v", out.Stdout, err)
	}
}

func TestRunRemovesReadOnlyFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	m, p := install(t, "#!/bin/sh\n/bin/mkdir -p \"$HOME/a/b\"; echo x > \"$HOME/a/b/c\"; /bin/chmod -R a-w \"$HOME/a\"\n")
	if _, err := m.Run(context.Background(), p, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(tmp)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), "sqrt-engine-") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}
