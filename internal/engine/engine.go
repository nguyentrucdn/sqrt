// Package engine installs and runs pinned scanning programs.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"sqrt/internal/guard"
)

var (
	ErrNotInstalled = errors.New("engine is not installed; run: sqrt setup")
	ErrChecksum     = errors.New("engine checksum does not match")
)

const (
	maxDownload = 300 << 20
	runTimeout  = 5 * time.Minute
)

var maxOutput = 50 << 20 // bytes kept from each of stdout and stderr

// Manager keeps engines in Dir.
type Manager struct {
	Dir   string
	Guard *guard.Guard
}

// removeAll also removes folders that an engine made read-only.
func removeAll(dir string) error {
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// Output is what an engine produced. A non-zero exit code is not an error.
type Output struct {
	ExitCode       int
	Stdout, Stderr []byte
}

func (m Manager) path(p Pin) string { return filepath.Join(m.Dir, p.Name, p.Version, p.Name) }

// Install downloads an engine and keeps it only if its checksum matches.
func (m Manager) Install(ctx context.Context, p Pin) error {
	dest := m.path(p)
	if verify(dest, p) == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dest), "download-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails harmlessly after the rename
	defer f.Close()
	if err := m.Guard.Download(ctx, p.URL, f, maxDownload); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := verify(f.Name(), p); err != nil {
		return err
	}
	if err := os.Chmod(f.Name(), 0o700); err != nil {
		return err
	}
	return os.Rename(f.Name(), dest)
}

func verify(path string, p Pin) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", p.Name, ErrNotInstalled)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return fmt.Errorf("%s: %w", p.Name, ErrChecksum)
	}
	return nil
}

// Run verifies and runs an engine in workdir, without the user's environment.
func (m Manager) Run(ctx context.Context, p Pin, workdir string, args ...string) (Output, error) {
	if err := verify(m.path(p), p); err != nil {
		return Output{}, err
	}
	home, err := os.MkdirTemp("", "sqrt-engine-")
	if err != nil {
		return Output{}, err
	}
	defer removeAll(home)
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, m.path(p), args...)
	cmd.Dir = workdir
	// An empty folder as PATH: an engine must not find and run tools such as go or git.
	cmd.Env = []string{"PATH=" + home, "HOME=" + home, "TMPDIR=" + home}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	stdout, stderr := &limited{}, &limited{}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	err = cmd.Run()
	if ctx.Err() != nil {
		return Output{}, fmt.Errorf("%s stopped: %w", p.Name, ctx.Err())
	}
	if stdout.over || stderr.over {
		return Output{}, fmt.Errorf("%s produced too much output", p.Name)
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		return Output{}, fmt.Errorf("run %s: %w", p.Name, err)
	}
	return Output{ExitCode: cmd.ProcessState.ExitCode(), Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}, nil
}

// limited keeps up to maxOutput bytes and drops the rest, so the engine never blocks.
// The buffer is not embedded: io.Copy would call its ReadFrom and skip the limit.
type limited struct {
	buf  bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	keep := min(len(p), maxOutput-l.buf.Len())
	l.over = l.over || keep < len(p)
	l.buf.Write(p[:keep])
	return len(p), nil
}
