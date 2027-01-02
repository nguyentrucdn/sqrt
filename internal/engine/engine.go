// Package engine installs and runs pinned scanning programs.
package engine

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"sqrt/internal/guard"
)

var (
	ErrNotInstalled = errors.New("engine is not installed; run: sqrt setup")
	ErrChecksum     = errors.New("engine checksum does not match")
	ErrOnlySealed   = errors.New("this engine is not trusted and may only run sealed")
)

const (
	maxDownload = 300 << 20
	runTimeout  = 10 * time.Minute
)

var (
	maxOutput   = 50 << 20 // bytes kept from each of stdout and stderr
	maxUnpacked = maxDownload
)

// Manager keeps engines in Dir.
type Manager struct {
	Dir   string
	Guard *guard.Guard
	Env   []string // more settings for the engine, such as where its data is
}

// Output is what a program produced. A non-zero exit code is not an error.
type Output struct {
	ExitCode       int
	Stdout, Stderr []byte
}

// Options changes how an engine runs.
type Options struct {
	Git bool // let the engine find git
	env []string
}

func (m Manager) path(p Pin) string { return filepath.Join(m.Dir, p.Name, p.Version, p.Name) }

// Install downloads an engine and keeps it only if its checksums match.
func (m Manager) Install(ctx context.Context, p Pin) error {
	dest := m.path(p)
	if verify(dest, p.Name, p.SHA256) == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(dest), "download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	file := filepath.Join(work, "download")
	if err := m.download(ctx, p.URL, file); err != nil {
		return err
	}
	if p.Archive != "" {
		if err := verify(file, p.Name, p.Archive); err != nil {
			return err
		}
		program := filepath.Join(work, "program")
		open := unpack
		if strings.HasSuffix(p.URL, ".zip") {
			open = unzip
		}
		if err := open(file, p.Name, program); err != nil {
			return err
		}
		file = program
	}
	if err := verify(file, p.Name, p.SHA256); err != nil {
		return err
	}
	if err := os.Chmod(file, 0o700); err != nil {
		return err
	}
	return os.Rename(file, dest)
}

func (m Manager) download(ctx context.Context, url, file string) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(m.Guard.Download(ctx, url, f, maxDownload), f.Close())
}

// unpack copies one file out of a verified .tar.gz.
func unpack(archive, member, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	for r := tar.NewReader(gz); ; {
		h, err := r.Next()
		if err != nil {
			return fmt.Errorf("find %s in its archive: %w", member, err)
		}
		if h.Name != member || h.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(r, maxDownload))
		return errors.Join(err, out.Close())
	}
}

// unzip copies one file out of a verified .zip. Names in the archive never become
// paths: the file is found by its exact name and written to dest.
func unzip(archive, member, dest string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	var found *zip.File
	for _, f := range z.File {
		if f.Name != member {
			continue
		}
		if found != nil {
			return fmt.Errorf("%s is in its archive twice", member)
		}
		found = f
	}
	if found == nil || !found.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file in its archive", member)
	}
	r, err := found.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, int64(maxUnpacked)+1)) // the size in the archive may be false
	if err == nil && n > int64(maxUnpacked) {
		err = fmt.Errorf("%s is too large", member)
	}
	return errors.Join(err, out.Close())
}

func verify(path, name, want string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", name, ErrNotInstalled)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return fmt.Errorf("%s: %w", name, ErrChecksum)
	}
	return nil
}

// Program checks an installed engine and returns where it is, for a caller that
// runs it in its own way.
func (m Manager) Program(p Pin) (string, error) {
	if err := verify(m.path(p), p.Name, p.SHA256); err != nil {
		return "", err
	}
	return m.path(p), nil
}

// Run verifies and runs an engine in workdir, without the user's environment. It refuses
// Nuclei, which only internal/seal may run.
func (m Manager) Run(ctx context.Context, p Pin, workdir string, args ...string) (Output, error) {
	return m.RunWith(ctx, Options{}, p, workdir, args...)
}

// RunWith is Run with options.
func (m Manager) RunWith(ctx context.Context, o Options, p Pin, workdir string, args ...string) (Output, error) {
	if p.onlySealed() {
		return Output{}, fmt.Errorf("%s: %w", p.Name, ErrOnlySealed)
	}
	if err := verify(m.path(p), p.Name, p.SHA256); err != nil {
		return Output{}, err
	}
	o.env = m.Env
	return execute(ctx, o, p.Name, m.path(p), workdir, args)
}

// HasGit reports whether git can be used.
func HasGit() bool { return gitPath() != "" }

func gitPath() string {
	p, err := exec.LookPath("git")
	if err != nil {
		return ""
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		return ""
	}
	// Without developer tools, macOS's git only opens an install window.
	if runtime.GOOS == "darwin" && p == "/usr/bin/git" && exec.Command("/usr/bin/xcode-select", "-p").Run() != nil {
		return ""
	}
	return p
}

// Git runs git without the user's or the system's settings. A repository's own
// settings still apply, and can name programs to run. Only use it on a
// repository this program made, or to clone one.
func Git(ctx context.Context, workdir string, args ...string) (Output, error) {
	p := gitPath()
	if p == "" {
		return Output{}, errors.New("git is not installed")
	}
	return execute(ctx, Options{Git: true}, "git", p, workdir, args)
}

func execute(ctx context.Context, o Options, name, program, workdir string, args []string) (Output, error) {
	home, err := os.MkdirTemp("", "sqrt-engine-")
	if err != nil {
		return Output{}, err
	}
	defer removeAll(home)
	// An empty folder as PATH: an engine must not find and run tools such as go.
	path := filepath.Join(home, "path")
	if err := os.Mkdir(path, 0o700); err != nil {
		return Output{}, err
	}
	env := []string{"PATH=" + path, "HOME=" + home, "TMPDIR=" + home}
	env = append(env, o.env...)
	if o.Git {
		if err := os.Symlink(gitPath(), filepath.Join(path, "git")); err != nil {
			return Output{}, err
		}
		env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir, cmd.Env = workdir, env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	stdout, stderr := &limited{}, &limited{}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	err = cmd.Run()
	if ctx.Err() != nil {
		return Output{}, fmt.Errorf("%s stopped: %w", name, ctx.Err())
	}
	if stdout.over || stderr.over {
		return Output{}, fmt.Errorf("%s produced too much output", name)
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		return Output{}, fmt.Errorf("run %s: %w", name, err)
	}
	return Output{ExitCode: cmd.ProcessState.ExitCode(), Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}, nil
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
