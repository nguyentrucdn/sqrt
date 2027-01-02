// Package seal runs a program that is not trusted, so that it can connect to one
// port on this computer and to nothing else. If the seal cannot be proved, the
// program does not run.
package seal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"sqrt/internal/guard"
)

// ErrUnavailable means that the program was not run, because it could not be sealed.
var ErrUnavailable = errors.New("the program could not be sealed, so it was not run")

// Reason is a fixed text that says why the seal failed. Unlike the rest of an error, it
// never holds a path or the words of another program.
type Reason string

func (r Reason) Error() string { return string(r) }

// maxTimeout is the longest that one run may take.
const maxTimeout = time.Hour

// sandboxExec is part of macOS. Tests replace it.
var sandboxExec = "/usr/bin/sandbox-exec"

// profile denies everything that it does not list. Values come in as parameters, so
// that no file name can change the rules. Forking is denied, so the program cannot
// start another one or leave anything behind. The program may read four facts about
// the system that Go needs to start.
//
// process-info must be denied by name: "deny default" still lets a program read the
// arguments and environment of the user's other programs, which may hold keys.
//
// System V shared memory, semaphores and queues outlive the program. Neither "deny
// default" nor "deny ipc-sysv*" stops a program from making new ones, so the system calls
// for that are denied. Signals to other programs need no rule: "deny default" covers them.
const profile = `(version 1)
(deny default)
(deny process-info*)
(deny syscall-unix (syscall-number
  SYS_shmget SYS_semget SYS_msgget
  SYS_shmsys SYS_semsys SYS_msgsys))
(allow process-exec (literal (param "PROGRAM")))
(allow file-read*
  (literal (param "PROGRAM"))
  (subpath "/usr/lib")
  (subpath "/System/Library")
  (subpath "/System/Volumes/Preboot/Cryptexes")
  (literal "/")
  (literal "/dev/null")
  (literal "/dev/urandom"))
(allow file-read* file-write* (subpath (param "WORK")))
(allow sysctl-read
  (sysctl-name "hw.ncpu")
  (sysctl-name "hw.pagesize")
  (sysctl-name "hw.pagesize_compat")
  (sysctl-name "kern.osproductversion"))
(allow network-outbound (remote tcp4 (string-append "localhost:" (param "PORT"))))
`

// Job is one sealed run.
type Job struct {
	Program   string            // the file to run
	Args      []string          // may name Files by their relative paths
	Port      int               // the only port it may connect to, on 127.0.0.1. It must be open
	Files     map[string][]byte // put in the program's folder before it starts, by plain name
	Timeout   time.Duration     // at most an hour
	MaxOutput int               // bytes of stdout, and of stderr
}

// Output is what the program produced. A non-zero exit code is not an error.
type Output struct {
	ExitCode       int
	Stdout, Stderr []byte
}

// Run proves the seal and then runs the program in it, in an empty folder that is
// also its home, and that is removed at the end. It is an error if that fails.
func Run(ctx context.Context, j Job) (out Output, err error) {
	if runtime.GOOS != "darwin" {
		return Output{}, fmt.Errorf("%w: %w (%s)", ErrUnavailable, Reason("sealing is only available on macOS, because it has not been tested elsewhere"), runtime.GOOS)
	}
	if info, err := os.Stat(sandboxExec); err != nil || !info.Mode().IsRegular() {
		return Output{}, fmt.Errorf("%w: %w: %s", ErrUnavailable, Reason("sandbox-exec, a part of macOS, is missing"), sandboxExec)
	}
	if j.Port < 1 || j.Port > 65535 || j.Timeout <= 0 || j.Timeout > maxTimeout || j.MaxOutput <= 0 {
		return Output{}, fmt.Errorf("%w: %w", ErrUnavailable, Reason("the port and the limits must be set"))
	}
	program, err := filepath.EvalSymlinks(j.Program)
	if err == nil {
		program, err = filepath.Abs(program)
	}
	if err != nil {
		return Output{}, err
	}
	removeOld(clock(), os.Getuid())
	if err := selfTest(ctx, j.Port); err != nil {
		if ctx.Err() != nil {
			return Output{}, ctx.Err()
		}
		return Output{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	work, remove, err := folder()
	if err != nil {
		return Output{}, err
	}
	defer func() { err = errors.Join(err, remove()) }()
	for name, b := range j.Files {
		if name != filepath.Base(name) || !filepath.IsLocal(name) || name == "." {
			return Output{}, fmt.Errorf("%q is not a plain file name", name)
		}
		if err := os.WriteFile(filepath.Join(work, name), b, 0o600); err != nil {
			return Output{}, err
		}
	}
	return sealed(ctx, work, program, j.Args, j.Port, j.Timeout, j.MaxOutput)
}

// selfTest proves the seal with programs that come with macOS: it must allow the
// port and the work folder, and block another open port and the user's home folder.
func selfTest(ctx context.Context, port int) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("%w: %w", Reason("the self-test needs the home folder"), err)
	}
	if _, err := os.ReadDir(home); err != nil {
		return fmt.Errorf("%w: %w", Reason("the self-test needs the home folder"), err)
	}
	decoy, err := guard.OpenDecoy()
	if err != nil {
		return fmt.Errorf("%w: %w", Reason("the self-test could not open a port"), err)
	}
	defer decoy.Close()
	if err := decoy.Reach(); err != nil { // or a block would prove nothing
		return fmt.Errorf("%w: %w", Reason("the self-test could not reach its own port"), err)
	}
	work, remove, err := folder()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, remove()) }()
	try := func(program string, args ...string) (Output, error) {
		return sealed(ctx, work, program, args, port, 10*time.Second, 1<<20)
	}
	connect := func(p int) (Output, error) {
		return try("/usr/bin/nc", "-n", "-z", "-w", "2", "127.0.0.1", strconv.Itoa(p))
	}
	for _, c := range []struct {
		name  string
		run   func() (Output, error)
		allow bool
	}{
		{"connect to the allowed port", func() (Output, error) { return connect(port) }, true},
		{"connect to another port", func() (Output, error) { return connect(decoy.Port()) }, false},
		{"read its own folder", func() (Output, error) { return try("/bin/ls", work) }, true},
		{"read the home folder", func() (Output, error) { return try("/bin/ls", home) }, false},
	} {
		out, err := c.run()
		if err != nil {
			return fmt.Errorf("%w: %w", Reason("the self-test did not finish"), err)
		}
		if worked := out.ExitCode == 0; worked && !c.allow || !c.allow && len(out.Stdout) > 0 {
			return Reason("the self-test failed: a sealed program could " + c.name)
		} else if !worked && c.allow {
			return Reason("the self-test failed: a sealed program could not " + c.name)
		}
	}
	if err := decoy.Reach(); err != nil || decoy.Hits() != 2 {
		return Reason("the self-test failed: something else connected to its port")
	}
	return nil
}

// sealed is the only place that starts a program, and it always uses the sandbox.
func sealed(ctx context.Context, work, program string, args []string, port int, timeout time.Duration, max int) (Output, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	full := append([]string{"-D", "PROGRAM=" + program, "-D", "WORK=" + work, "-D", "PORT=" + strconv.Itoa(port), "-p", profile, program}, args...)
	cmd := exec.CommandContext(ctx, sandboxExec, full...)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + work, "PATH=" + work, "PWD=" + work}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stop := func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Cancel, cmd.WaitDelay = stop, time.Second
	stdout, stderr := &limited{max: max, stop: cancel}, &limited{max: max, stop: cancel}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	name := filepath.Base(program)
	if err := cmd.Start(); err != nil {
		return Output{}, fmt.Errorf("run %s: %w", name, err)
	}
	err := cmd.Wait()
	stop() // whatever is left of its group
	if stdout.over || stderr.over {
		return Output{}, fmt.Errorf("%s produced too much output", name)
	}
	if ctx.Err() != nil {
		return Output{}, fmt.Errorf("%s stopped: %w", name, ctx.Err())
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !exit.Exited()) {
		return Output{}, fmt.Errorf("run %s: %w", name, err)
	}
	return Output{ExitCode: cmd.ProcessState.ExitCode(), Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes()}, nil
}

// limited keeps up to max bytes, and stops the program when there are more.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
	stop func()
}

func (l *limited) Write(p []byte) (int, error) {
	if keep := l.max - l.buf.Len(); len(p) > keep {
		l.over = true
		l.stop()
		l.buf.Write(p[:keep])
		return len(p), nil
	}
	return l.buf.Write(p)
}
