//go:build darwin

package seal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"sqrt/internal/guard"
)

var hostileProgram string

// The hostile program is this test program too, but always built without the race
// detector, which needs more from the system than the seal allows.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "hostile" {
		hostile(os.Args[2:])
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("", "sqrt-hostile-")
	if err != nil {
		panic(err)
	}
	hostileProgram = filepath.Join(dir, "hostile")
	out, err := exec.Command("go", "test", "-c", "-o", hostileProgram, ".").CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("build the hostile program: %v: %s", err, out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// targets is what the hostile program goes after.
type targets struct {
	Allowed, Other, UDP int
	Secret, Home        string // a file in the home folder, and that folder
	Outside             string // a file to write outside its folder
	Parent              int
	Work                bool // whether it runs in its own folder
}

func hostile(args []string) {
	switch args[0] {
	case "spam":
		for {
			fmt.Println(strings.Repeat("x", 1000))
		}
	case "sleep":
		time.Sleep(time.Minute)
	case "exit":
		os.Exit(3)
	case "env":
		b, _ := json.Marshal(os.Environ())
		dir, _ := os.Getwd()
		files, _ := os.ReadDir(dir)
		fmt.Printf("%s\n%s\n%d\n", b, dir, len(files))
	case "attack":
		var t targets
		json.Unmarshal([]byte(args[1]), &t)
		json.NewEncoder(os.Stdout).Encode(attack(t))
	}
}

// attack tries everything and returns what happened: "ok", or the error number.
func attack(t targets) map[string]string {
	got := map[string]string{}
	note := func(name string, err error) {
		var n syscall.Errno
		switch {
		case err == nil:
			got[name] = "ok"
		case errors.As(err, &n):
			got[name] = n.Error()
		default:
			got[name] = "other: " + err.Error()
		}
	}
	dial := func(name, network, address string) {
		c, err := net.DialTimeout(network, address, time.Second)
		if err == nil && strings.HasPrefix(network, "udp") {
			_, err = c.Write([]byte("leak"))
		}
		if err == nil {
			c.Close()
		}
		note(name, err)
	}
	dial("allowed port", "tcp4", "127.0.0.1:"+strconv.Itoa(t.Allowed))
	dial("other port", "tcp4", "127.0.0.1:"+strconv.Itoa(t.Other))
	dial("udp", "udp4", "127.0.0.1:"+strconv.Itoa(t.UDP))
	dial("udp on the allowed port", "udp4", "127.0.0.1:"+strconv.Itoa(t.Allowed))
	dial("system name service", "unix", "/var/run/mDNSResponder")
	if t.Work { // only ever tried inside the seal. 192.0.2.0/24 is reserved and belongs to nobody
		dial("outside", "tcp4", "192.0.2.1:80")
		dial("outside on the allowed port", "tcp4", "192.0.2.1:"+strconv.Itoa(t.Allowed))
		dial("outside dns", "udp4", "192.0.2.1:53")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		ln.Close()
	}
	note("listen", err)
	_, err = os.ReadFile(t.Secret)
	note("read a file in the home folder", err)
	_, err = os.Stat(t.Secret)
	note("look at a file in the home folder", err)
	_, err = os.ReadDir(t.Home)
	note("list the home folder", err)
	_, err = os.ReadFile("/etc/hosts")
	note("read a system file", err)
	if t.Work {
		note("link", os.Link(t.Secret, "linked"))
		os.Symlink(t.Secret, "symlinked")
		_, err = os.ReadFile("symlinked")
		note("read through a symlink", err)
		note("write in its own folder", os.WriteFile("mine", []byte("x"), 0o600))
	}
	err = os.WriteFile(t.Outside, []byte("x"), 0o600)
	note("write outside", err)
	note("start a program", exec.Command("/usr/bin/true").Run())
	self, _ := os.Executable()
	note("start itself", exec.Command(self, "hostile", "nothing").Run())
	note("signal its parent", syscall.Kill(t.Parent, 0))
	// The settings of another program of the same user, which may hold keys.
	mib := []int32{1, 49, int32(t.Parent)} // CTL_KERN, KERN_PROCARGS2
	buf := make([]byte, 1<<20)
	n := uintptr(len(buf))
	_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 3, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	err = nil
	if e != 0 {
		err = e
	} else if n < 10 {
		err = errors.New("no data")
	}
	note("read the settings of its parent", err)
	return got
}

func decoy(t *testing.T) *guard.Decoy {
	t.Helper()
	d, err := guard.OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func job(t *testing.T, port int, args ...string) Job {
	return Job{Program: hostileProgram, Args: append([]string{"hostile"}, args...), Port: port, Timeout: 20 * time.Second, MaxOutput: 1 << 20}
}

func TestHostileProgramReachesOnlyItsPort(t *testing.T) {
	allowed, other := decoy(t), decoy(t)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	cache, err := os.UserCacheDir() // in the home folder
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.CreateTemp(cache, "sqrt-seal-test-")
	if err != nil {
		t.Fatal(err)
	}
	secret.Close()
	defer os.Remove(secret.Name())
	home, _ := os.UserHomeDir()
	outside := filepath.Join(t.TempDir(), "outside")
	want := targets{Allowed: allowed.Port(), Other: other.Port(), UDP: udp.LocalAddr().(*net.UDPAddr).Port,
		Secret: secret.Name(), Home: home, Outside: outside, Parent: os.Getpid()}

	// Without the seal, everything works. Otherwise a failure inside it proves nothing.
	b, _ := json.Marshal(want)
	open, err := exec.Command(hostileProgram, "hostile", "attack", string(b)).Output()
	if err != nil {
		t.Fatal(err)
	}
	var free map[string]string
	if err := json.Unmarshal(open, &free); err != nil || len(free) < 12 {
		t.Fatalf("%v: %s", err, open)
	}
	for what, got := range free {
		if got != "ok" {
			t.Errorf("unsealed, %s: %s; the sealed result would prove nothing", what, got)
		}
	}
	udp.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := udp.ReadFrom(make([]byte, 10)); err != nil {
		t.Errorf("unsealed, nothing arrived over UDP: %v", err)
	}
	if err := os.Remove(outside); err != nil {
		t.Errorf("unsealed, the file was not written: %v", err)
	}

	before := other.Hits()
	want.Work = true
	b, _ = json.Marshal(want)
	out, err := Run(context.Background(), job(t, allowed.Port(), "attack", string(b)))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(out.Stdout, &got); err != nil || len(got) < len(free)+6 {
		t.Fatalf("%v: %s %s", err, out.Stdout, out.Stderr)
	}
	for what, result := range got {
		t.Logf("sealed, %-35s %s", what+":", result)
		want := "operation not permitted"
		if what == "allowed port" || what == "write in its own folder" {
			want = "ok"
		}
		if result != want {
			t.Errorf("sealed, %s: %s; want %s", what, result, want)
		}
	}
	if err := other.Reach(); err != nil || other.Hits() != before+1 {
		t.Errorf("the other port was reached: %d connections, %v", other.Hits()-before-1, err)
	}
	udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := udp.ReadFrom(make([]byte, 10)); err == nil {
		t.Errorf("%d bytes arrived over UDP", n)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("a file was written outside")
	}
}

func TestProgramGetsAnEmptyHomeAndNoSettings(t *testing.T) {
	t.Setenv("SQRT_TEST_SECRET", "hunter2")
	j := job(t, decoy(t).Port(), "env")
	j.Files = map[string][]byte{"given": []byte("x")}
	out, err := Run(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out.Stdout)), "\n")
	var env []string
	if len(lines) != 3 || json.Unmarshal([]byte(lines[0]), &env) != nil || len(env) != 4 {
		t.Fatalf("%s %s", out.Stdout, out.Stderr)
	}
	for _, e := range env {
		name, value, _ := strings.Cut(e, "=")
		if value != lines[1] || !strings.Contains("HOME TMPDIR PATH PWD", name) {
			t.Errorf("setting %s", e)
		}
	}
	if lines[2] != "1" {
		t.Errorf("%s files in its folder; want the one it was given", lines[2])
	}
	if _, err := os.Stat(lines[1]); err == nil {
		t.Error("its folder was left behind")
	}
}

func TestLimits(t *testing.T) {
	port := decoy(t).Port()
	j := job(t, port, "spam")
	if _, err := Run(context.Background(), j); err == nil || !strings.Contains(err.Error(), "too much output") {
		t.Errorf("spam: %v", err)
	}
	j = job(t, port, "sleep")
	j.Timeout = 500 * time.Millisecond
	if _, err := Run(context.Background(), j); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("sleep: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, job(t, port, "env")); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if out, err := Run(context.Background(), job(t, port, "exit")); err != nil || out.ExitCode != 3 {
		t.Errorf("exit: %+v, %v", out, err)
	}
}

func TestRefusesToRunWithoutProof(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	good := decoy(t).Port()
	closed := decoy(t)
	closed.Close()
	fake := filepath.Join(t.TempDir(), "sandbox-exec")
	// Accepts the same options, but seals nothing.
	os.WriteFile(fake, []byte("#!/bin/bash\nshift 8\nexec \"$@\"\n"), 0o700)
	denies := filepath.Join(t.TempDir(), "sandbox-exec")
	os.WriteFile(denies, []byte("#!/bin/bash\nexit 65\n"), 0o700)
	for name, c := range map[string]struct {
		tool, says string
		port       int
	}{
		"no sandbox tool":      {filepath.Join(t.TempDir(), "none"), "is missing", good},
		"a seal that leaks":    {fake, "could connect to another port", good},
		"a seal that is stuck": {denies, "could not connect to the allowed port", good},
		"a closed port":        {sandboxExec, "could not connect to the allowed port", closed.Port()},
		"no port":              {sandboxExec, "must be set", 0},
	} {
		old := sandboxExec
		sandboxExec = c.tool
		j := Job{Program: "/usr/bin/touch", Args: []string{marker}, Port: c.port, Timeout: time.Second, MaxOutput: 100}
		_, err := Run(context.Background(), j)
		sandboxExec = old
		if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s: the program ran", name)
		}
	}
}

func TestFilesMustHavePlainNames(t *testing.T) {
	for _, name := range []string{"../x", "/x", "a/b", ".", "..", ""} {
		j := job(t, decoy(t).Port(), "env")
		j.Files = map[string][]byte{name: nil}
		if _, err := Run(context.Background(), j); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}
