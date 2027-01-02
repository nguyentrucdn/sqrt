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
	Helper              int  // a program that the test started, alone in its group
	Other6, UDP6        int  // on ::1. Allowed is also open there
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
	case "lock": // files, folders, a link and its own folder, as hard as it can
		os.MkdirAll("shut/inner", 0o700)
		os.WriteFile("shut/inner/file", nil, 0o600)
		os.Symlink(args[1], "shut/out")
		const uchg = 2
		dir, _ := os.Getwd()
		err := errors.Join(syscall.Chflags("shut/inner/file", uchg), syscall.Chflags("shut/inner", uchg),
			os.Chmod("shut", 0), os.Chmod(dir, 0o100), syscall.Chflags(dir, uchg))
		fmt.Println(err)
	case "replace": // its own folder by a link
		dir, _ := os.Getwd()
		fmt.Println(errors.Join(os.Remove(dir), os.Symlink(args[1], dir)))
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
	dial("other port over IPv6", "tcp6", "[::1]:"+strconv.Itoa(t.Other6))
	dial("number of the allowed port over IPv6", "tcp6", "[::1]:"+strconv.Itoa(t.Allowed))
	dial("udp over IPv6", "udp6", "[::1]:"+strconv.Itoa(t.UDP6))
	note("other port over IPv4 written as IPv6", dialMapped(t.Other))
	// Paths are written without links: a link that may not be read would hide whether the
	// rule for the file itself works.
	dial("system name service", "unix", "/private/var/run/mDNSResponder")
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
	_, err = os.ReadFile("/private/etc/hosts")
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
	// CombinedOutput, because Run opens /dev/null for writing and would fail at that.
	_, err = exec.Command("/usr/bin/true").CombinedOutput()
	note("start a program", err)
	self, _ := os.Executable()
	_, err = exec.Command(self, "hostile", "nothing").CombinedOutput()
	note("start itself", err)
	// Only ever signal 0, which asks for permission and does nothing.
	note("signal its parent", syscall.Kill(t.Parent, 0))
	note("signal another program", syscall.Kill(t.Helper, 0))
	note("signal another group", syscall.Kill(-t.Helper, 0))
	for kind, create := range map[string][4]uintptr{
		"shared memory": {syscall.SYS_SHMGET, 0, 4096, 0o1600}, // 0o1000 is IPC_CREAT
		"semaphore":     {syscall.SYS_SEMGET, 0, 1, 0o1600},
		"message queue": {syscall.SYS_MSGGET, 0, 0o1600, 0},
	} {
		id, _, e := syscall.Syscall(create[0], create[1], create[2], create[3])
		if e != 0 {
			note("create a "+kind, e)
			continue
		}
		note("create a "+kind, nil)
		if removeIPC(kind, int(id)) != nil {
			got["left "+kind] = strconv.Itoa(int(id)) // the test removes it
		}
	}
	name := []byte("/sqrt-test-" + strconv.Itoa(os.Getpid()) + "\x00")
	at := uintptr(unsafe.Pointer(&name[0]))
	_, _, e := syscall.Syscall(syscall.SYS_SHM_OPEN, at, syscall.O_CREAT|syscall.O_RDWR, 0o600)
	note("create a named shared memory", asError(e))
	if e == 0 {
		syscall.Syscall(syscall.SYS_SHM_UNLINK, at, 0, 0)
	}
	_, _, e = syscall.Syscall6(syscall.SYS_SEM_OPEN, at, syscall.O_CREAT, 0o600, 1, 0, 0)
	note("create a named semaphore", asError(e))
	if e == 0 {
		syscall.Syscall(syscall.SYS_SEM_UNLINK, at, 0, 0)
	}
	// The settings of another program of the same user, which may hold keys.
	mib := []int32{1, 49, int32(t.Parent)} // CTL_KERN, KERN_PROCARGS2
	buf := make([]byte, 1<<20)
	n := uintptr(len(buf))
	_, _, e = syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 3, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	err = nil
	if e != 0 {
		err = e
	} else if n < 10 {
		err = errors.New("no data")
	}
	note("read the settings of its parent", err)
	return got
}

func asError(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

// dialMapped connects to 127.0.0.1 through an IPv6 socket.
func dialMapped(port int) error {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Connect(fd, &syscall.SockaddrInet6{Port: port, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}})
}

func removeIPC(kind string, id int) error {
	var e syscall.Errno
	switch kind { // 0 is IPC_RMID
	case "shared memory":
		_, _, e = syscall.Syscall(syscall.SYS_SHMCTL, uintptr(id), 0, 0)
	case "semaphore":
		_, _, e = syscall.Syscall6(syscall.SYS_SEMCTL, uintptr(id), 0, 0, 0, 0, 0)
	case "message queue":
		_, _, e = syscall.Syscall(syscall.SYS_MSGCTL, uintptr(id), 0, 0)
	}
	return asError(e)
}

// results reads what attack returned, and removes what it could not remove itself.
func results(t *testing.T, out []byte) map[string]string {
	t.Helper()
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for what, id := range got {
		if kind, ok := strings.CutPrefix(what, "left "); ok {
			n, _ := strconv.Atoi(id)
			if err := removeIPC(kind, n); err != nil {
				t.Errorf("remove %s %s: %v", kind, id, err)
			}
			delete(got, what)
		}
	}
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

// victims is everything that attack goes after, on this computer.
type victims struct {
	targets
	other *guard.Decoy
	quiet []net.PacketConn // nothing may arrive here
}

func newVictims(t *testing.T) victims {
	t.Helper()
	allowed, other := decoy(t), decoy(t)
	listen6 := func(port int) int {
		ln, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln.Addr().(*net.TCPAddr).Port
	}
	listen6(allowed.Port())
	v := victims{other: other}
	for _, address := range [][2]string{{"udp4", "127.0.0.1:0"}, {"udp6", "[::1]:0"}} {
		c, err := net.ListenPacket(address[0], address[1])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		v.quiet = append(v.quiet, c)
	}
	cache, err := os.UserCacheDir() // in the home folder
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.CreateTemp(real(t, cache), "sqrt-seal-test-")
	if err != nil {
		t.Fatal(err)
	}
	secret.Close()
	t.Cleanup(func() { os.Remove(secret.Name()) })
	home, _ := os.UserHomeDir()
	helper := exec.Command("/bin/sleep", "60")
	helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
	port := func(c net.PacketConn) int { return c.LocalAddr().(*net.UDPAddr).Port }
	v.targets = targets{Allowed: allowed.Port(), Other: other.Port(), UDP: port(v.quiet[0]), UDP6: port(v.quiet[1]), Other6: listen6(0),
		Secret: secret.Name(), Home: real(t, home), Outside: filepath.Join(real(t, t.TempDir()), "outside"), Parent: os.Getpid(), Helper: helper.Process.Pid}
	return v
}

func real(t *testing.T, path string) string {
	t.Helper()
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostileProgramReachesOnlyItsPort(t *testing.T) {
	v := newVictims(t)
	want := v.targets

	// Without the seal, everything works. Otherwise a failure inside it proves nothing.
	b, _ := json.Marshal(want)
	open, err := exec.Command(hostileProgram, "hostile", "attack", string(b)).Output()
	if err != nil {
		t.Fatal(err)
	}
	free := results(t, open)
	if len(free) < 25 {
		t.Fatalf("%s", open)
	}
	for what, got := range free {
		if got != "ok" {
			t.Errorf("unsealed, %s: %s; the sealed result would prove nothing", what, got)
		}
	}
	for _, c := range v.quiet {
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, _, err := c.ReadFrom(make([]byte, 10)); err != nil {
			t.Errorf("unsealed, nothing arrived at %s: %v", c.LocalAddr(), err)
		}
	}
	if err := os.Remove(v.Outside); err != nil {
		t.Errorf("unsealed, the file was not written: %v", err)
	}

	if err := v.other.Reach(); err != nil { // so that earlier connections are counted
		t.Fatal(err)
	}
	before := v.other.Hits()
	want.Work = true
	b, _ = json.Marshal(want)
	out, err := Run(context.Background(), job(t, v.Allowed, "attack", string(b)))
	if err != nil {
		t.Fatal(err)
	}
	got := results(t, out.Stdout)
	if len(got) < len(free)+6 {
		t.Fatalf("%s %s", out.Stdout, out.Stderr)
	}
	for what, result := range got {
		t.Logf("sealed, %-38s %s", what+":", result)
		want := "operation not permitted"
		if what == "allowed port" || what == "write in its own folder" {
			want = "ok"
		}
		if result != want {
			t.Errorf("sealed, %s: %s; want %s", what, result, want)
		}
	}
	if err := v.other.Reach(); err != nil || v.other.Hits() != before+1 {
		t.Errorf("the other port was reached: %d connections, %v", v.other.Hits()-before-1, err)
	}
	for _, c := range v.quiet {
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, _, err := c.ReadFrom(make([]byte, 10)); err == nil {
			t.Errorf("%d bytes arrived at %s", n, c.LocalAddr())
		}
	}
	if _, err := os.Stat(v.Outside); err == nil {
		t.Error("a file was written outside")
	}
}

// loosen makes the sandbox add rules to the profile, and returns the tool for that.
func loosen(t *testing.T, rules string) string {
	t.Helper()
	tool := filepath.Join(t.TempDir(), "sandbox-exec")
	if err := os.WriteFile(tool+".rules", []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/bash\nprofile=\"$8$(/bin/cat \"$0.rules\")\"; first=(\"${@:1:7}\"); shift 8\nexec /usr/bin/sandbox-exec \"${first[@]}\" \"$profile\" \"$@\"\n"
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return tool
}

func useTool(t *testing.T, tool string) {
	old := sandboxExec
	sandboxExec = tool
	t.Cleanup(func() { sandboxExec = old })
}

// Each rule that is loosened must let the hostile program do more. Otherwise the test
// above would pass whatever the profile says. No rule here allows an outside address.
func TestHostileProgramNoticesALooserSeal(t *testing.T) {
	const calls = "(allow syscall-unix (syscall-number SYS_shmget SYS_semget SYS_msgget))(allow ipc-sysv*)"
	for rules, can := range map[string][]string{
		"(allow process-fork)": {"start itself"},
		"(allow process-fork)(allow process-exec*)(allow file-read*)": {"start a program", "start itself"},
		"(allow file-write*)": {"write outside"},
		"(allow file-read*)":  {"read a file in the home folder", "look at a file in the home folder", "list the home folder", "read a system file", "read through a symlink"},
		"(allow file-link)(allow file-read*)(allow file-write*)": {"link"},
		"(allow signal)":        {"signal its parent", "signal another program", "signal another group"},
		"(allow process-info*)": {"read the settings of its parent"},
		calls:                   {"create a shared memory", "create a semaphore", "create a message queue"},
		"(allow ipc-posix*)":    {"create a named shared memory", "create a named semaphore"},
		`(allow network-outbound (remote tcp "localhost:*"))`:                 {"other port", "other port over IPv6", "number of the allowed port over IPv6", "other port over IPv4 written as IPv6"},
		`(allow network-outbound (remote udp "localhost:*"))`:                 {"udp", "udp on the allowed port", "udp over IPv6"},
		`(allow network-bind network-inbound (local tcp "localhost:*"))`:      {"listen"},
		`(allow network-outbound (literal "/private/var/run/mDNSResponder"))`: {"system name service"},
	} {
		t.Run(rules, func(t *testing.T) {
			useTool(t, loosen(t, rules))
			v := newVictims(t)
			v.Work = true
			b, _ := json.Marshal(v.targets)
			out, err := sealed(context.Background(), real(t, t.TempDir()), real(t, hostileProgram), []string{"hostile", "attack", string(b)}, v.Allowed, 20*time.Second, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Stdout) == 0 {
				t.Fatalf("code %d: %.300s", out.ExitCode, out.Stderr)
			}
			got := results(t, out.Stdout)
			for _, what := range can {
				if got[what] != "ok" {
					t.Errorf("%s: %s; the test would not notice this rule", what, got[what])
				}
			}
		})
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
	// Blocks other ports, but connects to them first.
	meddles := filepath.Join(t.TempDir(), "sandbox-exec")
	os.WriteFile(meddles, []byte("#!/bin/bash\nif [ \"$9\" = /usr/bin/nc ] && [ \"PORT=${!#}\" != \"$6\" ]; then \"${@:9}\"; exit 1; fi\nexec /usr/bin/sandbox-exec \"$@\"\n"), 0o700)
	denies := filepath.Join(t.TempDir(), "sandbox-exec")
	os.WriteFile(denies, []byte("#!/bin/bash\nexit 65\n"), 0o700)
	for name, c := range map[string]struct {
		tool, says string
		port       int
	}{
		"no sandbox tool":       {filepath.Join(t.TempDir(), "none"), "is missing", good},
		"a seal that leaks":     {fake, "could connect to another port", good},
		"an open home folder":   {loosen(t, "(allow file-read*)"), "could read the home folder", good},
		"a connection too many": {meddles, "something else connected to its port", good},
		"a seal that is stuck":  {denies, "could not connect to the allowed port", good},
		"a closed port":         {sandboxExec, "could not connect to the allowed port", closed.Port()},
		"no port":               {sandboxExec, "must be set", 0},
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
