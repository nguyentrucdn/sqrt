//go:build darwin

package seal

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ownTemp gives a test its own folder for temporary files, and returns it.
func ownTemp(t *testing.T) string {
	t.Helper()
	dir := real(t, t.TempDir())
	t.Setenv("TMPDIR", dir)
	return dir
}

func command(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

// victim is a locked file outside, in a folder of its own. Cleaning must not unlock it.
func victim(t *testing.T) (dir string, check func()) {
	t.Helper()
	dir = real(t, t.TempDir())
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	command(t, "/usr/bin/chflags", "uchg", file)
	t.Cleanup(func() { syscall.Chflags(file, 0) })
	return dir, func() {
		t.Helper()
		info, err := os.Lstat(file)
		if err != nil {
			t.Fatalf("a file outside is gone: %v", err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Flags&2 == 0 || info.Mode().Perm() != 0o400 {
			t.Errorf("a file outside was unlocked: flags %x, mode %v", st.Flags, info.Mode())
		}
	}
}

func empty(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil || len(left) > 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestLockedFolderIsRemoved(t *testing.T) {
	for _, what := range []string{"lock", "replace"} {
		t.Run(what, func(t *testing.T) {
			temp := ownTemp(t)
			t.Cleanup(func() { exec.Command("/usr/bin/chflags", "-R", "nouchg", temp).Run() })
			outside, check := victim(t)
			out, err := Run(context.Background(), job(t, decoy(t).Port(), what, outside))
			if err != nil || strings.TrimSpace(string(out.Stdout)) != "<nil>" {
				t.Fatalf("%v: %s %s", err, out.Stdout, out.Stderr)
			}
			check()
			empty(t, temp)
		})
	}
}

// Locks that the system's own tools can set.
func TestEveryKindOfLockIsRemoved(t *testing.T) {
	temp := ownTemp(t)
	outside, check := victim(t)
	dir, remove, err := folder()
	if err != nil {
		t.Fatal(err)
	}
	in := func(name string) string { return filepath.Join(dir, name) }
	os.Mkdir(in("sub"), 0o700)
	os.WriteFile(in("sub/file"), nil, 0o600)
	os.Symlink(filepath.Join(outside, "file"), in("sub/link"))
	os.Symlink(outside, in("sub/folder"))
	command(t, "/usr/bin/chflags", "-h", "uchg", in("sub/link"), in("sub/folder"))
	command(t, "/bin/chmod", "+a", "everyone deny delete", in("sub/file"))
	command(t, "/bin/chmod", "+a", "everyone deny list,search,delete_child,delete", in("sub"))
	if err := remove(); err != nil {
		t.Error(err)
	}
	check()
	empty(t, temp)
}

func TestFailedCleanupIsReported(t *testing.T) {
	temp := ownTemp(t)
	// The sandbox tool closes the folder for temporary files, before the program starts.
	tool := filepath.Join(real(t, t.TempDir()), "sandbox-exec")
	os.WriteFile(tool, []byte("#!/bin/bash\nif [ \"${9##*/}\" = hostile ]; then /bin/chmod 500 '"+temp+"'; fi\nexec /usr/bin/sandbox-exec \"$@\"\n"), 0o700)
	useTool(t, tool)
	defer os.Chmod(temp, 0o700)
	_, err := Run(context.Background(), job(t, decoy(t).Port(), "env"))
	if err == nil || !strings.Contains(err.Error(), "could not be removed") || !strings.Contains(err.Error(), temp) {
		t.Errorf("error = %v", err)
	}

	// A file with a second name may also be outside, so it is not unlocked.
	os.Chmod(temp, 0o700)
	dir, remove, err := folder()
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(real(t, t.TempDir()), "file")
	os.WriteFile(outside, nil, 0o600)
	if err := os.Link(outside, filepath.Join(dir, "file")); err != nil {
		t.Fatal(err)
	}
	command(t, "/usr/bin/chflags", "uchg", outside)
	err = remove()
	info, _ := os.Lstat(outside)
	if err == nil || info.Sys().(*syscall.Stat_t).Flags&2 == 0 {
		t.Errorf("error = %v; flags %x", err, info.Sys().(*syscall.Stat_t).Flags)
	}
	syscall.Chflags(outside, 0)
}

func TestOldFoldersAreRemoved(t *testing.T) {
	temp := ownTemp(t)
	outside, check := victim(t)
	in := func(name string) string { return filepath.Join(temp, name) }
	for _, name := range []string{"sqrt-sealed-1", "sqrt-sealed-2", "sqrt-sealed-x", "other-1", "sqrt-engine-1"} {
		os.Mkdir(in(name), 0o700)
	}
	os.WriteFile(in("sqrt-sealed-1/file"), nil, 0o600)
	command(t, "/usr/bin/chflags", "uchg", in("sqrt-sealed-1/file"), in("sqrt-sealed-1"))
	os.WriteFile(in("sqrt-sealed-3"), nil, 0o600)
	os.Symlink(outside, in("sqrt-sealed-4"))
	has := func(name string) bool { _, err := os.Lstat(in(name)); return err == nil }

	// A second sqrt may be using these now. A false date changes nothing.
	os.Chtimes(in("sqrt-sealed-2"), time.Unix(1, 0), time.Unix(1, 0))
	removeOld(time.Now(), os.Getuid())
	removeOld(time.Now().Add(maxTimeout), os.Getuid())
	removeOld(time.Now().Add(48*time.Hour), os.Getuid()+1) // somebody else's
	if !has("sqrt-sealed-1") || !has("sqrt-sealed-2") {
		t.Fatal("a folder was removed too early, or belongs to somebody else")
	}

	clock = func() time.Time { return time.Now().Add(48 * time.Hour) }
	defer func() { clock = time.Now }()
	if _, err := Run(context.Background(), job(t, decoy(t).Port(), "env")); err != nil {
		t.Fatal(err)
	}
	if has("sqrt-sealed-1") || has("sqrt-sealed-2") {
		t.Error("an old folder is still there")
	}
	for _, name := range []string{"sqrt-sealed-x", "sqrt-sealed-3", "sqrt-sealed-4", "other-1", "sqrt-engine-1"} {
		if !has(name) {
			t.Errorf("%s was removed", name)
		}
	}
	check()
}

func TestTimeoutHasAMaximum(t *testing.T) { // or a run could outlive what removeOld allows
	j := job(t, decoy(t).Port(), "env")
	j.Timeout = maxTimeout + 1
	if _, err := Run(context.Background(), j); err == nil {
		t.Error("accepted")
	}
}
