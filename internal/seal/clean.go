package seal

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

const (
	prefix = "sqrt-sealed-"
	// A folder this old was left by a sqrt that was killed: no run may take longer than
	// maxTimeout. The rest of the day is for a computer that slept during a run.
	oldAfter = 24 * time.Hour
)

var (
	ourFolder = regexp.MustCompile(`^` + prefix + `\d+$`)
	clock     = time.Now // tests replace it
)

// folder makes an empty folder. The sandbox compares real paths, so links are resolved.
func folder() (dir string, remove func() error, err error) {
	dir, err = os.MkdirTemp("", prefix)
	if err != nil {
		return "", nil, err
	}
	remove = func() error {
		if err := clean(dir); err != nil {
			return fmt.Errorf("the temporary folder %s could not be removed: %w", dir, err)
		}
		return nil
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		remove()
		return "", nil, err
	}
	return real, remove, nil
}

// clean removes a folder, also when the program in it locked files or folders.
func clean(dir string) error {
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	if at, err := parent.Open("."); err == nil {
		unlockAll(parent, at, filepath.Base(dir))
		at.Close()
	}
	return parent.RemoveAll(filepath.Base(dir))
}

// unlockAll makes name, in the folder that parent and at both stand for, removable, with
// all that is in it. It never follows a link. Errors show when the folder is removed.
func unlockAll(parent *os.Root, at *os.File, name string) {
	info, err := parent.Lstat(name)
	if err != nil {
		return
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || !info.IsDir() && st.Nlink > 1 {
		return // the same file may have a name outside
	}
	unlock(at, name, info.IsDir())
	if !info.IsDir() {
		return
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return
	}
	defer sub.Close()
	in, err := sub.Open(".")
	if err != nil {
		return
	}
	defer in.Close()
	if now, err := in.Stat(); err != nil || !os.SameFile(info, now) {
		return // replaced by something else
	}
	names, _ := in.Readdirnames(-1)
	for _, n := range names {
		unlockAll(sub, in, n)
	}
}

// removeOld removes what an earlier sqrt left when it was killed. It is only tidying, so
// a folder that cannot be removed does not stop the run.
func removeOld(now time.Time, uid int) {
	entries, _ := os.ReadDir(os.TempDir())
	for _, e := range entries {
		if !ourFolder.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(os.TempDir(), e.Name())
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && now.Sub(changed(st)) > oldAfter {
			clean(dir)
		}
	}
}
