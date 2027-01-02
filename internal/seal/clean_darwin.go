package seal

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

// changed is when the system last changed a file's entry. Unlike the other dates, a
// program cannot set it.
func changed(st *syscall.Stat_t) time.Time { return time.Unix(st.Ctimespec.Unix()) }

// unlock clears what can stop the owner from removing name in the folder at: flags, the
// access list and, for a folder, its mode. A link itself is changed, not its target.
func unlock(at *os.File, name string, folder bool) {
	// From sys/attr.h and sys/kauth.h.
	const (
		accessMask, flags, extendedSecurity = 0x00020000, 0x00040000, 0x00400000
		fileSecurityMagic, noAccessList     = 0x012cc16d, 1<<32 - 1
	)
	set(at, name, flags, []uint32{0})
	// A reference to what follows it (offset 8, 44 bytes): magic, owner and group (empty),
	// then the number of entries in the access list, and its flags.
	set(at, name, extendedSecurity, []uint32{8, 44, fileSecurityMagic, 0, 0, 0, 0, 0, 0, 0, 0, noAccessList, 0})
	if folder {
		set(at, name, accessMask, []uint32{0o700})
	}
}

// set calls setattrlistat, which can change a link itself. Errors are ignored: if they
// matter, removing fails.
func set(at *os.File, name string, attribute uint32, value []uint32) {
	const setattrlistat, noFollow = 524, 1
	list := struct {
		count, _                       uint16
		common, vol, dir, file, forked uint32
	}{count: 5, common: attribute}
	path, err := syscall.BytePtrFromString(name)
	if err != nil {
		return
	}
	syscall.Syscall6(setattrlistat, at.Fd(), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&list)),
		uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)*4), noFollow)
}
