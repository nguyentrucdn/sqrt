//go:build !darwin

package seal

import (
	"os"
	"syscall"
	"time"
)

// Nothing runs sealed here, so there is nothing to clean.
func changed(*syscall.Stat_t) time.Time { return time.Now() }

func unlock(*os.File, string, bool) {}
