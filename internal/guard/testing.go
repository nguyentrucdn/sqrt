package guard

import "testing"

// NewForTest returns a guard that allows only the given host:port values,
// over http and on this computer. It panics outside a test.
func NewForTest(hosts ...string) *Guard {
	if !testing.Testing() {
		panic("guard.NewForTest called outside a test")
	}
	return newGuard(true, hosts)
}
