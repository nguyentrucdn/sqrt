package attack

import "testing"

// QuickForTest removes the pauses between the requests of the change tests. It panics
// outside a test.
func QuickForTest() {
	if !testing.Testing() {
		panic("the pauses were removed outside a test")
	}
	attemptGap, steadyGap, lateGap = 0, 0, 0
}
