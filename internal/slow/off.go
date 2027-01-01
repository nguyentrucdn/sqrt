//go:build !race

// Package slow tells tests that measure time how much slower this build is.
package slow

// Factor multiplies time limits in tests.
const Factor = 1
