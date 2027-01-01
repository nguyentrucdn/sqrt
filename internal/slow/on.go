//go:build race

package slow

// Factor is for the race checker, which slows this kind of code 20 to 30 times.
const Factor = 40
