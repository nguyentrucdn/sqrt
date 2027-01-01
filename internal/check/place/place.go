// Package place tells an app's real code from its tests and examples.
package place

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
)

var example = regexp.MustCompile(`(^|/)(tests?|__tests__|specs?|examples?|fixtures|__fixtures__|testdata|docs?|demos?|mocks?|__mocks__|samples?)/` +
	`|(^|/)test_[^/]*$|[._](test|spec)\.[a-z]+$`)

// IsExample reports whether a file is a test, example or document. These often
// hold made-up keys and deliberately unsafe code.
func IsExample(path string) bool { return example.MatchString(strings.ToLower(path)) }

// Relative returns path below root, or "" if it is not inside.
func Relative(root, path string) string {
	roots := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		roots = append(roots, real)
	}
	for _, r := range roots {
		if rel, err := filepath.Rel(r, path); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return ""
}

// LastLine returns the last line of an engine's messages.
func LastLine(b []byte) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return string(lines[len(lines)-1])
}
