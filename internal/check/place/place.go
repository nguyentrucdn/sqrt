// Package place tells an app's real code from its tests and examples.
package place

import (
	"regexp"
	"strings"
)

var example = regexp.MustCompile(`(^|/)(tests?|__tests__|specs?|examples?|fixtures|__fixtures__|testdata|docs?|demos?|mocks?|__mocks__|samples?)/` +
	`|(^|/)test_[^/]*$|[._](test|spec)\.[a-z]+$`)

// IsExample reports whether a file is a test, example or document. These often
// hold made-up keys and deliberately unsafe code.
func IsExample(path string) bool { return example.MatchString(strings.ToLower(path)) }
