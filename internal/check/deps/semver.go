package deps

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// semver is one version as npm orders them.
type semver struct {
	n   [3]int
	pre []string // parts of a pre-release name, such as beta.2
}

// bound is one limit on a version, such as >=1.2.0.
type bound struct {
	op string
	v  semver
}

var (
	// A version, where minor and patch may be missing or a wildcard.
	partial   = regexp.MustCompile(`^[v=]*([0-9]+|[xX*])(?:\.([0-9]+|[xX*]))?(?:\.([0-9]+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)
	operator  = regexp.MustCompile(`^(>=|<=|>|<|=|\^|~>|~)?(.*)$`)
	opSpaces  = regexp.MustCompile(`(>=|<=|>|<|=|\^|~>|~)\s+`)
	hyphenate = regexp.MustCompile(`^(\S+)\s+-\s+(\S+)$`)
)

// parsePartial also returns how many of the three numbers were given.
func parsePartial(s string) (v semver, given int, err error) {
	m := partial.FindStringSubmatch(s)
	if m == nil {
		return v, 0, fmt.Errorf("cannot read version %q", s)
	}
	for i, p := range m[1:4] {
		if p == "" || strings.ContainsAny(p, "xX*") {
			continue
		}
		if given != i { // such as 1.x.3
			return v, 0, fmt.Errorf("cannot read version %q", s)
		}
		if v.n[i], err = strconv.Atoi(p); err != nil {
			return v, 0, fmt.Errorf("cannot read version %q", s)
		}
		given++
	}
	if m[4] != "" {
		if given < 3 {
			return v, 0, fmt.Errorf("cannot read version %q", s)
		}
		v.pre = strings.Split(m[4], ".")
	}
	return v, given, nil
}

func (a semver) compare(b semver) int {
	for i := range a.n {
		if c := cmp.Compare(a.n[i], b.n[i]); c != 0 {
			return c
		}
	}
	if len(a.pre) == 0 || len(b.pre) == 0 {
		return cmp.Compare(len(b.pre), len(a.pre)) // a release is newer than its pre-releases
	}
	for i := range min(len(a.pre), len(b.pre)) {
		x, errX := strconv.Atoi(a.pre[i])
		y, errY := strconv.Atoi(b.pre[i])
		c := 0
		switch {
		case errX == nil && errY == nil:
			c = cmp.Compare(x, y)
		case errX == nil:
			c = -1 // numbers come before names
		case errY == nil:
			c = 1
		default:
			c = strings.Compare(a.pre[i], b.pre[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
}

// next returns the first version after every version that starts with the first i+1 numbers of v.
func (v semver) next(i int) semver {
	var out semver
	copy(out.n[:], v.n[:i+1])
	out.n[i]++
	return out
}

// bounds turns one simple range, such as ^1.2, into limits. None means any version.
func bounds(s string) ([]bound, error) {
	m := operator.FindStringSubmatch(s)
	op := m[1]
	v, given, err := parsePartial(m[2])
	if err != nil {
		return nil, err
	}
	if given == 0 {
		if op == "<" || op == ">" {
			return nil, fmt.Errorf("cannot read range %q", s)
		}
		return nil, nil
	}
	between := func(i int) []bound { return []bound{{">=", v}, {"<", v.next(i)}} }
	switch op {
	case "^":
		i := 0 // the first number that is not zero may not change
		for i < given-1 && v.n[i] == 0 {
			i++
		}
		return between(i), nil
	case "~", "~>":
		return between(min(given-1, 1)), nil
	case ">", "<=":
		if given < 3 { // >1 means 2.0.0 or newer
			return []bound{{map[string]string{">": ">=", "<=": "<"}[op], v.next(given - 1)}}, nil
		}
	case "", "=":
		if given < 3 {
			return between(given - 1), nil
		}
		op = "="
	}
	return []bound{{op, v}}, nil
}

// parseRange reads an npm range: alternatives, each with limits that must all hold.
func parseRange(spec string) ([][]bound, error) {
	var out [][]bound
	for _, alt := range strings.Split(spec, "||") {
		alt = strings.TrimSpace(alt)
		var all []bound
		if m := hyphenate.FindStringSubmatch(alt); m != nil {
			alt = ">=" + m[1] + " <=" + m[2]
		}
		for _, s := range strings.Fields(opSpaces.ReplaceAllString(alt, "$1")) {
			b, err := bounds(s)
			if err != nil {
				return nil, err
			}
			all = append(all, b...)
		}
		out = append(out, all)
	}
	return out, nil
}

func allows(all []bound, v semver) bool {
	asked := len(v.pre) == 0
	for _, b := range all {
		c := v.compare(b.v)
		ok := false
		switch b.op {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<":
			ok = c < 0
		case "<=":
			ok = c <= 0
		case "=":
			ok = c == 0
		}
		if !ok {
			return false
		}
		// A pre-release counts only if the range names one of the same version.
		asked = asked || len(b.v.pre) > 0 && b.v.n == v.n
	}
	return asked
}

// newestMatch returns the version npm would most likely install, or "" if none fits.
// current is the version the authors mark as the one to use, if known.
func newestMatch(spec string, versions []string, current string) (string, error) {
	alternatives, err := parseRange(spec)
	if err != nil {
		return "", err
	}
	best, found := semver{}, ""
	for _, s := range versions {
		v, given, err := parsePartial(s)
		if err != nil || given < 3 {
			continue
		}
		for _, all := range alternatives {
			if !allows(all, v) {
				continue
			}
			if s == current {
				return s, nil
			}
			if found == "" || v.compare(best) > 0 {
				best, found = v, s
			}
		}
	}
	return found, nil
}
