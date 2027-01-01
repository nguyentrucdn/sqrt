package deps

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)`)
	exactVersion    = regexp.MustCompile(`^={2,3}\s*[^*,\s]+(\s|$)`)
	includeLine     = regexp.MustCompile(`^(?:-r|--requirement|-c|--constraint)[\s=]*(.+)$`)
)

// requirementLines joins continued lines and drops comments.
func requirementLines(body []byte) []string {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\\\n", "")
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			out = append(out, l)
		}
	}
	return out
}

// looseRequirements returns names without an exact version, and whether the file names anything.
func looseRequirements(body []byte) (loose []string, found bool) {
	for _, l := range requirementLines(body) {
		if strings.HasPrefix(l, "-e") || strings.HasPrefix(l, "--editable") {
			l = strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(l, "--editable"), "-e"), " =")
			if strings.HasPrefix(l, ".") {
				continue // the project itself
			}
		} else if l[0] == '-' {
			continue
		}
		found = true
		m := requirementLine.FindStringSubmatch(l)
		switch {
		case m == nil || strings.ContainsAny(m[2], "@") || strings.Contains(l, "://"):
			loose = append(loose, describe(l))
		case !exactVersion.MatchString(m[2]):
			loose = append(loose, m[1])
		}
	}
	return loose, found
}

var (
	namedLink = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@`)
	eggName   = regexp.MustCompile(`#egg=([A-Za-z0-9._-]+)`)
)

// describe names a line without quoting it, as links often hold passwords.
func describe(l string) string {
	before, _, isLink := strings.Cut(l, "://")
	if m := namedLink.FindStringSubmatch(before); m != nil && isLink {
		return m[1]
	}
	if m := eggName.FindStringSubmatch(l); m != nil {
		return m[1]
	}
	if isLink {
		return "a link"
	}
	return "an unusual line"
}

// checkIncludes fails if a requirements file pulls in a file outside root. The engine
// follows includes, and sends each line it understands to osv.dev as a package name.
func (v *inventory) checkIncludes() error {
	queue := sortedKeys(v.requirements)
	seen := map[string]bool{}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		full := filepath.Join(v.root, filepath.FromSlash(p))
		st, err := os.Lstat(full)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || !insideRoot(v.root, full) {
			return fmt.Errorf("%s is a link or cannot be opened, so it may be outside the target", p)
		}
		b, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		for _, l := range requirementLines(b) {
			m := includeLine.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			inc := strings.Trim(m[1], `"' `)
			next := path.Join(path.Dir(p), inc)
			if path.IsAbs(inc) || strings.Contains(inc, "://") || !filepath.IsLocal(next) {
				return fmt.Errorf("%s includes a file outside the target: %s", p, inc)
			}
			queue = append(queue, next)
		}
	}
	return nil
}

// insideRoot reports whether no folder on the way to full is a link leading out of root.
func insideRoot(root, full string) bool {
	realRoot, err1 := filepath.EvalSymlinks(root)
	real, err2 := filepath.EvalSymlinks(full)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, real)
	return err == nil && filepath.IsLocal(rel)
}
