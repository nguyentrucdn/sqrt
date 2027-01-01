// Package view lets an AI read a snapshot: only ordinary files, without secrets.
package view

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"sqrt/internal/model"
)

const (
	maxFile    = 2 << 20 // bytes; larger files are not shown
	maxLine    = 2000    // characters shown of one line
	maxLines   = 400     // lines in one answer
	maxAnswer  = 40000   // characters in one answer
	maxMatches = 60
	maxListed  = 300
	maxFiles   = 50000
	maxKept    = 64 << 20 // bytes of prepared text kept in memory
	maxSearch  = 20 * time.Second
	maxAsk     = 20 * time.Second
)

// View is the part of a snapshot that an AI may see.
type View struct {
	root    *os.Root
	names   []string          // as shown, sorted
	real    map[string]string // shown name to real path
	secrets map[string]map[int]bool
	skipped int // files of installed packages
	extra   int // files beyond the limit

	mu     sync.Mutex
	kept   map[string][]string
	hid    map[string]int // lines changed in each file
	size   int
	opened map[string]bool
}

// Open lists the files below root. Lines named in secrets are hidden.
func Open(ctx context.Context, root string, secrets []model.Location) (*View, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	v := &View{root: r, real: map[string]string{}, secrets: map[string]map[int]bool{}, kept: map[string][]string{}, hid: map[string]int{}, opened: map[string]bool{}}
	for _, l := range secrets {
		if v.secrets[l.File] == nil {
			v.secrets[l.File] = map[int]bool{}
		}
		v.secrets[l.File][l.Line] = true
	}
	err = fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			return nil // the fixed checks name what cannot be read
		case d.IsDir() && d.Name() == ".git":
			return fs.SkipDir
		case !d.Type().IsRegular():
			return nil
		case strings.Contains("/"+p, "/node_modules/") || strings.Contains(p, "site-packages/"):
			v.skipped++
			return nil
		case len(v.real) >= maxFiles:
			v.extra++
			return nil
		}
		name := visible(p)
		if _, twice := v.real[name]; !twice {
			v.real[name] = p
		}
		return nil
	})
	if err != nil {
		r.Close()
		return nil, err
	}
	v.names = slices.Sorted(maps.Keys(v.real))
	return v, nil
}

// Close releases the folder.
func (v *View) Close() { v.root.Close() }

// Files returns the names of all files, as shown.
func (v *View) Files() []string { return v.names }

// Opened returns how many files were shown, at least in part.
func (v *View) Opened() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.opened)
}

// Extra returns how many files were left out because there are too many.
func (v *View) Extra() int { return v.extra }

// Hidden returns how many lines of the opened files were changed to hide a secret, and the
// files with the most.
func (v *View) Hidden() (n int, files []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for name := range v.opened {
		if v.hid[name] > 0 {
			n += v.hid[name]
			files = append(files, name)
		}
	}
	slices.SortFunc(files, func(a, b string) int { return cmp.Or(v.hid[b]-v.hid[a], strings.Compare(a, b)) })
	return n, files
}

// visible writes out characters that a person would not see.
func visible(s string) string {
	odd := func(r rune) bool {
		return r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0000 && r <= 0xE0FFF)
	}
	if !strings.ContainsFunc(s, odd) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if odd(r) {
			fmt.Fprintf(&b, "<U+%04X>", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (v *View) raw(name string) ([]byte, error) {
	real, ok := v.real[name]
	if !ok {
		return nil, fmt.Errorf("there is no file %q", name)
	}
	if holdsSecrets(real) {
		return nil, fmt.Errorf("%s is not shown, because such files hold secrets", name)
	}
	st, err := v.root.Lstat(real)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s cannot be read", name)
	}
	if st.Size() > maxFile {
		return nil, fmt.Errorf("%s is too large to show (%d MB)", name, st.Size()>>20)
	}
	f, err := v.root.Open(real)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read", name)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read", name)
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, fmt.Errorf("%s is not a text file", name)
	}
	return b, nil
}

// lines returns a file as the AI may see it.
func (v *View) lines(name string) ([]string, error) {
	v.mu.Lock()
	ls, ok := v.kept[name]
	v.mu.Unlock()
	if ok {
		return ls, nil
	}
	b, err := v.raw(name)
	if err != nil {
		return nil, err
	}
	return v.prepare(name, b), nil
}

func (v *View) prepare(name string, b []byte) []string {
	text := sameEnds(strings.ToValidUTF8(string(b), "�"))
	ls := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	changed := redact(v.real[name], ls, v.secrets[v.real[name]])
	size := 0
	for i, l := range ls {
		ls[i] = visible(l)
		size += len(ls[i])
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hid[name] = changed
	if v.size+size <= maxKept {
		v.kept[name] = ls
		v.size += size
	}
	return ls
}

// sameEnds makes every kind of line end the same. A program reads code after a lone
// carriage return as a new line, so the AI must too.
func sameEnds(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// Reader is one conversation's access. It remembers what was shown.
type Reader struct {
	v     *View
	shown map[string]map[int]bool
}

// Reader starts a new conversation's access.
func (v *View) Reader() *Reader { return &Reader{v: v, shown: map[string]map[int]bool{}} }

// Any reports whether this conversation was shown any part of a file.
func (r *Reader) Any() bool { return len(r.shown) > 0 }

// Saw reports whether a line was shown.
func (r *Reader) Saw(name string, line int) bool { return r.shown[tidy(name)][line] }

func (r *Reader) show(name string, line int) {
	if r.shown[name] == nil {
		r.shown[name] = map[int]bool{}
		r.v.mu.Lock()
		r.v.opened[name] = true
		r.v.mu.Unlock()
	}
	r.shown[name][line] = true
}

func tidy(name string) string {
	if name == "" {
		return ""
	}
	return strings.TrimPrefix(path.Clean(filepath.ToSlash(name)), "./")
}

// Read returns numbered lines. A count of 0 means as many as allowed. Long lines are
// shown from the given character on.
func (r *Reader) Read(name string, start, count, from int) (string, error) {
	name = tidy(name)
	ls, err := r.v.lines(name)
	if err != nil {
		return "", err
	}
	start = max(start, 1)
	if start > len(ls) {
		return "", fmt.Errorf("%s has only %d lines", name, len(ls))
	}
	if count <= 0 || count > maxLines {
		count = maxLines
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s has %d lines\n", name, len(ls))
	n := start
	for ; n <= len(ls) && n < start+count && b.Len() < maxAnswer; n++ {
		l := ls[n-1]
		if from > 0 || len(l) > maxLine {
			rs := []rune(l)
			at := min(max(from, 0), len(rs))
			to := min(at+maxLine, len(rs))
			if l = string(rs[at:to]); at > 0 {
				l = "… " + l
			}
			if to < len(rs) {
				l += fmt.Sprintf(" … (%d more characters; to see them, read line %d from character %d)", len(rs)-to, n, to)
			}
		}
		fmt.Fprintf(&b, "%d: %s\n", n, l)
		r.show(name, n)
	}
	if n <= len(ls) {
		fmt.Fprintf(&b, "… to read on, start at line %d\n", n)
	}
	return b.String(), nil
}

// matches compares a file with a pattern such as *.go, src/*.go or a file name.
func matches(name, pattern string) bool {
	if pattern == "" {
		return true
	}
	pattern = strings.TrimPrefix(pattern, "**/")
	full, _ := path.Match(pattern, name)
	base, _ := path.Match(pattern, path.Base(name))
	return full || base || strings.HasPrefix(name, strings.TrimRight(strings.TrimSuffix(pattern, "**"), "/")+"/")
}

// List names the files in a folder. Large folders are summarised.
func (r *Reader) List(folder, pattern string) string {
	folder = tidy(folder)
	if folder == "." || folder == "/" {
		folder = ""
	}
	var found []string
	for _, n := range r.v.names {
		if (folder == "" || strings.HasPrefix(n, folder+"/")) && matches(n, pattern) {
			found = append(found, n)
		}
	}
	if len(found) == 0 {
		return "no files match\n"
	}
	rows := found
	// Close the deepest folders until the list is short enough.
	for depth := 12; len(rows) > maxListed && depth > 0; depth-- {
		rows = summarise(found, depth)
	}
	var b strings.Builder
	for _, n := range rows[:min(len(rows), maxListed)] {
		b.WriteString(n)
		if real := r.v.real[n]; real != "" && holdsSecrets(real) {
			b.WriteString(" (holds secrets, cannot be read)")
		}
		b.WriteByte('\n')
	}
	if extra := len(rows) - maxListed; extra > 0 {
		fmt.Fprintf(&b, "… and %d more\n", extra)
	}
	if folder == "" && pattern == "" && r.v.skipped > 0 {
		fmt.Fprintf(&b, "(%d files of installed packages left out)\n", r.v.skipped)
	}
	return b.String()
}

func summarise(names []string, depth int) (rows []string) {
	count := map[string]int{}
	for _, n := range names {
		if parts := strings.Split(n, "/"); len(parts) > depth {
			count[strings.Join(parts[:depth], "/")+"/"]++
		} else {
			rows = append(rows, n)
		}
	}
	for dir, n := range count {
		rows = append(rows, fmt.Sprintf("%s (%d files)", dir, n))
	}
	slices.Sort(rows)
	return rows
}

// Search finds lines that match a pattern.
func (r *Reader) Search(ctx context.Context, pattern, files string) (string, error) {
	if pattern == "" || len(pattern) > 500 {
		return "", errors.New("give a pattern of 1 to 500 characters")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(pattern))
	}
	// The quick test reads a whole file, where ^ and $ must still mean a line. It cannot
	// find our own marks, so it is left out for patterns that could mean those.
	quick, err := regexp.Compile("(?m:" + re.String() + ")")
	if err != nil || strings.ContainsAny(pattern, "[<") || strings.Contains(pattern, "U+") || strings.Contains(pattern, "hidden") || strings.Contains(pattern, `\A`) || strings.Contains(pattern, `\z`) {
		quick = nil
	}
	ctx, cancel := context.WithTimeout(ctx, maxSearch)
	defer cancel()
	var b strings.Builder
	var unread []string
	found, more := 0, 0
	stopped := ""
	for _, name := range r.v.names {
		if ctx.Err() != nil {
			stopped = fmt.Sprintf("stopped after %s, at %s\n", maxSearch, name)
			break
		}
		if !matches(name, files) {
			continue
		}
		raw, err := r.v.raw(name)
		if err != nil {
			unread = append(unread, name)
			continue
		}
		if quick != nil && !quick.MatchString(sameEnds(string(raw))) {
			continue
		}
		ls, err := r.v.lines(name)
		if err != nil {
			continue
		}
		for i, l := range ls {
			if !re.MatchString(l) {
				continue
			}
			if found == maxMatches || b.Len() > maxAnswer {
				more++
				continue
			}
			found++
			if len(l) > 400 { // show the part around the match
				at := re.FindStringIndex(l)
				from, to := max(0, at[0]-150), min(len(l), at[0]+250)
				l = "… " + strings.ToValidUTF8(l[from:to], "") + fmt.Sprintf(" … (at character %d of a long line)", len([]rune(l[:at[0]])))
			}
			fmt.Fprintf(&b, "%s:%d: %s\n", name, i+1, l)
			r.show(name, i+1)
		}
	}
	if err := context.Cause(ctx); errors.Is(err, context.Canceled) {
		return "", err
	}
	if found == 0 {
		b.WriteString("no matches\n")
	}
	if more > 0 {
		fmt.Fprintf(&b, "… and %d more matches\n", more)
	}
	b.WriteString(stopped)
	if n := len(unread); n > 0 {
		fmt.Fprintf(&b, "not searched: %s", strings.Join(unread[:min(n, 5)], ", "))
		if n > 5 {
			fmt.Fprintf(&b, " and %d more", n-5)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

var (
	spaces = regexp.MustCompile(`\s+`)
	marks  = regexp.MustCompile(`\[hidden\]( this line holds a secret)?|<U\+[0-9A-F]+>`)
	number = regexp.MustCompile(`^\s*\d+:( |$)`)
)

func squash(s string) string { return strings.TrimSpace(spaces.ReplaceAllString(s, " ")) }

const (
	minQuote      = 4 // characters, without spaces
	maxQuoteLines = 12
)

// Quote checks that text stands in a file at a line this conversation was shown.
// It returns the right line, and the text as it stands there.
func (r *Reader) Quote(name string, line int, quote string) (int, string, error) {
	name = tidy(name)
	shown := r.shown[name]
	if shown == nil {
		return 0, "", fmt.Errorf("you have not opened %s", name)
	}
	ls, err := r.v.lines(name)
	if err != nil {
		return 0, "", err
	}
	var want []string
	for l := range strings.Lines(strings.TrimSpace(quote)) {
		if l = squash(number.ReplaceAllString(l, "")); l != "" {
			want = append(want, l)
		}
	}
	if len(strings.ReplaceAll(marks.ReplaceAllString(strings.Join(want, ""), ""), " ", "")) < minQuote {
		return 0, "", errors.New("the quote is too short")
	}
	if len(want) > maxQuoteLines {
		return 0, "", fmt.Errorf("quote at most %d lines", maxQuoteLines)
	}
	fits := func(at int) bool { // at counts from 1
		i := at - 1
		for k, w := range want {
			for k > 0 && i < len(ls) && strings.TrimSpace(ls[i]) == "" {
				i++
			}
			if i >= len(ls) || !shown[i+1] {
				return false
			}
			have := squash(ls[i])
			ok := strings.Contains(have, w)
			if len(want) > 1 { // a longer quote may only start and end inside a line
				switch k {
				case 0:
					ok = strings.HasSuffix(have, w)
				case len(want) - 1:
					ok = strings.HasPrefix(have, w)
				default:
					ok = have == w
				}
			}
			if !ok {
				return false
			}
			i++
		}
		return true
	}
	if line < 1 || line > len(ls) || !fits(line) {
		var places []int
		for n := range shown {
			if n <= len(ls) && fits(n) {
				places = append(places, n)
			}
		}
		slices.Sort(places)
		switch len(places) {
		case 0:
			return 0, "", fmt.Errorf("that quote is not in the lines of %s you were shown; copy it exactly", name)
		case 1:
			line = places[0]
		default:
			return 0, "", fmt.Errorf("that quote is at lines %s of %s, not at line %d", strings.Trim(fmt.Sprint(places[:min(len(places), 10)]), "[]"), name, line)
		}
	}
	// Part of a line can say the opposite of the whole, so the report shows all of it.
	if whole := squash(ls[line-1]); len(want) == 1 && len(whole) <= 200 {
		return line, whole, nil
	}
	return line, strings.Join(want, " "), nil
}

// Question asks whether a file with a matching name contains matching text. Either may be nil.
type Question struct{ Name, Text *regexp.Regexp }

// Ask answers all questions in one pass over the files. When time runs out, the rest are
// answered with yes, so that nothing is left out by mistake.
func (v *View) Ask(ctx context.Context, qs []Question) ([]bool, error) {
	yes := make([]bool, len(qs))
	left := len(qs)
	end := time.Now().Add(maxAsk)
	for _, n := range v.names {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if left == 0 {
			return yes, nil
		}
		var text string
		var loaded bool
		for i, q := range qs {
			if yes[i] || q.Name != nil && !q.Name.MatchString(n) {
				continue
			}
			if q.Text != nil {
				if !loaded {
					b, _ := v.raw(n)
					text, loaded = string(b[:min(len(b), 200<<10)]), true
				}
				if time.Now().Before(end) && !q.Text.MatchString(text) {
					continue
				}
			}
			yes[i] = true
			left--
		}
	}
	return yes, nil
}

// Shown returns the name under which a real path is shown.
func (r *Reader) Shown(real string) string { return visible(real) }

// Name returns the real path of a shown file name.
func (r *Reader) Name(name string) string { return r.v.real[tidy(name)] }
