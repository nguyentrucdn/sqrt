package access

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	maxSpots = 3000      // groups, checks or mounts in one file
	maxScope = 200 << 10 // characters in one block
	maxDepth = 6         // routers inside routers
	maxNotes = 30
)

// span is a part of a file.
type span struct{ from, to int }

func (s span) has(at int) bool { return at >= s.from && at < s.to }

// group gives a path to the routes in its block, or to those of a variable.
type group struct {
	span
	at         int
	path       string
	name, on   string
	folder     string // of controllers
	checks     []string
	byVariable bool
}

// spot is a check with the place where it applies.
type spot struct {
	span
	check            string
	on, only, except string
}

// mount puts another file below a path.
type mount struct {
	from   *parsed
	at     int
	path   string
	on     string
	checks []string
}

// parsed is a file with what matters in it.
type parsed struct {
	source
	groups []group
	spots  []spot
	mounts []mount // where this file is used
	lines  []int   // start of each line
}

func (p *parsed) line(at int) int {
	n, _ := slices.BinarySearch(p.lines, at+1)
	return n
}

type work struct {
	framework
	files     []*parsed
	functions map[string][]place // where a function is defined
	app       []string           // checks for the whole app
	prefix    string
	notes     []string
	route     *regexp.Regexp
}

type place struct {
	file *parsed
	at   []int
}

func (w *work) note(format string, args ...any) {
	n := fmt.Sprintf(format, args...)
	if !slices.Contains(w.notes, n) {
		w.notes = append(w.notes, n)
	}
}

var (
	cComment    = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(^|[\s;{}(),])//.*$)`)
	hashComment = regexp.MustCompile(`(?m)^[ \t]*#[^\[].*$|[ \t]#[ \t].*$|^[ \t]*#$`)
)

// blank keeps line breaks and length, so positions stay right.
func blank(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

func (f framework) find(ctx context.Context, files []source) ([]Route, []string, error) {
	w := &work{framework: f, functions: map[string][]place{}}
	fits := f.Needs.Regexp == nil
	for _, s := range files {
		if !f.Files.MatchString(s.name) {
			continue
		}
		fits = fits || f.Needs.MatchString(s.text)
		p := &parsed{source: s}
		w.files = append(w.files, p)
	}
	if !fits {
		return nil, nil, nil
	}
	for _, p := range w.files {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		w.read(p)
	}
	for _, p := range w.files {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		w.connect(p)
	}
	var out []Route
	for _, p := range w.files {
		found, err := w.routes(ctx, p)
		if err != nil {
			return nil, nil, err
		}
		if len(found) > 0 && len(p.mounts) == 0 && w.Router.Regexp != nil && w.Router.MatchString(p.text) {
			w.note("could not find where %s is used, so its paths may lack their first part", p.name)
		}
		out = append(out, found...)
	}
	// The same path from two files usually means that a prefix was missed.
	first := map[string]string{}
	for _, r := range out {
		if f := first[r.Key()]; f != "" && f != r.File {
			w.note("%s is in both %s and %s. One of them may have another path", r.Key(), f, r.File)
		} else {
			first[r.Key()] = r.File
		}
	}
	if extra := len(w.notes) - maxNotes; extra > 0 {
		w.notes = append(w.notes[:maxNotes], fmt.Sprintf("and %d more places like these", extra))
	}
	return out, w.notes, nil
}

// read finds the groups, checks and functions of one file.
func (w *work) read(p *parsed) {
	comment := cComment
	if w.Comments == "hash" {
		comment = hashComment
	}
	p.text = comment.ReplaceAllStringFunc(p.text, blank)
	p.lines = []int{0}
	for i := range len(p.text) {
		if p.text[i] == '\n' {
			p.lines = append(p.lines, i+1)
		}
	}
	for c, ps := range w.AppChecks {
		if !slices.Contains(w.app, c) && slices.ContainsFunc(ps, func(x pattern) bool { return x.MatchString(p.text) }) {
			w.app = append(w.app, c)
		}
	}
	if w.AppPrefix.Regexp != nil && w.prefix == "" {
		if m := w.AppPrefix.FindStringSubmatch(p.text); m != nil {
			w.prefix = w.AppPrefix.groups(m)["path"]
		}
	}
	for _, kind := range w.Groups {
		if kind.Pattern.Regexp == nil {
			continue
		}
		for _, at := range kind.Pattern.FindAllStringSubmatchIndex(p.text, maxSpots) {
			g := named(kind.Pattern, p.text, at)
			x := group{at: at[0], path: g["path"], name: g["name"], on: g["on"], byVariable: g["name"] != "" && !opensBlock(p.text[at[0]:at[1]])}
			if kind.As != "" {
				x.path = strings.NewReplacer("NAME", g["path"], "ONE", singular(g["path"])).Replace(kind.As)
			}
			// ASP.NET fills in the class name.
			x.path = strings.ReplaceAll(x.path, "[controller]", strings.ToLower(strings.TrimSuffix(g["class"], "Controller")))
			if kind.Namespace {
				x.folder = g["path"]
			}
			x.span = scope(p.text, at[0], at[1])
			x.checks = w.checksIn(statement(p.text, at[0], at[1]))
			p.groups = append(p.groups, x)
		}
	}
	for c, ps := range w.FileChecks {
		for _, x := range ps {
			for _, at := range x.FindAllStringSubmatchIndex(p.text, maxSpots) {
				g := named(x, p.text, at)
				p.spots = append(p.spots, spot{scope(p.text, at[0], at[1]), c, g["on"], g["only"], g["except"]})
			}
		}
	}
	if w.function != nil {
		for _, at := range w.function.FindAllStringSubmatchIndex(p.text, -1) {
			for i := 2; i < len(at); i += 2 {
				if at[i] >= 0 {
					name := p.text[at[i]:at[i+1]]
					w.functions[name] = append(w.functions[name], place{p, at[:2]})
					break
				}
			}
		}
	}
}

func singular(s string) string {
	switch {
	case strings.HasSuffix(s, "ies"):
		return strings.TrimSuffix(s, "ies") + "y"
	case strings.HasSuffix(s, "sses"):
		return strings.TrimSuffix(s, "es")
	}
	return strings.TrimSuffix(s, "s")
}

// connect finds the files that p mounts.
func (w *work) connect(p *parsed) {
	if w.Mount.Regexp == nil {
		return
	}
	imports := map[string]string{}
	if w.Import.Regexp != nil {
		for _, m := range w.Import.FindAllStringSubmatch(p.text, -1) {
			g := w.Import.groups(m)
			imports[g["name"]] = g["file"]
		}
	}
	for _, at := range w.Mount.FindAllStringSubmatchIndex(p.text, maxSpots) {
		g := named(w.Mount, p.text, at)
		target := g["file"]
		if target == "" {
			if target = imports[g["name"]]; target == "" {
				target = g["name"]
			} else if !strings.Contains(target, "/") {
				// "from app.routes import orders" can name a module or something in one.
				if w.locate(p.name, target+"."+g["name"]) != nil {
					target += "." + g["name"]
				}
			}
		}
		file := w.locate(p.name, target)
		if file == nil || file == p {
			// A variable of this file is a group, and was found already.
			if file != p && !assigned(p.text, g["name"]) && looksLikeRouter(target, g["name"]) {
				w.note("could not follow %s in %s:%d, so routes may be missing or lack %q", strings.Join(strings.Fields(p.text[at[0]:at[1]]), " "), p.name, p.line(at[0]), g["path"])
			}
			continue
		}
		file.mounts = append(file.mounts, mount{p, at[0], g["path"], g["on"], w.checksIn(statement(p.text, at[0], at[1]))})
	}
}

func assigned(text, name string) bool {
	return name != "" && regexp.MustCompile(`\b`+regexp.QuoteMeta(name)+`\s*:?=[^=]`).MatchString(text)
}

var routerName = regexp.MustCompile(`(?i)rout|url|controller|blueprint|_bp$|^bp`)

func looksLikeRouter(target, name string) bool {
	return strings.HasPrefix(target, ".") || routerName.MatchString(target) || routerName.MatchString(name)
}

// statement is the text of a match up to the end of its line.
func statement(text string, from, to int) string {
	if end := strings.IndexByte(text[to:], '\n'); end >= 0 && !strings.HasSuffix(text[from:to], "\n") {
		to += end
	}
	return text[from:min(to, from+2000)]
}

var opener = regexp.MustCompile(`(\{|\bdo(\s*\|\w*\|)?|\bclass|\bgroup\(|\bfunc\([^)]*\)|=>)\s*$`)

func opensBlock(match string) bool { return opener.MatchString(match) }

// scope returns where something applies: in the block that it opens, or from there to the
// end of the block that it stands in.
func scope(text string, from, to int) span {
	if opensBlock(text[from:to]) {
		if strings.HasSuffix(strings.TrimRight(text[from:to], " \t|abcdefghijklmnopqrstuvwxyz_"), "do") || endsWithDo(text[from:to]) {
			depth := indent(text[strings.LastIndexByte(text[:from], '\n')+1:])
			at := to
			for l := range strings.Lines(text[to:]) {
				if t := strings.TrimSpace(l); indent(l) <= depth && (t == "end" || strings.HasPrefix(t, "end ")) {
					return span{to, at}
				}
				at += len(l)
			}
			return span{to, len(text)}
		}
		at := to - 1
		if text[at] != '{' {
			next := strings.IndexByte(text[to:min(len(text), to+400)], '{')
			if next < 0 {
				return span{to, to}
			}
			at = to + next
		}
		return span{from, closing(text, at+1)}
	}
	return span{to, closing(text, to)}
}

var doEnd = regexp.MustCompile(`\bdo(\s*\|\w*\|)?\s*$`)

func endsWithDo(s string) bool { return doEnd.MatchString(s) }

// closing returns where the block around a position ends.
func closing(text string, at int) int {
	depth := 0
	var quote byte
	for i := at; i < len(text); i++ {
		if i-at > maxScope {
			return i
		}
		c := text[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' && quote != '`' {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth < 0 {
				return i
			}
		}
	}
	return len(text)
}

func named(p pattern, text string, at []int) map[string]string {
	m := make([]string, len(at)/2)
	for i := range m {
		if at[2*i] >= 0 {
			m[i] = text[at[2*i]:at[2*i+1]]
		}
	}
	return p.groups(m)
}

func (w *work) checksIn(text string) (out []string) {
	for c, ps := range w.Checks {
		if slices.ContainsFunc(ps, func(p pattern) bool { return p.MatchString(text) }) {
			out = append(out, c)
		}
	}
	return out
}

// base is a path that a route can get from what is around it, with the checks there.
type base struct {
	path, folder string
	checks       []string
}

// bases follows groups, variables and mounts outwards.
func (w *work) bases(p *parsed, at int, on string, depth int) []base {
	if depth > maxDepth {
		return nil
	}
	out := []base{{path: w.prefix}}
	if len(p.mounts) > 0 {
		out = nil
		for _, m := range p.mounts {
			for _, b := range w.bases(m.from, m.at, m.on, depth+1) {
				b.path = join(b.path, m.path)
				b.checks = append(slices.Concat(b.checks, m.checks), w.spotsAt(m.from, m.at, m.on, "")...)
				out = append(out, b)
			}
		}
	}
	return w.within(p, at, on, out, 0)
}

// within adds the groups of one file.
func (w *work) within(p *parsed, at int, on string, out []base, depth int) []base {
	add := func(g group) {
		for i := range out {
			out[i].path = join(out[i].path, g.path)
			out[i].checks = append(slices.Clone(out[i].checks), g.checks...)
			if g.folder != "" {
				out[i].folder += g.folder + "/"
			}
		}
	}
	if on != "" && depth < maxDepth {
		// The nearest definition of the variable before this place.
		for i := len(p.groups) - 1; i >= 0; i-- {
			g := p.groups[i]
			if g.byVariable && g.name == on && (g.at < at || w.Comments == "hash") && g.at != at {
				out = w.within(p, g.at, g.on, out, depth+1)
				for i := range out {
					out[i].checks = append(slices.Clone(out[i].checks), w.spotsAt(p, g.at, g.on, "")...)
				}
				add(g)
				return out
			}
		}
	}
	for _, g := range p.groups { // in the order of the file, so outer ones come first
		if !g.byVariable && g.has(at) && g.at < at {
			add(g)
		}
	}
	return out
}

// spotsAt returns the checks of a file that reach a place.
func (w *work) spotsAt(p *parsed, at int, on, action string) (out []string) {
	for _, s := range p.spots {
		switch {
		case !s.has(at), s.on != "" && s.on != on:
		case s.only != "" && !listed(s.only, action), s.except != "" && (action == "" || listed(s.except, action)):
		default:
			out = append(out, s.check)
		}
	}
	return out
}

func listed(list, action string) bool {
	return action != "" && slices.Contains(regexp.MustCompile(`\w+`).FindAllString(list, -1), action)
}

func (w *work) routes(ctx context.Context, p *parsed) (out []Route, err error) {
	for _, kind := range w.Routes {
		for n, at := range kind.Pattern.FindAllStringSubmatchIndex(p.text, -1) {
			if n%50 == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			g := named(kind.Pattern, p.text, at)
			if w.SkipHandlers.Regexp != nil && g["handler"] != "" && w.SkipHandlers.MatchString(g["handler"]) ||
				w.Skip.Regexp != nil && w.Skip.MatchString(statement(p.text, at[0], at[1])) {
				continue
			}
			if g["odd"] != "" {
				w.note("the path in %s:%d is not plain text, so this route is missing", p.name, p.line(at[0]))
				continue
			}
			methods := []string{cmp.Or(g["method"], kind.Method)}
			if kind.Chain.Regexp != nil {
				methods = nil
				rest := p.text[at[1]:min(len(p.text), at[1]+6000)]
				if next := kind.Pattern.FindStringIndex(rest); next != nil {
					rest = rest[:next[0]]
				}
				if end := strings.Index(rest, "\n\n"); end >= 0 {
					rest = rest[:end]
				}
				for _, m := range kind.Chain.FindAllStringSubmatch(rest, -1) {
					methods = append(methods, kind.Chain.groups(m)["method"])
				}
			}
			path := g["path"]
			if w.FileRoute.Regexp != nil {
				m := w.FileRoute.FindStringSubmatch(p.name)
				if m == nil {
					continue
				}
				path = w.FileRoute.groups(m)["path"]
			}
			bases := w.bases(p, at[0], g["on"], 0)
			if len(kind.Expand) == 0 {
				for _, m := range methods {
					out = append(out, w.one(p, at, kind.Pattern.Regexp, g, bases, m, path, g["handler"])...)
				}
			}
			for _, e := range kind.Expand {
				h := cmp.Or(strings.ReplaceAll(e.Handler, "NAME", g["path"]), g["handler"])
				action := h[strings.LastIndexAny(h, "#.")+1:]
				if g["only"] != "" && !listed(g["only"], action) || g["except"] != "" && listed(g["except"], action) {
					continue
				}
				out = append(out, w.one(p, at, kind.Pattern.Regexp, g, bases, e.Method, strings.TrimSuffix(path, "/")+e.Path, h)...)
			}
		}
	}
	return out, nil
}

func (w *work) one(p *parsed, at []int, route *regexp.Regexp, g map[string]string, bases []base, method, path, handler string) (out []Route) {
	block := w.block(p.text, at, route)
	checks := w.checksIn(block)
	for _, b := range bases {
		mine := slices.Clone(checks)
		action := handler[strings.LastIndexAny(handler, "#.")+1:]
		body := ""
		home := w.controller(b.folder, handler, g)
		if f := w.defined(p, home, handler, action); f != nil {
			body = w.block(f.file.text, f.at, w.function)
			mine = append(mine, w.checksIn(body)...)
		}
		if !slices.ContainsFunc(w.Public, func(x pattern) bool { return x.MatchString(block + "\n" + body) }) {
			mine = append(mine, b.checks...)
			mine = append(mine, w.app...)
			mine = append(mine, w.spotsAt(p, at[0], g["on"], action)...)
			if home != nil && action != "" {
				mine = append(mine, w.spotsAt(home, len(home.text)-1, "", action)...)
			}
		}
		r := Route{Method: strings.ToUpper(method), Path: w.path(join(b.path, path)), File: p.name, Line: p.line(at[0]), FoundBy: w.Name}
		if r.Method != "DELETE" {
			r.Inputs = w.inputsIn(r.Method, r.Path, block+"\n"+body)
		}
		for _, c := range []string{Login, Admin, Owner} {
			if slices.Contains(mine, c) {
				r.Checks = append(r.Checks, c)
			}
		}
		out = append(out, r)
	}
	return out
}

var closer = regexp.MustCompile(`^(\}|end\b|\))`)

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }

// block returns the lines of a route: the marks above it, and its function up to the end
// or the next route.
func (w *work) block(text string, at []int, route *regexp.Regexp) string {
	begin := strings.LastIndexByte(text[:at[0]], '\n') + 1
	start := begin
	for range w.Before {
		if start == 0 {
			break
		}
		prev := strings.LastIndexByte(text[:start-1], '\n') + 1
		l := strings.TrimSpace(text[prev:start])
		if !strings.HasPrefix(l, "@") && !strings.HasPrefix(l, "[") && !strings.HasPrefix(l, "#[") || route.MatchString(l) {
			break
		}
		start = prev
	}
	depth := indent(text[begin:])
	end, blank := at[1], false
	for n := 0; n <= w.After && end < len(text); n++ {
		next := strings.IndexByte(text[end:], '\n')
		if next < 0 {
			end = len(text)
			break
		}
		l := text[end : end+next]
		t := strings.TrimSpace(l)
		mark := strings.HasPrefix(t, "@") || strings.HasPrefix(t, "[")
		outer := t != "" && indent(l) <= depth
		// A function on one line ends there.
		if n > 0 && (route.MatchString(l) && indent(l) <= depth || outer && blank) {
			break
		}
		end += next + 1
		if n > 0 && outer && !mark && (closer.MatchString(t) || strings.HasSuffix(t, ";") || strings.HasSuffix(t, "}")) {
			break
		}
		if n == 0 && whole(text[begin:end]) {
			break
		}
		blank = n > 0 && t == ""
	}
	return text[start:end]
}

// whole reports whether a line is a complete statement, not a mark above a function.
func whole(l string) bool {
	t := strings.TrimSpace(l)
	return !strings.HasPrefix(t, "@") && !strings.HasPrefix(t, "[") && strings.HasSuffix(strings.TrimRight(t, ";"), ")") &&
		strings.Count(t, "(") == strings.Count(t, ")") && strings.Count(t, "{") == strings.Count(t, "}")
}

// controller finds the file of a named controller, if there is no doubt which one it is.
func (w *work) controller(folder, handler string, g map[string]string) *parsed {
	if w.HandlerFile == "" {
		return nil
	}
	name := g["controller"]
	if c, _, ok := strings.Cut(handler, "#"); ok {
		name = c
	}
	if name == "" {
		return nil
	}
	want := strings.ReplaceAll(w.HandlerFile, "CONTROLLER", folder+name)
	var found []*parsed
	for _, p := range w.files {
		if p.name == want || strings.HasSuffix(p.name, "/controllers/"+want) || strings.HasSuffix(p.name, "/Controllers/"+want) {
			return p
		}
		if strings.HasSuffix(p.name, "/"+want) {
			found = append(found, p)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return nil
}

// defined finds the function that answers a route. With several candidates it finds none:
// a check from the wrong function would hide a problem.
func (w *work) defined(here, home *parsed, handler, action string) *place {
	if w.function == nil || action == "" {
		return nil
	}
	all := w.functions[action]
	in := func(p *parsed) *place {
		var hit *place
		for i := range all {
			if all[i].file == p {
				if hit != nil {
					return nil
				}
				hit = &all[i]
			}
		}
		return hit
	}
	if w.HandlerFile != "" {
		if home == nil {
			return nil
		}
		return in(home)
	}
	if module, _, ok := strings.Cut(handler, "."); ok {
		if w.Import.Regexp != nil {
			for _, m := range w.Import.FindAllStringSubmatch(here.text, -1) {
				if g := w.Import.groups(m); g["name"] == module {
					if p := w.locate(here.name, g["file"]); p != nil {
						return in(p)
					}
					if p := w.locate(here.name, strings.Trim(g["file"], ".")+"."+module); p != nil {
						return in(p)
					}
				}
			}
		}
		if p := w.locate(here.name, "./"+module); p != nil {
			return in(p)
		}
	} else if hit := in(here); hit != nil {
		return hit
	} else if p := w.imported(here, action); p != nil {
		return in(p)
	}
	if len(all) == 1 {
		return &all[0]
	}
	return nil
}

// imported finds the file that a name is imported from.
func (w *work) imported(here *parsed, name string) *parsed {
	if w.Import.Regexp == nil || len(w.functions[name]) < 2 {
		return nil
	}
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	for _, m := range w.Import.FindAllStringSubmatch(here.text, -1) {
		if word.MatchString(m[0]) {
			return w.locate(here.name, w.Import.groups(m)["file"])
		}
	}
	return nil
}

// locate finds the file that an import refers to, if there is only one.
func (w *work) locate(from, target string) *parsed {
	want, relative := importPath(from, target)
	if want == "" {
		return nil
	}
	var loose []*parsed
	for _, p := range w.files {
		n := withoutEnding(p.name)
		for _, x := range []string{want, want + "/index", want + "/__init__"} {
			if n == x {
				return p
			}
			if !relative && strings.HasSuffix(n, "/"+x) {
				loose = append(loose, p)
			}
		}
	}
	if len(loose) == 1 {
		return loose[0]
	}
	return nil
}
