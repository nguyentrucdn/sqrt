package access

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// A framework says how one family of web frameworks writes routes and checks. It is data.
type framework struct {
	Name         string
	Files, Needs pattern
	Routes       []struct {
		Pattern pattern
		Method  string // when the pattern finds none
		Expand  []struct{ Method, Path, Handler string }
	}
	Parameter     pattern              // how a parameter looks in a path
	Remove        pattern              // parts of a path that do not count
	Prefix        pattern              // for all routes of a class or file
	Mount         pattern              // gives the routes of another file a prefix
	Import        pattern              // finds that file
	FileRoute     pattern              `json:"file_route"` // the file's name is the path
	Handler       string               // finds the function that NAME refers to
	HandlerFile   string               `json:"handler_file"` // CONTROLLER is replaced
	SkipHandlers  pattern              `json:"skip_handlers"`
	Before, After int                  // lines that belong to a route
	Checks        map[string][]pattern // in the route's own lines
	FileChecks    map[string][]pattern `json:"file_checks"`
	AppChecks     map[string][]pattern `json:"app_checks"`
	Public        []pattern            // cancels checks of the file and app
}

type pattern struct{ *regexp.Regexp }

func (p *pattern) UnmarshalJSON(b []byte) (err error) {
	var s string
	if err = json.Unmarshal(b, &s); err == nil && s != "" {
		p.Regexp, err = regexp.Compile(s)
	}
	return err
}

// groups returns named parts of a match. Names that differ only in a final digit are the same.
func (p pattern) groups(m []string) map[string]string {
	out := map[string]string{}
	for i, n := range p.SubexpNames() {
		if n = strings.TrimRight(n, "0123456789"); n != "" && m[i] != "" {
			out[n] = m[i]
		}
	}
	return out
}

func loadFrameworks(builtin fs.FS, extra []string) (all []framework, err error) {
	add := func(name string, b []byte) error {
		var f framework
		if err := json.Unmarshal(b, &f); err != nil {
			return fmt.Errorf("framework pack %s: %w", name, err)
		}
		if f.Name == "" || f.Files.Regexp == nil || len(f.Routes) == 0 {
			return fmt.Errorf("framework pack %s needs a name, files and routes", name)
		}
		for _, r := range f.Routes {
			if r.Pattern.Regexp == nil {
				return fmt.Errorf("framework pack %s: every route needs a pattern", name)
			}
		}
		if f.Handler != "" {
			if _, err := regexp.Compile("(?m)" + f.Handler); err != nil {
				return fmt.Errorf("framework pack %s: %w", name, err)
			}
		}
		all = append(all, f)
		return nil
	}
	names, err := fs.Glob(builtin, "*/framework.json")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := fs.ReadFile(builtin, n)
		if err == nil {
			err = add(n, b)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, dir := range extra {
		b, err := os.ReadFile(filepath.Join(dir, "framework.json"))
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			err = add(dir, b)
		}
		if err != nil {
			return nil, err
		}
	}
	return all, nil
}

type source struct{ name, text string }

const (
	maxSource = 2 << 20
	maxTotal  = 300 << 20
	maxRoutes = 5000
)

var (
	skipDir  = regexp.MustCompile(`^(\.git|node_modules|site-packages|vendor|dist|build|target|\.next|\.venv|venv|bin|obj|coverage)$`)
	testFile = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|specs?|testdata|fixtures|mocks?|__mocks__|cypress|e2e)/|[._-](test|spec)s?\.\w+$|(^|/)test_[^/]+$|Tests?\.(java|kt|cs|php)$`)
	webFile  = regexp.MustCompile(`(?i)\.(?:[a-z]{1,6})$`)
)

// Find lists the routes of the app in root. notes name what could not be read.
func Find(ctx context.Context, root string, builtin fs.FS, packs []string) (routes []Route, used, notes []string, err error) {
	all, err := loadFrameworks(builtin, packs)
	if err != nil {
		return nil, nil, nil, err
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, nil, err
	}
	defer r.Close()
	var files []source
	total := 0
	err = fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			notes = append(notes, "could not read "+p)
			return nil
		case d.IsDir():
			if p != "." && skipDir.MatchString(d.Name()) {
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular() || testFile.MatchString(p) || !webFile.MatchString(p):
			return nil
		}
		wanted := isOpenAPI(p)
		for _, f := range all {
			wanted = wanted || f.Files.MatchString(p)
		}
		if !wanted {
			return nil
		}
		f, err := r.Open(p)
		if err != nil {
			notes = append(notes, "could not read "+p)
			return nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxSource+1))
		if total += len(b); err != nil || len(b) > maxSource || total > maxTotal {
			notes = append(notes, "too large to read: "+p)
			return nil
		}
		files = append(files, source{p, strings.ReplaceAll(string(b), "\r\n", "\n")})
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	m := Map{}
	for _, f := range all {
		found := f.find(files)
		if len(found) > 0 {
			used = append(used, f.Name)
		}
		m.Add(found)
	}
	for _, f := range files {
		if isOpenAPI(f.name) {
			if found := openAPI(f); len(found) > 0 {
				used = append(used, "OpenAPI ("+f.name+")")
				m.Add(found)
			}
		}
	}
	if len(m.Routes) > maxRoutes {
		notes = append(notes, fmt.Sprintf("only the first %d routes are listed", maxRoutes))
		m.Routes = m.Routes[:maxRoutes]
	}
	return complete(m.Routes), used, notes, nil
}

func (f framework) find(files []source) (out []Route) {
	var mine []source
	fits := f.Needs.Regexp == nil
	for _, s := range files {
		if f.Files.MatchString(s.name) {
			mine = append(mine, s)
			fits = fits || f.Needs.MatchString(s.text)
		}
	}
	if !fits {
		return nil
	}
	app := map[string]bool{}
	mounts := map[string][]string{} // file to prefixes
	for _, s := range mine {
		f.mark(app, f.AppChecks, s.text)
		f.mounts(s, mine, mounts)
	}
	for _, s := range mine {
		file := map[string]bool{}
		f.mark(file, f.FileChecks, s.text)
		for _, kind := range f.Routes {
			if kind.Pattern.Regexp == nil {
				continue
			}
			for _, at := range kind.Pattern.FindAllStringSubmatchIndex(s.text, -1) {
				g := f.named(kind.Pattern, s.text, at)
				if f.SkipHandlers.Regexp != nil && g["handler"] != "" && f.SkipHandlers.MatchString(g["handler"]) {
					continue
				}
				method := strings.ToUpper(g["method"])
				if method == "" {
					method = strings.ToUpper(kind.Method)
				}
				p := g["path"]
				if f.FileRoute.Regexp != nil {
					m := f.FileRoute.FindStringSubmatch(s.name)
					if m == nil {
						continue
					}
					p = f.FileRoute.groups(m)["path"]
				}
				bases := []string{f.prefix(s.text, at[0])}
				if ms := mounts[s.name]; len(ms) > 0 {
					var joined []string
					for _, m := range ms {
						joined = append(joined, join(m, bases[0]))
					}
					bases = joined
				}
				line := 1 + strings.Count(s.text[:at[0]], "\n")
				one := func(method, p, handler string) {
					block := f.block(s.text, at, kind.Pattern.Regexp)
					if b := f.handlerBlock(mine, s, handler, g); b != "" {
						block += "\n" + b
					}
					checks := map[string]bool{}
					f.mark(checks, f.Checks, block)
					if !slices.ContainsFunc(f.Public, func(p pattern) bool { return p.MatchString(block) }) {
						for _, more := range []map[string]bool{file, app} {
							for c := range more {
								checks[c] = true
							}
						}
						if controller := f.controller(mine, handler, g); controller != nil {
							f.mark(checks, f.FileChecks, controller.text)
						}
					}
					for _, base := range bases {
						r := Route{Method: method, Path: f.path(join(base, p), g), File: s.name, Line: line, FoundBy: f.Name}
						for _, c := range []string{Login, Admin, Owner} {
							if checks[c] {
								r.Checks = append(r.Checks, c)
							}
						}
						out = append(out, r)
					}
				}
				if len(kind.Expand) == 0 {
					one(method, p, g["handler"])
				}
				for _, e := range kind.Expand {
					h := strings.ReplaceAll(e.Handler, "NAME", g["path"])
					if h == "" {
						h = g["handler"]
					}
					one(e.Method, strings.TrimSuffix(p, "/")+e.Path, h)
				}
			}
		}
	}
	return out
}

func (f framework) named(p pattern, text string, at []int) map[string]string {
	m := make([]string, len(at)/2)
	for i := range m {
		if at[2*i] >= 0 {
			m[i] = text[at[2*i]:at[2*i+1]]
		}
	}
	return p.groups(m)
}

func (f framework) mark(into map[string]bool, checks map[string][]pattern, text string) {
	for c, ps := range checks {
		if !into[c] && slices.ContainsFunc(ps, func(p pattern) bool { return p.MatchString(text) }) {
			into[c] = true
		}
	}
}

var closer = regexp.MustCompile(`^(\}|end\b|\))`)

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }

// block returns the lines around a route, up to the end of its function or the next route.
func (f framework) block(text string, at []int, route *regexp.Regexp) string {
	start := strings.LastIndexByte(text[:at[0]], '\n') + 1
	for range f.Before {
		prev := strings.LastIndexByte(text[:max(start-1, 0)], '\n') + 1
		if l := strings.TrimSpace(text[prev:start]); start == 0 || l == "" || l == "}" || route.MatchString(l) {
			break
		}
		start = prev
	}
	depth := indent(text[strings.LastIndexByte(text[:at[0]], '\n')+1:])
	end, blank := at[1], false
	for n := 0; n <= f.After && end < len(text); n++ {
		next := strings.IndexByte(text[end:], '\n')
		if next < 0 {
			end = len(text)
			break
		}
		l := text[end : end+next]
		outer := strings.TrimSpace(l) != "" && indent(l) <= depth
		if n > 0 && (route.MatchString(l) || outer && blank) {
			break
		}
		end += next + 1
		if n > 0 && outer && closer.MatchString(strings.TrimSpace(l)) {
			break
		}
		blank = strings.TrimSpace(l) == ""
	}
	return text[start:end]
}

func (f framework) controller(files []source, handler string, g map[string]string) *source {
	if f.HandlerFile == "" {
		return nil
	}
	name := g["controller"]
	if c, _, ok := strings.Cut(handler, "#"); ok {
		name = c
	}
	if name == "" {
		return nil
	}
	want := strings.ReplaceAll(f.HandlerFile, "CONTROLLER", name)
	for i, s := range files {
		if s.name == want || strings.HasSuffix(s.name, "/"+want) {
			return &files[i]
		}
	}
	return nil
}

// handlerBlock finds the function that answers a route.
func (f framework) handlerBlock(files []source, here source, handler string, g map[string]string) string {
	if f.Handler == "" || handler == "" {
		return ""
	}
	order := []source{here}
	if c := f.controller(files, handler, g); c != nil {
		order = []source{*c}
	} else if f.HandlerFile == "" {
		order = append(order, files...)
	}
	if _, after, ok := strings.Cut(handler, "#"); ok {
		handler = after
	}
	handler = handler[strings.LastIndex(handler, ".")+1:]
	re, err := regexp.Compile("(?m)" + strings.ReplaceAll(f.Handler, "NAME", regexp.QuoteMeta(handler)))
	if err != nil {
		return ""
	}
	for _, s := range order {
		if at := re.FindStringIndex(s.text); at != nil {
			return f.block(s.text, at, re)
		}
	}
	return ""
}

// prefix returns the part of the path that a class or file adds.
func (f framework) prefix(text string, before int) string {
	if f.Prefix.Regexp == nil {
		return ""
	}
	out := ""
	for _, at := range f.Prefix.FindAllStringSubmatchIndex(text, -1) {
		if at[0] > before {
			break
		}
		g := f.named(f.Prefix, text, at)
		out = g["path"]
		// ASP.NET fills in the class name.
		out = strings.ReplaceAll(out, "[controller]", strings.ToLower(strings.TrimSuffix(g["name"], "Controller")))
	}
	return out
}

// mounts records which files get a prefix from s.
func (f framework) mounts(s source, files []source, into map[string][]string) {
	if f.Mount.Regexp == nil {
		return
	}
	imports := map[string]string{}
	if f.Import.Regexp != nil {
		for _, m := range f.Import.FindAllStringSubmatch(s.text, -1) {
			g := f.Import.groups(m)
			imports[g["name"]] = g["file"]
		}
	}
	for _, m := range f.Mount.FindAllStringSubmatch(s.text, -1) {
		g := f.Mount.groups(m)
		target := g["file"]
		if target == "" {
			if target = imports[g["name"]]; target == "" {
				target = g["name"]
			} else if !strings.Contains(target, "/") && strings.Contains(target, ".") || !strings.Contains(target, "/") {
				// "from app.routes import orders" can name a module or something in one.
				if hit := locate(s.name, target+"."+g["name"], files); hit != "" {
					target += "." + g["name"]
				}
			}
		}
		if file := locate(s.name, target, files); file != "" && file != s.name {
			into[file] = append(into[file], g["path"])
		}
	}
}

// locate finds the file that an import refers to.
func locate(from, target string, files []source) string {
	if target == "" {
		return ""
	}
	var want string
	switch {
	case strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../"):
		want = path.Join(path.Dir(from), target)
	case strings.Contains(target, "/"):
		want = target
	default:
		want = strings.ReplaceAll(strings.Trim(target, "."), ".", "/")
	}
	bare := func(n string) string { return strings.TrimSuffix(n, path.Ext(n)) }
	want = strings.TrimSuffix(want, path.Ext(want))
	for _, exact := range []bool{true, false} {
		for _, s := range files {
			n := bare(s.name)
			for _, w := range []string{want, want + "/index", want + "/__init__"} {
				if n == w || !exact && strings.HasSuffix(n, "/"+w) {
					return s.name
				}
			}
		}
	}
	return ""
}

func join(a, b string) string {
	if strings.Trim(a, "/") == "" {
		return "/" + strings.TrimPrefix(b, "/")
	}
	out := "/" + strings.Trim(a, "/")
	if b = strings.TrimPrefix(b, "/"); b != "" {
		out += "/" + b
	}
	return out
}

// path writes parameters as {name}.
func (f framework) path(p string, _ map[string]string) string {
	if f.Remove.Regexp != nil {
		p = f.Remove.ReplaceAllString(p, "")
	}
	if f.Parameter.Regexp != nil {
		p = f.Parameter.ReplaceAllStringFunc(p, func(s string) string {
			for _, g := range f.Parameter.FindStringSubmatch(s)[1:] {
				if g != "" {
					return "{" + g + "}"
				}
			}
			return s
		})
	}
	if p == "" {
		return "/"
	}
	return p
}
