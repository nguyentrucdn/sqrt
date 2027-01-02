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
	"strings"
)

// A framework says how one family of web frameworks writes routes and checks. It is data.
//
// Named groups in patterns: method, path, handler, controller and on (the variable that
// a route, group or check belongs to), name (the variable or module that is given a
// prefix, or an input), names (a list of inputs), file, only and except (lists of actions), and odd (a path that is not plain text).
type framework struct {
	Name         string
	Files, Needs pattern
	Comments     string // c or hash: how comments look
	Routes       []struct {
		Pattern pattern
		Method  string  // when the pattern finds none
		Chain   pattern // more methods for the same path, in the same statement
		Expand  []struct{ Method, Path, Handler string }
	}
	Skip      pattern // statements that only look like routes
	Parameter pattern // how a parameter looks in a path
	Remove    pattern // parts of a path that do not count
	AppPrefix pattern `json:"app_prefix"`
	Groups    []struct {
		Pattern   pattern
		As        string // the path to add, if not the one found. NAME and ONE (its singular) are filled in
		Namespace bool   // also a folder of controllers
	}
	Mount         pattern              // gives the routes of another file a prefix
	Import        pattern              // finds that file
	Router        pattern              // a file with this needs a mount
	FileRoute     pattern              `json:"file_route"` // the file's name is the path
	Handler       string               // finds the function that NAME refers to
	HandlerFile   string               `json:"handler_file"` // CONTROLLER is replaced
	SkipHandlers  pattern              `json:"skip_handlers"`
	Before, After int                  // lines that belong to a route
	Checks        map[string][]pattern // in the route's own lines
	FileChecks    map[string][]pattern `json:"file_checks"` // where their block, class or variable reaches
	AppChecks     map[string][]pattern `json:"app_checks"`
	Public        []pattern            // cancels checks from outside the route
	Inputs        map[string][]pattern // what a route reads, by place, or "any"; see inputsIn

	function *regexp.Regexp // Handler for any name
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
			var err error
			if f.function, err = regexp.Compile("(?m)" + strings.ReplaceAll(f.Handler, "NAME", `(\w+)`)); err != nil {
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
		found, more, err := f.find(ctx, files)
		if err != nil {
			return nil, nil, nil, err
		}
		notes = append(notes, more...)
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
func (f framework) path(p string) string {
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
			if strings.ContainsAny(s, "(<{:[") {
				return "{id}" // a parameter without a name
			}
			return s
		})
	}
	if p == "" {
		return "/"
	}
	return p
}

func withoutEnding(n string) string { return strings.TrimSuffix(n, path.Ext(n)) }

var codeEnding = regexp.MustCompile(`\.([cm]?[jt]sx?|py)$`)

// importPath turns an import into a path. relative is true if it starts at the importing file.
func importPath(from, target string) (want string, relative bool) {
	switch {
	case target == "":
		return "", false
	case strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../"):
		return codeEnding.ReplaceAllString(path.Join(path.Dir(from), target), ""), true
	case strings.Contains(target, "/"):
		return codeEnding.ReplaceAllString(strings.TrimLeft(target, "@~/"), ""), false
	}
	dots := len(target) - len(strings.TrimLeft(target, "."))
	want = strings.ReplaceAll(strings.Trim(target, "."), ".", "/")
	if dots > 0 { // Python: one dot is this folder, two the one above
		dir := path.Dir(from)
		for range dots - 1 {
			dir = path.Dir(dir)
		}
		return path.Join(dir, want), true
	}
	return want, false
}
