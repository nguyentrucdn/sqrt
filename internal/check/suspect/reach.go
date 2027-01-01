package suspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Limit bounds how much code one scan follows, as a hostile package can hold any amount.
type Limit struct{ Files, Bytes int }

// NewLimit returns the limit for one scan.
func NewLimit() *Limit { return &Limit{Files: 1000, Bytes: 20 << 20} }

const (
	maxBytes = 5 << 20 // for one file
	maxDepth = 8
)

// Script is a file that a command runs, or that such a file loads.
type Script struct {
	Path, Body string
	Direct     bool // started by the command itself, not loaded by another file
	kind       kindOf
}

type kindOf int

const (
	unknown kindOf = iota
	javascript
	python
	shellFile
	data
)

// Followed is everything that a command leads to.
type Followed struct {
	Files    []Script
	Commands string   // the command, and every command it stands for
	Missing  []string // files it runs that could not be read
	Unclear  []string // files that start or load something by a name we cannot work out
}

// Follow finds the files that a command runs, starting in the folder dir. scripts are
// the named scripts of the package there. It reads files but never runs anything.
func Follow(ctx context.Context, root *os.Root, dir, command string, scripts map[string]string, limit *Limit) Followed {
	w := walker{ctx: ctx, root: root, dir: dir, scripts: scripts, limit: limit, seen: map[string]bool{}, ran: map[string]bool{}}
	w.command(command, dir, "", 0)
	w.out.Commands = strings.Join(w.commands, "\n")
	for i := range w.out.Files {
		w.out.Files[i].Direct = true
	}
	w.load()
	slices.Sort(w.out.Missing)
	w.out.Missing = slices.Compact(w.out.Missing)
	return w.out
}

// FollowFile finds the files that a file which runs by itself loads, including that file.
func FollowFile(ctx context.Context, root *os.Root, file string, limit *Limit) Followed {
	w := walker{ctx: ctx, root: root, dir: path.Dir(file), limit: limit, seen: map[string]bool{}, ran: map[string]bool{}}
	if w.read(file, unknown) != opened {
		w.out.Missing = append(w.out.Missing, file)
	}
	for i := range w.out.Files {
		w.out.Files[i].Direct = true
	}
	w.load()
	return w.out
}

type walker struct {
	ctx      context.Context
	root     *os.Root
	dir      string
	scripts  map[string]string
	limit    *Limit
	seen     map[string]bool
	ran      map[string]bool
	commands []string
	quiet    bool // the command comes from program code, so a missing file is less certain
	out      Followed
}

func (w *walker) load() {
	for i := 0; i < len(w.out.Files) && w.ctx.Err() == nil; i++ { // grows while files load others
		s := w.out.Files[i]
		switch s.kind {
		case javascript:
			w.javascript(s)
		case python:
			w.python(s)
		case shellFile:
			w.command(plainShell(s.Body), w.dir, path.Dir(s.Path), 1)
		}
	}
}

func (w *walker) missing(p string) {
	if w.quiet {
		w.unclear(p)
		return
	}
	w.out.Missing = append(w.out.Missing, p)
}

func (w *walker) unclear(p string) {
	if !slices.Contains(w.out.Unclear, p) {
		w.out.Unclear = append(w.out.Unclear, p)
	}
}

var (
	runner     = regexp.MustCompile(`^(.*/)?(node|nodejs|bun|deno|tsx|ts-node|python[0-9.]*|py|(ba|z|da|k|a|c|fi)?sh|perl|ruby|source|\.)(\.exe)?$|^\$\{?(npm_node_execpath|NODE|npm_execpath|SHELL|PYTHON)\}?$`)
	shellName  = regexp.MustCompile(`^(.*/)?((ba|z|da|k|a|c|fi)?sh|source|\.)(\.exe)?$|^\$\{?SHELL\}?$`)
	pythonName = regexp.MustCompile(`(^|/)(python[0-9.]*|py)(\.exe)?$|PYTHON`)
	wrapper    = regexp.MustCompile(`^(.*/)?(cross-env(-shell)?|env|sudo|exec|nohup|time|timeout|nice|npx|bunx|pnpx|dlx|command|builtin|eval|start|cmd(\.exe)?|!|\{|\}|if|then|else|elif|do|while|until|dotenv)$`)
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	here       = regexp.MustCompile(`^(\$\{?(CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|INIT_CWD|PWD|CURSOR_PROJECT_DIR|npm_config_local_prefix)\}?|\$\{(workspaceFolder|workspaceRoot|localWorkspaceFolder|containerWorkspaceFolder)\}|%CD%|%INIT_CWD%)(/|$)`)
	ownFolder  = regexp.MustCompile(`^(\$\w*(DIR|dir|HERE|here|ROOT|root|PATH|path)\w*|\$\{\w*(DIR|dir|HERE|here|ROOT|root)\w*\}|\$)/`)
	inline     = regexp.MustCompile(`^(-[a-zA-Z]*[cep]|--eval|--print)$`)
	takesFile  = regexp.MustCompile(`^(-r|--require|--import|--loader|--experimental-loader|--init-file|--rcfile)$`)
	takesValue = regexp.MustCompile(`^(-C|--conditions|-W|-X|--env-file|--title)$`)
	packager   = regexp.MustCompile(`^(.*/)?(npm|pnpm|yarn|yarnpkg|bun|run-s|run-p|npm-run-all2?)(\.cmd)?$`)
	endings    = []string{"", ".js", ".cjs", ".mjs", ".ts", ".json", ".sh", ".py"}
)

// command follows a command line that starts in cwd. beside is the folder of the
// shell file that holds it, if any.
func (w *walker) command(c, cwd, beside string, depth int) {
	if w.ctx.Err() != nil {
		return
	}
	if depth > maxDepth {
		w.missing("more than 8 commands that start each other")
		return
	}
	if key := cwd + "\x00" + c; w.ran[key] {
		return
	} else {
		w.ran[key] = true
	}
	if beside == "" {
		w.commands = append(w.commands, c)
	}
	simple, nested := split(c)
	for _, n := range nested {
		w.command(n, cwd, beside, depth+1)
	}
	for _, words := range simple {
		for len(words) > 0 {
			if wrapper.MatchString(words[0]) {
				words = words[1:]
				for len(words) > 0 && (strings.HasPrefix(words[0], "-") || strings.EqualFold(words[0], "/c") || strings.EqualFold(words[0], "/s")) {
					words = words[1:]
				}
			} else if assignment.MatchString(words[0]) {
				words = words[1:]
			} else {
				break
			}
		}
		if len(words) == 0 {
			continue
		}
		switch first := words[0]; {
		case (first == "cd" || first == "pushd") && len(words) > 1:
			if dir, ok := w.folder(words[1], cwd, beside); ok {
				cwd = dir
			} else {
				w.missing("the folder " + words[1])
			}
			continue
		case packager.MatchString(first) && w.packager(words, cwd, depth):
			continue
		case path.Base(first) == "make" || path.Base(first) == "gmake":
			w.make(words, cwd)
			continue
		}
		w.words(words, cwd, beside, depth)
	}
}

func (w *walker) folder(word, cwd, beside string) (string, bool) {
	for _, d := range w.places(word, cwd, beside) {
		if st, err := w.root.Stat(d); err == nil && st.IsDir() {
			return d, true
		}
	}
	return "", false
}

// places lists where a word may point, as shell files often use their own folder.
func (w *walker) places(word, cwd, beside string) []string {
	if m := here.FindString(word); m != "" {
		return []string{path.Join(w.dir, word[len(m):])}
	}
	if m := ownFolder.FindString(word); m != "" {
		out := []string{path.Join(cwd, word[len(m):])}
		if beside != "" {
			out = append(out, path.Join(beside, word[len(m):]), path.Join(beside, "..", word[len(m):]))
		}
		return out
	}
	if beside != "" && beside != cwd {
		return []string{path.Join(cwd, word), path.Join(beside, word)}
	}
	return []string{path.Join(cwd, word)}
}

func (w *walker) words(words []string, cwd, beside string, depth int) {
	kind := unknown
	isRunner := runner.MatchString(words[0])
	switch {
	case shellName.MatchString(words[0]):
		kind = shellFile
	case pythonName.MatchString(words[0]):
		kind = python
	case isRunner && !regexp.MustCompile(`perl|ruby`).MatchString(words[0]):
		kind = javascript
	}
	open := func(word string, needed bool, k kindOf) {
		result := absent
		for _, p := range w.places(word, cwd, beside) {
			if result = w.resolve(p, k, needed); result != absent {
				break
			}
		}
		outside := strings.HasPrefix(word, "/") || strings.HasPrefix(word, "~") || strings.HasPrefix(word, "node_modules/")
		if result == refused || result == absent && needed && !outside {
			w.missing(path.Join(cwd, word))
		}
	}
	code := func(body string) {
		if kind == shellFile || kind == unknown {
			w.command(body, cwd, beside, depth+1)
		} else if s := (Script{Path: path.Join(cwd, "inline"), Body: body}); kind == python {
			w.python(s)
		} else {
			w.javascript(s)
		}
	}
	done := !isRunner
	if !isRunner && strings.Contains(words[0], "/") {
		open(words[0], true, unknown)
	}
	for i := 1; i < len(words); i++ {
		a := words[i]
		flag, value, joined := strings.Cut(a, "=")
		next := func() (string, bool) {
			if joined {
				return value, true
			}
			if i+1 < len(words) {
				i++
				return words[i], true
			}
			return "", false
		}
		switch {
		case isRunner && !done && inline.MatchString(flag):
			if v, ok := next(); ok {
				code(v)
				done = true
			}
		case isRunner && !done && takesFile.MatchString(flag):
			if v, ok := next(); ok {
				open(v, strings.HasPrefix(v, "."), kind)
			}
		case isRunner && !done && flag == "--run":
			if v, ok := next(); ok {
				w.named(v, cwd, depth)
				done = true
			}
		case isRunner && !done && kind == python && flag == "-m":
			if v, ok := next(); ok {
				w.module(strings.ReplaceAll(v, ".", "/"), []string{cwd})
				done = true
			}
		case isRunner && !done && takesValue.MatchString(flag):
			next()
		case strings.HasPrefix(a, "-"):
			if joined {
				open(value, false, unknown)
			}
		case !done:
			if a != "run" || !regexp.MustCompile(`deno|bun`).MatchString(words[0]) {
				open(a, true, kind)
				done = true
			}
		default:
			open(a, false, unknown)
		}
	}
	if !isRunner {
		open(words[0], false, unknown) // such as the file in "sh < file"
	}
}

// packager follows "npm run name" and similar. It reports whether the words were one.
func (w *walker) packager(words []string, cwd string, depth int) bool {
	var names []string
	for i := 1; i < len(words); i++ {
		a := words[i]
		switch {
		case a == "--prefix" || a == "-C" || a == "--cwd" || a == "--dir":
			w.unclear("a script of another folder: " + strings.Join(words, " "))
			return true
		case strings.HasPrefix(a, "-"):
		case len(names) == 0 && (a == "run" || a == "run-script" || a == "exec" || a == "x"):
			if a == "exec" || a == "x" {
				w.words(words[min(i+1, len(words)-1):], cwd, "", depth)
				return true
			}
		default:
			names = append(names, a)
		}
	}
	several := strings.Contains(path.Base(words[0]), "run-")
	for i, n := range names {
		if i > 0 && !several {
			break
		}
		w.named(n, cwd, depth)
	}
	return len(names) > 0 && (several || w.scripts[names[0]] != "")
}

// named follows a script of the package, with the ones npm runs around it.
func (w *walker) named(name, cwd string, depth int) {
	for _, k := range []string{"pre" + name, name, "post" + name} {
		if s := w.scripts[k]; s != "" {
			w.command(s, w.dir, "", depth+1)
		}
	}
	if prefix, _, ok := strings.Cut(name, "*"); ok {
		for k, s := range w.scripts {
			if strings.HasPrefix(k, prefix) {
				w.command(s, w.dir, "", depth+1)
			}
		}
	}
}

func (w *walker) make(words []string, cwd string) {
	for i, a := range words {
		if a == "-C" && i+1 < len(words) {
			cwd = path.Join(cwd, words[i+1])
		}
	}
	for _, n := range []string{"GNUmakefile", "makefile", "Makefile"} {
		if w.read(path.Join(cwd, n), shellFile) == opened {
			return
		}
	}
	w.missing(path.Join(cwd, "Makefile"))
}

type outcome int

const (
	absent outcome = iota
	opened
	refused // it exists, but it is too large or the limit is reached
)

// resolve opens the file that a name stands for, the way Node does for folders.
func (w *walker) resolve(p string, k kindOf, loose bool) outcome {
	if !loose {
		return w.read(p, k)
	}
	for _, e := range endings {
		if r := w.read(p+e, k); r != absent {
			return r
		}
	}
	if st, err := w.root.Stat(p); err != nil || !st.IsDir() {
		return absent
	}
	var meta struct{ Main string }
	if b, err := w.root.ReadFile(path.Join(p, "package.json")); err == nil && json.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &meta) == nil && meta.Main != "" {
		for _, e := range append(endings, "/index.js") {
			if r := w.read(path.Join(p, meta.Main)+e, javascript); r != absent {
				return r
			}
		}
	}
	for _, n := range []string{"index.js", "index.cjs", "index.mjs", "__main__.py"} {
		if r := w.read(path.Join(p, n), unknown); r != absent {
			return r
		}
	}
	return absent
}

func (w *walker) read(p string, k kindOf) outcome {
	p = path.Clean(p)
	if w.seen[p] {
		return opened
	}
	st, err := w.root.Stat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(p, "..") {
			return absent
		}
		return refused
	}
	if !st.Mode().IsRegular() {
		return absent
	}
	if st.Size() > maxBytes || w.limit.Files <= 0 || int64(w.limit.Bytes) < st.Size() {
		return refused
	}
	b, err := w.root.ReadFile(p)
	if err != nil {
		return refused
	}
	w.limit.Files--
	w.limit.Bytes -= len(b)
	w.seen[p] = true
	s := Script{Path: p, Body: string(b), kind: k}
	first, _, _ := strings.Cut(s.Body, "\n")
	switch ext := strings.ToLower(path.Ext(p)); {
	case ext == ".json" || ext == ".md" || ext == ".txt" && k == unknown || bytes.IndexByte(b[:min(len(b), 512)], 0) >= 0:
		s.kind = data
	case ext == ".js" || ext == ".cjs" || ext == ".mjs" || ext == ".ts":
		s.kind = javascript
	case ext == ".py":
		s.kind = python
	case ext == ".sh" || ext == ".bash" || ext == ".command":
		s.kind = shellFile
	case k != unknown:
	case strings.HasPrefix(first, "#!") && strings.Contains(first, "python"):
		s.kind = python
	case strings.HasPrefix(first, "#!") && strings.Contains(first, "sh"):
		s.kind = shellFile
	case strings.HasPrefix(first, "#!"):
		s.kind = javascript
	default:
		s.kind = shellFile // such as "cat file | sh"
	}
	w.out.Files = append(w.out.Files, s)
	return opened
}

var comment = regexp.MustCompile(`(?m)(^|[ \t])#.*$`)

// plainShell removes what would confuse split: comments, continued lines and make's markers.
func plainShell(s string) string {
	s = comment.ReplaceAllString(s, "")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\\\r\n", " "), "\\\n", " ")
	return regexp.MustCompile(`(?m)^\t[@+-]+`).ReplaceAllString(s, "\t")
}

const text = "[\"'`]([^\"'`\\n]*)[\"'`]"

var (
	imported  = regexp.MustCompile(`(?:\brequire\s*(?:\.\s*resolve\s*)?\(\s*|\bimport\s*\(\s*|\bfrom\s*|\bimport\s*)` + text)
	dirJoin   = regexp.MustCompile(`\b(?:join|resolve)\s*\(\s*(?:__dirname|import\.meta\.dirname)\s*((?:,\s*` + text + `\s*)+)`)
	dirPlus   = regexp.MustCompile(`\b__dirname\s*\+\s*` + text)
	metaURL   = regexp.MustCompile(`\bnew\s+URL\s*\(\s*` + text + `\s*,\s*import\.meta\.url`)
	started   = regexp.MustCompile("\\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork|execa|execaSync)\\s*\\(\\s*(?:process\\.(execPath|argv0|argv\\[0\\])|\"((?:\\\\.|[^\"\\\\\\n])*)\"|'((?:\\\\.|[^'\\\\\\n])*)'|`((?:\\\\.|[^`\\\\])*)`)\\s*(?:,\\s*\\[([^\\]]*)\\])?")
	literal   = regexp.MustCompile(text)
	variable  = regexp.MustCompile(`\brequire\s*\(\s*[A-Za-z_$]`)
	pathCall  = regexp.MustCompile(`\brequire\s*\(\s*(require|path)\b`)
	pyImport  = regexp.MustCompile(`(?m)(?:^|;)[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+\(?([\w, \t]+)|import[ \t]+([\w., \t]+))`)
	pyOpen    = regexp.MustCompile(`\bopen\(\s*["']([^"']+\.py)["']`)
	nodeBuilt = regexp.MustCompile(`^(node:|fs|path|os|child_process|https?|crypto|util|url|zlib|stream|events|assert|net|tls|vm|process|module|buffer|readline|worker_threads)\b`)
)

func (w *walker) javascript(s Script) {
	dir := path.Dir(s.Path)
	follow := func(p string) {
		if w.resolve(p, unknown, true) == refused {
			w.out.Missing = append(w.out.Missing, p)
		}
	}
	for _, m := range imported.FindAllStringSubmatch(s.Body, -1) {
		switch name := m[1]; {
		case strings.HasPrefix(name, "."):
			follow(path.Join(dir, name))
		case name != "" && !nodeBuilt.MatchString(name) && !strings.HasPrefix(name, "/"):
			// A module that the package brings with it.
			for d := dir; ; d = path.Dir(d) {
				p := path.Join(d, "node_modules", name)
				if _, err := w.root.Stat(path.Join(d, "node_modules")); err == nil {
					follow(p)
				}
				if d == "." || d == "/" {
					break
				}
			}
		}
	}
	for _, m := range dirJoin.FindAllStringSubmatch(s.Body, -1) {
		p := dir
		for _, l := range literal.FindAllStringSubmatch(m[1], -1) {
			p = path.Join(p, l[1])
		}
		follow(p)
	}
	for _, re := range []*regexp.Regexp{dirPlus, metaURL} {
		for _, m := range re.FindAllStringSubmatch(s.Body, -1) {
			follow(path.Join(dir, m[1]))
		}
	}
	quiet := w.quiet
	w.quiet = true
	for _, m := range started.FindAllStringSubmatch(s.Body, -1) {
		c := m[3] + m[4] + m[5]
		c = strings.NewReplacer(`\"`, `"`, `\'`, `'`).Replace(c)
		if m[2] != "" {
			c = "node"
		}
		for _, l := range literal.FindAllStringSubmatch(m[6], -1) {
			c += " '" + l[1] + "'"
		}
		if m[1] == "fork" {
			c = "node " + c
		}
		w.command(c, w.dir, dir, 1)
	}
	w.quiet = quiet
	if len(variable.FindAllStringIndex(s.Body, -1)) > len(pathCall.FindAllStringIndex(s.Body, -1)) {
		w.unclear(s.Path)
	}
}

func (w *walker) python(s Script) {
	dir := path.Dir(s.Path)
	for _, m := range pyImport.FindAllStringSubmatch(s.Body, -1) {
		if m[3] != "" {
			for _, n := range strings.Split(m[3], ",") {
				if f := strings.Fields(n); len(f) > 0 {
					w.module(strings.ReplaceAll(f[0], ".", "/"), []string{dir, w.dir})
				}
			}
			continue
		}
		name := strings.TrimLeft(m[1], ".")
		from := []string{dir, w.dir}
		if dots := len(m[1]) - len(name); dots > 0 {
			from = []string{path.Join(dir, strings.Repeat("../", dots-1))}
		}
		name = strings.ReplaceAll(name, ".", "/")
		if name != "" {
			w.module(name, from)
		}
		for _, n := range strings.Split(m[2], ",") {
			if f := strings.Fields(n); len(f) > 0 {
				w.module(path.Join(name, f[0]), from)
			}
		}
	}
	for _, m := range pyOpen.FindAllStringSubmatch(s.Body, -1) {
		for _, d := range []string{w.dir, dir} {
			if w.read(path.Join(d, m[1]), python) != absent {
				break
			}
		}
	}
}

func (w *walker) module(name string, from []string) {
	for _, d := range from {
		for _, e := range []string{".py", "/__init__.py", "/__main__.py"} {
			if p := path.Join(d, name) + e; w.read(p, python) == refused {
				w.out.Missing = append(w.out.Missing, p)
			}
		}
	}
}

// split separates a command line into simple commands, each a list of words. nested
// holds the commands inside $( ) and backticks.
func split(c string) (out [][]string, nested []string) {
	var words []string
	var word strings.Builder
	quote, started := rune(0), false
	endWord := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			out = append(out, words)
		}
		words = nil
	}
	rs := []rune(c)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\\' && quote != '\'' && i+1 < len(rs):
			i++
			word.WriteRune(rs[i])
			started = true
		case quote != '\'' && r == '$' && i+1 < len(rs) && rs[i+1] == '(':
			depth, j := 0, i+1
			for ; j < len(rs); j++ {
				if rs[j] == '(' {
					depth++
				} else if rs[j] == ')' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			nested = append(nested, string(rs[i+2:max(min(j, len(rs)), i+2)]))
			word.WriteRune('$')
			started, i = true, j
		case quote != '\'' && r == '`':
			j := i + 1
			for j < len(rs) && rs[j] != '`' {
				j++
			}
			nested = append(nested, string(rs[i+1:j]))
			word.WriteRune('$')
			started, i = true, j
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t' || r == '\r':
			endWord()
		case strings.ContainsRune("&|;\n<>()", r):
			endCommand()
		default:
			word.WriteRune(r)
			started = true
		}
	}
	endCommand()
	return out, nested
}
