package suspect

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxFiles = 200
	maxBytes = 5 << 20
)

// Script is a file that a command runs, or that such a file loads.
type Script struct{ Path, Body string }

// Reach finds the files inside root that a command runs from the folder dir.
// missing names files that should be there but could not be read.
func Reach(root *os.Root, dir, command string) (found []Script, missing []string) {
	w := walker{root: root, dir: dir, seen: map[string]bool{}}
	w.command(command, 0)
	for i := 0; i < len(w.found); i++ { // grows while files load others
		w.imports(w.found[i])
	}
	return w.found, w.missing
}

type walker struct {
	root    *os.Root
	dir     string
	seen    map[string]bool
	found   []Script
	missing []string
}

var (
	runners    = regexp.MustCompile(`^(.*/)?(node|nodejs|bun|deno|tsx|ts-node|python[0-9.]*|py|(ba|z|da|k)?sh|perl|ruby|source|\.)(\.exe)?$`)
	shellName  = regexp.MustCompile(`^(.*/)?(ba|z|da|k)?sh(\.exe)?$`)
	wrappers   = regexp.MustCompile(`^(.*/)?(cross-env|env|sudo|exec|nohup|time|npx|bunx|command|run|!|\(|\{|if|then|do)$`)
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	here       = regexp.MustCompile(`^(\$\{?(CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|INIT_CWD|PWD|CURSOR_PROJECT_DIR)\}?|\$\{workspaceFolder\}|\$\{localWorkspaceFolder\}|%CD%)/?`)
	endings    = []string{"", ".js", ".cjs", ".mjs", ".ts", ".json", "/index.js", "/index.cjs", "/index.mjs"}
	imported   = regexp.MustCompile(`(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)["'](\.\.?/[^"']*|\.\.?)["']`)
)

func (w *walker) command(c string, depth int) {
	if depth > 5 {
		return
	}
	for _, words := range split(c) {
		for len(words) > 0 && (assignment.MatchString(words[0]) || wrappers.MatchString(words[0])) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		needed := -1 // the word that must be a file
		if runners.MatchString(words[0]) {
			inline, isShell := false, shellName.MatchString(words[0])
			for i, a := range words[1:] {
				if !strings.HasPrefix(a, "-") {
					if inline && isShell {
						w.command(a, depth+1)
					} else if inline {
						w.imports(Script{path.Join(w.dir, "inline"), a})
					} else {
						needed = i + 1
					}
					break
				}
				inline = inline || a == "-c" || a == "-e" || a == "-p" || a == "--eval" || a == "-lc" || a == "-m"
			}
		} else if strings.Contains(words[0], "/") && !strings.HasPrefix(words[0], "/") {
			needed = 0
		}
		for i, a := range words {
			if i == needed {
				if !w.open(a, endings) && !strings.HasPrefix(a, "node_modules/") {
					w.missing = append(w.missing, path.Join(w.dir, a))
				}
			} else if strings.ContainsAny(a, "./") {
				w.open(a, endings[:1])
			}
		}
	}
}

// open reads the file a word names, relative to the command's folder.
func (w *walker) open(word string, endings []string) bool {
	base := w.dir
	if m := here.FindString(word); m != "" {
		base, word = ".", word[len(m):]
	}
	return w.read(path.Join(base, word), endings)
}

func (w *walker) read(p string, endings []string) bool {
	for _, e := range endings {
		name := path.Join(p + e)
		if w.seen[name] {
			return true
		}
		st, err := w.root.Stat(name)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if st.Size() > maxBytes || len(w.found) >= maxFiles {
			return false
		}
		b, err := w.root.ReadFile(name)
		if err != nil {
			return false
		}
		w.seen[name] = true
		w.found = append(w.found, Script{name, string(b)})
		return true
	}
	return false
}

func (w *walker) imports(s Script) {
	for _, m := range imported.FindAllStringSubmatch(s.Body, -1) {
		w.read(path.Join(path.Dir(s.Path), m[1]), endings)
	}
}

// split separates a command line into simple commands, each a list of words.
func split(c string) (out [][]string) {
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
			out = append(out, slices.Clone(words))
		}
		words = nil
	}
	escaped := false
	for _, r := range c {
		switch {
		case escaped:
			word.WriteRune(r)
			started, escaped = true, false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t':
			endWord()
		case strings.ContainsRune("&|;\n<>", r):
			endCommand()
		default:
			word.WriteRune(r)
			started = true
		}
	}
	endCommand()
	return out
}
