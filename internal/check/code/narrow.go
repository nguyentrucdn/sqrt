package code

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"sqrt/packs"
)

// builtin is one of our own rules.
type builtin struct {
	body  map[string]any
	lang  string
	needs []*regexp.Regexp
}

// builtins reads our rules, which are JSON even though their files end in .yml.
var builtins = sync.OnceValues(func() ([]builtin, error) {
	files, err := fs.Glob(packs.Builtin, "*/rules/*.yml")
	if err != nil {
		return nil, err
	}
	var out []builtin
	for _, f := range files {
		b, err := fs.ReadFile(packs.Builtin, f)
		if err != nil {
			return nil, err
		}
		var file struct{ Rules []map[string]any }
		var words struct {
			Rules []struct{ Metadata struct{ Needs []string } }
		}
		if err := errors.Join(json.Unmarshal(b, &file), json.Unmarshal(b, &words)); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for i, r := range file.Rules {
			x := builtin{body: r, lang: path.Dir(path.Dir(f))}
			for _, n := range words.Rules[i].Metadata.Needs {
				re, err := regexp.Compile(n)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", f, err)
				}
				x.needs = append(x.needs, re)
			}
			out = append(out, x)
		}
	}
	return out, nil
})

// escapes can spell any word in a way that a text search misses, so every rule reads such a file.
var escapes = regexp.MustCompile(`\\(u00[2-7][0-9a-fA-F]|u\{0*[2-7][0-9a-fA-F]\}|x[2-7][0-9a-fA-F]|N\{|[01][0-7][0-7])`)

// unsafeInPattern are characters with a meaning in the engine's file patterns.
var unsafeInPattern = regexp.MustCompile(`[^\pL\pN/._@+=~-]`)

// narrow writes our rules to a new folder in work. Each rule names only the files in
// root with the words it needs, as running every rule on every file is slow.
func narrow(work, root string, files []string) (string, error) {
	rules, err := builtins()
	if err != nil {
		return "", err
	}
	in, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer in.Close()

	wanted := make([][]bool, len(files)) // by file, then by rule
	slots := make(chan struct{}, runtime.NumCPU())
	var wg sync.WaitGroup
	for i, f := range files {
		wanted[i] = make([]bool, len(rules))
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			b, all := []byte(nil), true
			if st, err := in.Stat(f); err == nil && st.Mode().IsRegular() && st.Size() <= maxCopy {
				if b, err = in.ReadFile(f); err == nil {
					all = escapes.Match(b) || bytes.IndexByte(b, 0) >= 0
				}
			}
			python := strings.EqualFold(path.Ext(f), ".py")
			for j, r := range rules {
				if (r.lang == "python") != python {
					continue
				}
				ok := true
				for _, n := range r.needs {
					ok = ok && (all || n.Match(b))
				}
				wanted[i][j] = ok
			}
		})
	}
	wg.Wait()

	dir, err := os.MkdirTemp(work, "rules-")
	if err != nil {
		return "", err
	}
	for j, r := range rules {
		var include []string
		for i, f := range files {
			if wanted[i][j] {
				include = append(include, "**/"+unsafeInPattern.ReplaceAllString(f, "?"))
			}
		}
		if len(include) == 0 {
			continue
		}
		rule := map[string]any{}
		for k, v := range r.body {
			rule[k] = v
		}
		rule["paths"] = map[string]any{"include": include}
		b, err := json.Marshal(map[string]any{"rules": []any{rule}})
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.yml", j)), b, 0o600); err != nil {
			return "", err
		}
	}
	return dir, os.WriteFile(filepath.Join(dir, "every-file.yml"), []byte(everyFile), 0o600)
}
