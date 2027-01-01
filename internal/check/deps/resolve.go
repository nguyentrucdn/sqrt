package deps

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

type pkg struct{ kind, name, version string }

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

func newPkg(kind, name, version string) pkg {
	if kind == "pypi" {
		name = strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
	}
	return pkg{kind, name, version}
}

// resolve lists a package and everything it installs, without installing it.
// On error, the list still contains the package itself.
func (c Check) resolve(ctx context.Context, t model.Target) ([]pkg, error) {
	self := newPkg(t.Kind, t.Name, t.Version)
	list := []pkg{self}
	u := c.DepsURL + "/v3/systems/" + t.Kind + "/packages/" + url.QueryEscape(self.name) +
		"/versions/" + url.PathEscape(t.Version) + ":dependencies"
	b, err := c.Guard.Get(ctx, u, maxList)
	if errors.Is(err, guard.ErrNotFound) {
		return list, errors.New("dependency list not available yet")
	}
	if err != nil {
		return list, err
	}
	var g struct {
		Nodes []struct {
			VersionKey struct{ Name, Version string }
		}
		Error string
	}
	if err := json.Unmarshal(b, &g); err != nil {
		return list, err
	}
	for _, n := range g.Nodes {
		if p := newPkg(t.Kind, n.VersionKey.Name, n.VersionKey.Version); !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	if g.Error != "" {
		return list, errors.New("dependency list is incomplete: " + g.Error)
	}
	return list, nil
}

// writeBOM writes the packages as a CycloneDX list that OSV-Scanner can read.
func writeBOM(file string, packages []pkg) error {
	type component struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	}
	bom := struct {
		BOMFormat   string      `json:"bomFormat"`
		SpecVersion string      `json:"specVersion"`
		Version     int         `json:"version"`
		Components  []component `json:"components"`
	}{"CycloneDX", "1.5", 1, nil}
	for _, p := range packages {
		name := strings.ReplaceAll(url.QueryEscape(p.name), "%2F", "/")
		bom.Components = append(bom.Components, component{"library", p.name, p.version,
			"pkg:" + p.kind + "/" + name + "@" + url.QueryEscape(p.version)})
	}
	b, err := json.Marshal(bom)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o600)
}

var (
	jsLocks     = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
	pythonLocks = []string{"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt"}
	pythonDeps  = regexp.MustCompile(`(?m)^\s*dependencies\s*=\s*\[\s*["']|^\s*\[tool\.poetry\.dependencies\]`)
)

// missingLocks names projects that list dependencies without exact versions.
func missingLocks(root string) (string, error) {
	var missing []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		var locks []string
		var lists func([]byte) bool
		switch d.Name() {
		case "package.json":
			locks, lists = jsLocks, listsJSDeps
		case "pyproject.toml":
			locks, lists = pythonLocks, pythonDeps.Match
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if lists(b) && !lockedAbove(root, filepath.Dir(p), locks) {
			missing = append(missing, relative(root, p))
		}
		return nil
	})
	if len(missing) > 3 {
		missing = append(missing[:3], "and others")
	}
	return strings.Join(missing, ", "), err
}

func listsJSDeps(b []byte) bool {
	var m struct{ Dependencies, DevDependencies, OptionalDependencies map[string]any }
	if json.Unmarshal(b, &m) != nil {
		return true // unreadable: assume it matters
	}
	return len(m.Dependencies)+len(m.DevDependencies)+len(m.OptionalDependencies) > 0
}

// lockedAbove looks for a lock file in dir and its parents, up to root.
func lockedAbove(root, dir string, locks []string) bool {
	for {
		for _, l := range locks {
			if st, err := os.Lstat(filepath.Join(dir, l)); err == nil && st.Mode().IsRegular() {
				return true
			}
		}
		if dir == root || path.Dir(dir) == dir {
			return false
		}
		dir = filepath.Dir(dir)
	}
}
