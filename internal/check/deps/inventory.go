package deps

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/manifest"
	"sqrt/internal/model"
)

// list is a file that names dependencies but usually not their exact versions.
type list struct {
	path string
	eco  manifest.Ecosystem
	node nodePackage // package.json only
}

// inventory is every dependency file in a folder. It exists so that a file the
// engine skipped or could not read is reported, never mistaken for a clean one.
type inventory struct {
	root         string
	lists        []list
	locks        []string            // including those inside node_modules
	requirements map[string][]string // file: names without an exact version
	empty        map[string]bool     // requirements files that name nothing
	installed    map[pkg]string      // packages in node_modules: their package.json
	own          map[string]bool     // names of the project's own packages
	problems     []string
}

func (v *inventory) problem(format string, args ...any) {
	if p := fmt.Sprintf(format, args...); !slices.Contains(v.problems, p) {
		v.problems = append(v.problems, p)
	}
}

func inModules(p string) bool {
	return slices.Contains(strings.Split(path.Dir(p), "/"), "node_modules")
}

var installedPath = regexp.MustCompile(`(^|/)node_modules/(@[^/]+/)?[^/@][^/]*/package\.json$`)

func takeInventory(root string) *inventory {
	v := &inventory{root: root, requirements: map[string][]string{}, empty: map[string]bool{}, installed: map[pkg]string{}, own: map[string]bool{}}
	filepath.WalkDir(root, func(full string, d fs.DirEntry, err error) error {
		p := place.Relative(root, full)
		if err != nil {
			v.problem("could not read %s", p)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !manifest.IsDependencyFile(p) {
			return nil
		}
		if !d.Type().IsRegular() {
			v.problem("link not followed: %s", p)
			return nil
		}
		b, err := os.ReadFile(full)
		if err != nil {
			v.problem("could not read %s", p)
			return nil
		}
		v.add(p, b)
		return nil
	})
	return v
}

func (v *inventory) add(p string, body []byte) {
	name := path.Base(p)
	if manifest.IsRequirements(p) {
		loose, found := looseRequirements(body)
		v.requirements[p], v.empty[p] = loose, !found
	}
	if manifest.IsLock(name) {
		v.locks = append(v.locks, p)
	}
	eco, ok := manifest.For(name)
	if !ok {
		return
	}
	var node nodePackage
	if name == "package.json" {
		err := json.Unmarshal(body, &node)
		if inModules(p) {
			if installedPath.MatchString(p) && err == nil && node.Name != "" && node.Version != "" {
				v.installed[newPkg("npm", node.Name, node.Version)] = p
			}
			return
		}
		v.own[node.Name] = true
		if err != nil {
			eco.Lists = func([]byte) bool { return true } // unreadable: assume it matters
		}
	}
	if !inModules(p) && eco.Lists(body) {
		v.lists = append(v.lists, list{p, eco, node})
	}
}

type nodePackage struct {
	Name, Version                                       string
	Dependencies, DevDependencies, OptionalDependencies map[string]string
}

var (
	localSpec  = regexp.MustCompile(`^(workspace|file|link|portal):|^\.{0,2}/|^~/`)
	aliasSpec  = regexp.MustCompile(`^npm:(@?[^@]+)`)
	remoteSpec = regexp.MustCompile(`^(git|github|gitlab|bitbucket|gist|https?|ssh|jsr)\b.*:|^[^@:/\s]+/[^/\s]+$`)
)

// direct returns the registry names a package.json asks for, and names from elsewhere.
func (v *inventory) direct(n nodePackage) (registry, elsewhere []string) {
	for _, group := range []map[string]string{n.Dependencies, n.DevDependencies, n.OptionalDependencies} {
		for name, spec := range group {
			switch m := aliasSpec.FindStringSubmatch(spec); {
			case m != nil:
				registry = append(registry, m[1])
			case localSpec.MatchString(spec) || v.own[name]:
			case remoteSpec.MatchString(spec):
				elsewhere = append(elsewhere, name)
			default:
				registry = append(registry, name)
			}
		}
	}
	slices.Sort(registry)
	slices.Sort(elsewhere)
	return registry, elsewhere
}

// compare checks the inventory against the files the engine really read.
func (v *inventory) compare(files map[string]map[string]bool, stderr []byte) {
	v.readErrors(stderr)
	for _, l := range v.lists {
		if l.eco.Self {
			if files[l.path] == nil {
				v.problem("could not read %s", l.path)
			}
			if path.Base(l.path) == "pom.xml" {
				v.problem("%s: indirect dependencies are not checked", l.path)
			}
			continue
		}
		locks := v.locksFor(l)
		i := slices.IndexFunc(locks, func(p string) bool { return files[p] != nil })
		switch {
		case len(locks) == 0:
			v.problem("no lock file: %s", l.path)
			continue
		case i < 0:
			v.problem("could not read %s", locks[0])
			continue
		}
		registry, elsewhere := v.direct(l.node)
		var missing []string
		for _, name := range registry {
			if !files[locks[i]][name] {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			v.problem("%s does not list %s", locks[i], some(missing))
		}
		if len(elsewhere) > 0 {
			v.problem("%s: not from a registry: %s", l.path, some(elsewhere))
		}
	}
	for _, p := range sortedKeys(v.requirements) {
		switch loose := v.requirements[p]; {
		case len(loose) > 0:
			v.problem("%s: no exact version: %s", p, some(loose))
		case files[p] == nil && !v.empty[p]:
			v.problem("could not read %s", p)
		}
	}
}

// readErrors reports files the engine failed on. It prints lines such as
// "Error running javascript/packagelockjson extractor: dir/package-lock.json: reason".
func (v *inventory) readErrors(stderr []byte) {
	known := append(slices.Clone(v.locks), sortedKeys(v.requirements)...)
	for _, l := range v.lists {
		known = append(known, l.path)
	}
	for _, line := range strings.Split(string(stderr), "\n") {
		if !strings.HasPrefix(line, "Error running ") {
			continue
		}
		best := ""
		for _, p := range known {
			if strings.Contains(line, "/"+p+":") && len(p) > len(best) {
				best = p
			}
		}
		if best == "" {
			v.problem("the engine could not read a file: %s", line)
			continue
		}
		v.problem("could not read %s", best)
	}
}

// locksFor returns the lock files in the nearest folder, at or above l, that has any.
func (v *inventory) locksFor(l list) []string {
	for dir := path.Dir(l.path); ; dir = path.Dir(dir) {
		var found []string
		for _, name := range l.eco.Locks {
			p := path.Join(dir, name)
			_, isRequirements := v.requirements[p]
			if slices.Contains(v.locks, p) || isRequirements {
				found = append(found, p)
			}
		}
		if len(found) > 0 || dir == "." {
			return found
		}
	}
}

// some joins up to five names.
func some(names []string) string {
	if n := len(names) - 5; n > 0 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(names, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// coverage turns problems into results. Without any, done is reported.
func (v *inventory) coverage(done string) []model.Coverage {
	if len(v.problems) == 0 {
		return []model.Coverage{{Part: part, Required: true, Status: model.Completed, Detail: done}}
	}
	var out []model.Coverage
	for _, p := range v.problems {
		out = append(out, model.Coverage{Part: part, Required: true, Status: model.Failed, Detail: p})
	}
	return out
}
