// Package manifest recognises the files in which projects list dependencies.
package manifest

import (
	"path"
	"regexp"
	"strings"
)

// Ecosystem describes one kind of dependency list.
type Ecosystem struct {
	// Locks are files with exact versions that the engine can read.
	Locks []string
	// Self means the list itself holds exact versions.
	Self bool
	// Lists reports whether a file's contents name any dependency. When unsure it says yes.
	Lists func(body []byte) bool

	file *regexp.Regexp
}

// NodeLocks are the lock files of JavaScript package managers.
var NodeLocks = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

func match(pattern string) func([]byte) bool { return regexp.MustCompile(pattern).Match }

var pythonLocks = []string{"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt"}

var ecosystems = []Ecosystem{
	{file: regexp.MustCompile(`^package\.json$`), Locks: NodeLocks,
		Lists: match(`(?s)"(dev|peer|optional)?[dD]ependencies"\s*:\s*(\{\s*[^}\s]|[^{\s])`)},
	{file: regexp.MustCompile(`^pyproject\.toml$`), Locks: pythonLocks,
		Lists: match(`(?ms)^\s*dependencies\s*=\s*\[[^\]]*?["']|^\s*\[(project\.optional-dependencies|dependency-groups|tool\.poetry\.(.*\.)?(dev-)?dependencies|tool\.pdm\.dev-dependencies)\]`)},
	{file: regexp.MustCompile(`^Pipfile$`), Locks: pythonLocks, Lists: match(`packages\]`)},
	{file: regexp.MustCompile(`^setup\.(py|cfg)$`), Locks: pythonLocks, Lists: match(`_requires?\b|requires\s*=`)},
	{file: regexp.MustCompile(`^(environment|conda)\.ya?ml$`), Lists: match(`dependencies:`)},
	{file: regexp.MustCompile(`^Cargo\.toml$`), Locks: []string{"Cargo.lock"}, Lists: match(`dependencies[\].]`)},
	{file: regexp.MustCompile(`^(Gemfile|gems\.rb|.*\.gemspec)$`), Locks: []string{"Gemfile.lock", "gems.locked"}, Lists: match(`\bgem\b|_dependency`)},
	{file: regexp.MustCompile(`^composer\.json$`), Locks: []string{"composer.lock"}, Lists: match(`"require`)},
	{file: regexp.MustCompile(`^build\.gradle(\.kts)?$`), Locks: []string{"gradle.lockfile"}, Lists: match(`dependencies`)},
	{file: regexp.MustCompile(`^pom\.xml$`), Self: true, Lists: match(`<(dependency|parent|plugin)>`)},
	{file: regexp.MustCompile(`^go\.mod$`), Self: true, Lists: match(`(?m)^\s*require\b`)},
	{file: regexp.MustCompile(`^.*\.(cs|fs|vb)proj$`), Locks: []string{"packages.lock.json"}, Lists: match(`PackageReference`)},
	{file: regexp.MustCompile(`^pubspec\.yaml$`), Locks: []string{"pubspec.lock"}, Lists: match(`dependencies:`)},
	{file: regexp.MustCompile(`^mix\.exs$`), Locks: []string{"mix.lock"}, Lists: match(`deps`)},
	{file: regexp.MustCompile(`^deno\.jsonc?$`), Lists: match(`(npm|jsr|https?):`)},
	{file: regexp.MustCompile(`^Package\.swift$`), Lists: match(`\.package\(`)},
	{file: regexp.MustCompile(`^conanfile\.(txt|py)$`), Locks: []string{"conan.lock"}, Lists: match(`requires`)},
}

// For returns the ecosystem whose dependency list has this file name.
func For(name string) (Ecosystem, bool) {
	for _, e := range ecosystems {
		if e.file.MatchString(name) {
			return e, true
		}
	}
	return Ecosystem{}, false
}

// IsLock reports whether name is a lock file the engine can read.
func IsLock(name string) bool {
	for _, e := range ecosystems {
		for _, l := range e.Locks {
			if l == name && l != "requirements.txt" {
				return true
			}
		}
	}
	return false
}

var requirementsName = regexp.MustCompile(`(?i)(require|reqs)[^/]*\.txt$|(^|/)requirements/[^/]*\.txt$`)

// IsRequirements reports whether p looks like a pip requirements file.
func IsRequirements(p string) bool { return requirementsName.MatchString(p) }

// IsDependencyFile reports whether p, a slash-separated path, can name dependencies.
func IsDependencyFile(p string) bool {
	name := path.Base(p)
	_, ok := For(name)
	return ok || IsLock(name) || IsRequirements(strings.TrimPrefix(p, "./"))
}
