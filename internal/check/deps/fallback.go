package deps

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	"sqrt/internal/guard"
)

const (
	maxLookups = 1000 // dependencies to look up for one package
	maxAtOnce  = 8    // requests at the same time
)

var errNoList = errors.New("dependency list not available yet")

// estimate lists what a new npm release installs when deps.dev does not know it yet.
// It picks the newest version allowed for each dependency, and repeats this for any
// that are new themselves. On error, the list still contains everything that was found.
func (c Check) estimate(ctx context.Context, self pkg) ([]pkg, error) {
	direct, err := c.published(ctx, self)
	if err != nil {
		return []pkg{self}, err
	}
	found := map[pkg]bool{self: true}
	done := map[string]bool{}
	var missing []string
	for next := direct; len(next) > 0; {
		names := slices.Sorted(maps.Keys(next))
		names = slices.DeleteFunc(names, func(n string) bool { return done[n] })
		if len(done)+len(names) > maxLookups {
			missing = append(missing, fmt.Sprintf("more than %d packages", maxLookups))
			break
		}
		results := make([]estimated, len(names))
		slots := make(chan struct{}, maxAtOnce)
		var wg sync.WaitGroup
		for i, n := range names {
			done[n] = true
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				results[i] = c.estimateOne(ctx, next[n])
			})
		}
		wg.Wait()
		next = map[string]dependency{}
		for _, r := range results {
			for _, p := range r.list {
				found[p] = true
			}
			maps.Copy(next, r.next)
			if r.err != nil {
				missing = append(missing, r.err.Error())
			}
		}
	}
	list := slices.SortedFunc(maps.Keys(found), func(a, b pkg) int {
		return cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.version, b.version))
	})
	if len(missing) > 0 {
		return list, errors.New("could not check " + some(missing))
	}
	return list, nil
}

type dependency struct{ name, spec string }

type estimated struct {
	list []pkg
	next map[string]dependency // still to look up, by name and range
	err  error
}

// published returns what the registry says a release depends on. npm installs from
// this record, which can differ from package.json in the download.
func (c Check) published(ctx context.Context, p pkg) (map[string]dependency, error) {
	b, err := c.Guard.Get(ctx, c.NPMURL+"/"+url.PathEscape(p.name)+"/"+url.PathEscape(p.version), maxList)
	if err != nil {
		return nil, errNoList
	}
	var meta struct {
		Dependencies         map[string]string
		OptionalDependencies map[string]string
		PeerDependencies     map[string]string
		PeerDependenciesMeta map[string]struct{ Optional bool }
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return nil, fmt.Errorf("read the npm record: %w", err)
	}
	specs := map[string]string{}
	for name, spec := range meta.PeerDependencies {
		if !meta.PeerDependenciesMeta[name].Optional {
			specs[name] = spec
		}
	}
	maps.Copy(specs, meta.Dependencies)
	maps.Copy(specs, meta.OptionalDependencies)
	out := map[string]dependency{}
	for name, spec := range specs {
		out[name+"@"+spec] = dependency{name, spec}
	}
	return out, nil
}

func (c Check) estimateOne(ctx context.Context, d dependency) (r estimated) {
	p, err := c.choose(ctx, d)
	if err == nil {
		r.list, err = c.lookUp(ctx, p)
		if err == errNoList {
			r.next, err = c.published(ctx, p)
		}
	}
	if err != nil {
		r.err = fmt.Errorf("%s (%w)", d.name, err)
	}
	return r
}

// choose picks the version npm would most likely install.
func (c Check) choose(ctx context.Context, d dependency) (pkg, error) {
	name, spec := d.name, d.spec
	if alias, ok := strings.CutPrefix(spec, "npm:"); ok { // such as npm:@scope/name@^1.0.0
		name, spec = alias, ""
		if i := strings.LastIndex(alias, "@"); i > 0 {
			name, spec = alias[:i], alias[i+1:]
		}
	}
	if _, err := parseRange(spec); err != nil {
		return pkg{}, err
	}
	b, err := c.Guard.Get(ctx, c.DepsURL+"/v3/systems/npm/packages/"+url.QueryEscape(name), maxList)
	if errors.Is(err, guard.ErrNotFound) {
		return pkg{}, errors.New("unknown package")
	}
	if err != nil {
		return pkg{}, err
	}
	var known struct {
		Versions []struct {
			VersionKey struct{ Version string }
			IsDefault  bool
		}
	}
	if err := json.Unmarshal(b, &known); err != nil {
		return pkg{}, err
	}
	var versions []string
	current := ""
	for _, v := range known.Versions {
		versions = append(versions, v.VersionKey.Version)
		if v.IsDefault {
			current = v.VersionKey.Version
		}
	}
	version, err := newestMatch(spec, versions, current)
	if err != nil {
		return pkg{}, err
	}
	if version == "" {
		return pkg{}, fmt.Errorf("no known version matches %q", spec)
	}
	return newPkg("npm", name, version), nil
}
