package deps

import (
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
	maxDirect = 1000 // direct dependencies to look up
	maxAtOnce = 8    // requests at the same time
)

var errNoList = errors.New("dependency list not available yet")

// estimate lists what a new npm release installs when deps.dev does not know it yet.
// It picks the newest version allowed for each direct dependency. On error, the
// list still contains everything that was found.
func (c Check) estimate(ctx context.Context, self pkg) ([]pkg, error) {
	list := []pkg{self}
	// npm installs what the registry lists, which can differ from package.json in the download.
	b, err := c.Guard.Get(ctx, c.NPMURL+"/"+url.PathEscape(self.name)+"/"+url.PathEscape(self.version), maxList)
	if err != nil {
		return list, errNoList
	}
	var meta struct {
		Dependencies         map[string]string
		OptionalDependencies map[string]string
		PeerDependencies     map[string]string
		PeerDependenciesMeta map[string]struct{ Optional bool }
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return list, fmt.Errorf("read the npm record: %w", err)
	}
	direct := map[string]string{}
	for name, spec := range meta.PeerDependencies {
		if !meta.PeerDependenciesMeta[name].Optional {
			direct[name] = spec
		}
	}
	maps.Copy(direct, meta.Dependencies)
	maps.Copy(direct, meta.OptionalDependencies)
	if len(direct) > maxDirect {
		return list, fmt.Errorf("more than %d direct dependencies", maxDirect)
	}

	names := slices.Sorted(maps.Keys(direct))
	lists, errs := make([][]pkg, len(names)), make([]error, len(names))
	slots := make(chan struct{}, maxAtOnce)
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			lists[i], errs[i] = c.estimateOne(ctx, name, direct[name])
		})
	}
	wg.Wait()
	var missing []string
	for i, name := range names {
		for _, p := range lists[i] {
			if !slices.Contains(list, p) {
				list = append(list, p)
			}
		}
		if errs[i] != nil {
			missing = append(missing, fmt.Sprintf("%s (%v)", name, errs[i]))
		}
	}
	if len(missing) > 0 {
		return list, errors.New("could not check " + some(missing))
	}
	return list, nil
}

func (c Check) estimateOne(ctx context.Context, name, spec string) ([]pkg, error) {
	if alias, ok := strings.CutPrefix(spec, "npm:"); ok { // such as npm:@scope/name@^1.0.0
		name, spec = alias, ""
		if i := strings.LastIndex(alias, "@"); i > 0 {
			name, spec = alias[:i], alias[i+1:]
		}
	}
	if _, err := parseRange(spec); err != nil {
		return nil, err
	}
	b, err := c.Guard.Get(ctx, c.DepsURL+"/v3/systems/npm/packages/"+url.QueryEscape(name), maxList)
	if errors.Is(err, guard.ErrNotFound) {
		return nil, errors.New("unknown package")
	}
	if err != nil {
		return nil, err
	}
	var known struct {
		Versions []struct {
			VersionKey struct{ Version string }
			IsDefault  bool
		}
	}
	if err := json.Unmarshal(b, &known); err != nil {
		return nil, err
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
		return nil, err
	}
	if version == "" {
		return nil, fmt.Errorf("no known version matches %q", spec)
	}
	return c.lookUp(ctx, newPkg("npm", name, version))
}
