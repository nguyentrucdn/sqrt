package deps

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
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
func (c Check) resolve(ctx context.Context, t model.Target) (list []pkg, estimated bool, err error) {
	self := newPkg(t.Kind, t.Name, t.Version)
	list, err = c.lookUp(ctx, self)
	if err == errNoList && t.Kind == "npm" {
		list, err = c.estimate(ctx, self)
		return list, err != errNoList, err
	}
	return list, false, err
}

// lookUp asks deps.dev what a package installs.
func (c Check) lookUp(ctx context.Context, self pkg) ([]pkg, error) {
	list := []pkg{self}
	u := c.DepsURL + "/v3/systems/" + self.kind + "/packages/" + url.QueryEscape(self.name) +
		"/versions/" + url.PathEscape(self.version) + ":dependencies"
	b, err := c.Guard.Get(ctx, u, maxList)
	if errors.Is(err, guard.ErrNotFound) {
		return list, errNoList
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
		// Packages bundled inside another are named "parent>version>name".
		name := n.VersionKey.Name[strings.LastIndex(n.VersionKey.Name, ">")+1:]
		if p := newPkg(self.kind, name, n.VersionKey.Version); !slices.Contains(list, p) {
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
