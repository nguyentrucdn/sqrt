package sourcematch

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// origin is where a package says it comes from.
type origin struct {
	repo    string // owner/name on GitHub
	named   string // the one its own description names, if a signed record names repo
	dir     string // folder inside the repository
	commit  string // from signed provenance, or ""
	claimed string // from the publisher, without proof
}

var (
	githubURL = regexp.MustCompile(`(?i)(?:^|[/@.])github\.com[/:]([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)`)
	shortRepo = regexp.MustCompile(`^(?:github:)?([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)$`)
	commitID  = regexp.MustCompile(`^[0-9a-f]{40}$`)

	errNoSource = errors.New("it does not name a source on GitHub")
)

func urlEscape(s string) string { return url.PathEscape(s) }

func repoFrom(s string) string {
	m := githubURL.FindStringSubmatch(s)
	if m == nil {
		m = shortRepo.FindStringSubmatch(s)
	}
	if m == nil {
		return ""
	}
	name := strings.TrimSuffix(m[2], ".git")
	if name == "" || name == "." || name == ".." || regexp.MustCompile(`(?i)^(sponsors|orgs|apps|marketplace|features|settings|users)$`).MatchString(m[1]) {
		return ""
	}
	return m[1] + "/" + name
}

func (c Check) get(ctx context.Context, url string, v any) error {
	b, err := c.Guard.Get(ctx, url, maxJSON)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (c Check) origin(ctx context.Context, t model.Target) (o origin, err error) {
	if t.Kind == "npm" {
		o, err = c.npm(ctx, t)
	} else {
		o, err = c.pypi(ctx, t)
	}
	if err == nil && o.repo == "" {
		err = errNoSource
	}
	return o, err
}

func (c Check) npm(ctx context.Context, t model.Target) (o origin, err error) {
	var meta struct {
		Repository json.RawMessage
		GitHead    string
		Dist       struct{ Attestations *struct{} }
	}
	if err := c.get(ctx, c.NPMURL+"/"+urlEscape(t.Name)+"/"+urlEscape(t.Version), &meta); err != nil {
		return o, err
	}
	var full struct{ URL, Directory string }
	if json.Unmarshal(meta.Repository, &full) != nil {
		json.Unmarshal(meta.Repository, &full.URL)
	}
	o.repo, o.dir = repoFrom(full.URL), strings.Trim(full.Directory, "/")
	if commitID.MatchString(meta.GitHead) {
		o.claimed = meta.GitHead
	}
	if meta.Dist.Attestations == nil {
		return o, nil
	}
	var list struct {
		Attestations []struct {
			PredicateType string
			Bundle        struct{ DSSEEnvelope struct{ Payload string } }
		}
	}
	if err := c.get(ctx, c.NPMURL+"/-/npm/v1/attestations/"+urlEscape(t.Name)+"@"+urlEscape(t.Version), &list); err != nil {
		return o, nil // tags may still work
	}
	for _, a := range list.Attestations {
		if !strings.HasPrefix(a.PredicateType, "https://slsa.dev/provenance/") {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(a.Bundle.DSSEEnvelope.Payload)
		if err != nil {
			continue
		}
		type material struct {
			URI    string
			Digest struct{ GitCommit, SHA1 string }
		}
		var st struct {
			Predicate struct {
				BuildDefinition struct{ ResolvedDependencies []material } // version 1
				Invocation      struct{ ConfigSource material }           // version 0.2
			}
		}
		if json.Unmarshal(b, &st) != nil {
			continue
		}
		for _, m := range append(st.Predicate.BuildDefinition.ResolvedDependencies, st.Predicate.Invocation.ConfigSource) {
			sha := m.Digest.GitCommit + m.Digest.SHA1
			if repo := repoFrom(strings.Split(m.URI, "@")[0]); repo != "" && commitID.MatchString(sha) {
				o.named, o.repo, o.commit = o.repo, repo, sha
				return o, nil
			}
		}
	}
	return o, nil
}

func (c Check) pypi(ctx context.Context, t model.Target) (o origin, err error) {
	var meta struct {
		Info struct {
			HomePage    string            `json:"home_page"`
			ProjectURLs map[string]string `json:"project_urls"`
		}
		URLs []struct{ Filename, PackageType string }
	}
	base := urlEscape(t.Name) + "/" + urlEscape(t.Version)
	if err := c.get(ctx, c.PyPIURL+"/pypi/"+base+"/json", &meta); err != nil {
		return o, err
	}
	links := slices.SortedFunc(maps.Keys(meta.Info.ProjectURLs), func(a, b string) int { // links named "source" first
		rank := func(s string) int {
			s = strings.ToLower(s)
			if strings.Contains(s, "source") || strings.Contains(s, "repo") || strings.Contains(s, "code") || s == "github" {
				return 0
			}
			return 1
		}
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	for _, l := range links {
		if o.repo == "" && !strings.Contains(strings.ToLower(l), "fund") {
			o.repo = repoFrom(meta.Info.ProjectURLs[l])
		}
	}
	if o.repo == "" {
		o.repo = repoFrom(meta.Info.HomePage)
	}
	for _, f := range meta.URLs {
		if f.PackageType != "sdist" {
			continue
		}
		var p struct {
			Bundles []struct {
				Attestations []struct {
					Material struct{ Certificate string } `json:"verification_material"`
				}
			} `json:"attestation_bundles"`
		}
		if c.get(ctx, c.PyPIURL+"/integrity/"+base+"/"+urlEscape(f.Filename)+"/provenance", &p) != nil {
			continue
		}
		for _, b := range p.Bundles {
			for _, a := range b.Attestations {
				der, err := base64.StdEncoding.DecodeString(a.Material.Certificate)
				if err != nil {
					continue
				}
				if repo, sha := fromCertificate(der); repo != "" {
					o.named, o.repo, o.commit = o.repo, repo, sha
					return o, nil
				}
			}
		}
	}
	return o, nil
}

// fromCertificate reads the source repository and commit that Sigstore's certificate
// authority recorded (github.com/sigstore/fulcio/blob/main/docs/oid-info.md).
func fromCertificate(der []byte) (repo, commit string) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", ""
	}
	for _, e := range cert.Extensions {
		var s string
		if _, err := asn1.Unmarshal(e.Value, &s); err != nil {
			continue
		}
		switch e.Id.String() {
		case "1.3.6.1.4.1.57264.1.12":
			repo = repoFrom(s)
		case "1.3.6.1.4.1.57264.1.13":
			commit = s
		}
	}
	if repo == "" || !commitID.MatchString(commit) {
		return "", ""
	}
	return repo, commit
}

// source lists the files of the commit a package was made from. GitHub also serves
// commits from forks, so one that only the publisher names is tried last.
func (c Check) source(ctx context.Context, o origin, t model.Target) (src tree, ref, how string, err error) {
	type try struct{ ref, how string }
	var tries []try
	if o.commit != "" {
		tries = []try{{o.commit, "commit " + o.commit[:8] + " (from its signed build record)"}}
	} else {
		short := t.Name[strings.LastIndex(t.Name, "/")+1:]
		for _, tag := range []string{"v" + t.Version, t.Version, t.Name + "@" + t.Version, short + "-v" + t.Version, short + "-" + t.Version, short + "@" + t.Version} {
			if !slices.ContainsFunc(tries, func(x try) bool { return x.ref == tag }) {
				tries = append(tries, try{tag, "tag " + tag})
			}
		}
		if o.claimed != "" {
			tries = append(tries, try{o.claimed, "commit " + o.claimed[:8] + " (which only the publisher names)"})
		}
	}
	for _, x := range tries {
		var list struct {
			Truncated bool
			Tree      []struct{ Path, Type, SHA string }
		}
		err := c.get(ctx, c.APIURL+"/repos/"+o.repo+"/git/trees/"+urlEscape(x.ref)+"?recursive=1", &list)
		if errors.Is(err, guard.ErrNotFound) || err != nil && strings.HasSuffix(err.Error(), "status 422") { // no such commit
			continue
		}
		if err != nil && (strings.HasSuffix(err.Error(), "status 403") || strings.HasSuffix(err.Error(), "status 429")) {
			return src, "", "", errors.New("GitHub's hourly limit for anonymous use is reached, so try again later")
		}
		if err != nil {
			return src, "", "", err
		}
		if list.Truncated {
			return src, "", "", errors.New("github.com/" + o.repo + " is too large to list")
		}
		src = tree{map[string]string{}, map[string]string{}}
		for _, e := range list.Tree {
			if e.Type == "blob" {
				src.paths[e.Path], src.blobs[e.SHA] = e.SHA, e.Path
			}
		}
		return src, x.ref, x.how, nil
	}
	return src, "", "", errors.New("github.com/" + o.repo + " has no matching release tag or commit")
}
