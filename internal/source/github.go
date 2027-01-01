package source

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// GitHub fetches the newest commit of a public repository's default branch.
type GitHub struct{ APIURL, ArchiveURL string }

var (
	githubRepo = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)$`)
	commitID   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func (GitHub) Match(ref string) bool {
	return strings.HasPrefix(strings.TrimPrefix(ref, "https://"), "github.com/")
}

func (h GitHub) Acquire(ctx context.Context, ref string, g *guard.Guard) (*model.Snapshot, error) {
	repo := strings.TrimPrefix(strings.TrimPrefix(ref, "https://"), "github.com/")
	repo = strings.TrimSuffix(strings.TrimSuffix(repo, "/"), ".git")
	m := githubRepo.FindStringSubmatch(repo)
	if m == nil || m[2] == "." || m[2] == ".." {
		return nil, fmt.Errorf("invalid repository %q: use github.com/owner/repo", ref)
	}
	var head struct{ SHA string }
	if err := getJSON(ctx, g, h.APIURL+"/repos/"+repo+"/commits/HEAD", ref, &head); err != nil {
		return nil, err
	}
	if !commitID.MatchString(head.SHA) {
		return nil, fmt.Errorf("GitHub returned an invalid commit ID for %s", ref)
	}
	t := model.Target{Raw: ref, Kind: "github", Name: repo, Commit: head.SHA}
	return newSnapshot(t, func(root string) (notes []string, err error) {
		url := h.ArchiveURL + "/" + repo + "/tar.gz/" + head.SHA
		err = fetchArchive(ctx, g, url, nil, nil, func(f *os.File, _ int64) error {
			notes, err = ExtractTarGz(f, root, DefaultLimits)
			return err
		})
		return notes, err
	})
}
