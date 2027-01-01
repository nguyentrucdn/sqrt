package source

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"sqrt/internal/guard"
	"sqrt/internal/manifest"
	"sqrt/internal/model"
)

// GitHub fetches the newest commit of a public repository's default branch.
type GitHub struct{ APIURL, ArchiveURL, RawURL string }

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
	var top string
	s, err := newSnapshot(t, func(root string) (notes []string, err error) {
		url := h.ArchiveURL + "/" + repo + "/tar.gz/" + head.SHA
		err = fetchArchive(ctx, g, url, nil, nil, func(f *os.File, _ int64) error {
			notes, err = ExtractTarGz(f, root, DefaultLimits)
			return err
		})
		if err != nil {
			return nil, err
		}
		top = root
		if es, err := os.ReadDir(root); err == nil && len(es) == 1 && es[0].IsDir() {
			top = filepath.Join(root, es[0].Name()) // the archive puts everything in one folder
			for i := range notes {
				notes[i] = strings.Replace(notes[i], ": "+es[0].Name()+"/", ": ", 1)
			}
		}
		more, err := h.restore(ctx, g, repo, head.SHA, top)
		return append(notes, more...), err
	})
	if err != nil {
		return nil, err
	}
	s.Root = top
	return s, nil
}

const (
	maxRestored = 500
	maxAtOnce   = 8 // downloads at the same time
)

// restore compares the archive with the commit. A repository's .gitattributes can
// leave files out of the archive or change them, which would hide them from a scan.
func (h GitHub) restore(ctx context.Context, g *guard.Guard, repo, sha, dir string) (notes []string, err error) {
	var list struct {
		Truncated bool
		Tree      []struct{ Path, Type, Mode, SHA string }
	}
	if err := getJSON(ctx, g, h.APIURL+"/repos/"+repo+"/git/trees/"+sha+"?recursive=1", repo, &list); err != nil || list.Truncated {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		notes = append(notes, noteNoList)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	names := map[string]int{}
	for _, e := range list.Tree {
		names[strings.ToLower(e.Path)]++
	}
	others := 0
	var missing []struct{ path, sha string }
	for _, e := range list.Tree {
		switch {
		case e.Type == "commit":
			notes = append(notes, noteSubmodule+e.Path)
		case e.Type != "blob" || e.Mode == "120000" || names[strings.ToLower(e.Path)] > 1:
			// Folders, links and name conflicts are handled while unpacking.
		case sameBlob(root, e.Path, e.SHA):
		case !isChecked(e.Path):
			others++
		default:
			missing = append(missing, struct{ path, sha string }{e.Path, e.SHA})
		}
	}
	slices.SortStableFunc(missing, func(a, b struct{ path, sha string }) int { // dependency files first
		return cmp.Compare(rank(a.path), rank(b.path))
	})
	failed := make([]bool, len(missing))
	slots := make(chan struct{}, maxAtOnce)
	var wg sync.WaitGroup
	for i, f := range missing {
		if i >= maxRestored {
			failed[i] = true
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			failed[i] = h.fetchFile(ctx, g, root, repo, sha, f.path, f.sha) != nil
		})
	}
	wg.Wait()
	for i, f := range missing {
		if failed[i] {
			notes = append(notes, noteMissing+f.path)
		}
	}
	if others == 1 {
		notes = append(notes, noteMissing+"1 other file")
	} else if others > 1 {
		notes = append(notes, fmt.Sprintf("%s%d other files", noteMissing, others))
	}
	return notes, ctx.Err()
}

func rank(file string) int {
	if manifest.IsDependencyFile(file) {
		return 0
	}
	return 1
}

func (h GitHub) fetchFile(ctx context.Context, g *guard.Guard, root *os.Root, repo, commit, file, want string) error {
	if !filepath.IsLocal(file) {
		return fmt.Errorf("unsafe path %q", file)
	}
	parts := strings.Split(file, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	b, err := g.Get(ctx, h.RawURL+"/"+repo+"/"+commit+"/"+strings.Join(parts, "/"), DefaultLimits.FileBytes)
	if err != nil {
		return err
	}
	if blobID(b) != want {
		return fmt.Errorf("%s does not match the commit", file)
	}
	if err := root.MkdirAll(path.Dir(file), 0o700); err != nil {
		return err
	}
	root.Remove(file) // a changed copy from the archive, if any
	f, err := root.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

func sameBlob(root *os.Root, file, want string) bool {
	if !filepath.IsLocal(file) {
		return false
	}
	b, err := root.ReadFile(file)
	return err == nil && blobID(b) == want
}

// blobID is how git names a file's contents.
func blobID(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
