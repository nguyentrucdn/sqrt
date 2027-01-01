package secrets

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/model"
)

// history searches old commits of your own app.
//
// Reading a repository's log runs programs named in its .git/config, so this
// never happens in the target. It makes a bare clone with fresh settings first.
func (c Check) history(ctx context.Context, work string, s *model.Snapshot, mode model.Mode, out model.Sink) (model.Coverage, []result) {
	cov := model.Coverage{Part: "git history", Status: model.Skipped}
	st, err := os.Lstat(filepath.Join(s.Root, ".git"))
	switch {
	case mode == model.Vet && (err == nil || s.Target.Kind == "github"):
		cov.Detail = "git history was not searched"
		return cov, nil
	case mode == model.Vet || err != nil:
		return model.Coverage{}, nil // there is no history
	case c.Git == nil:
		cov.Detail = "git is not installed, so git history was not searched"
		return cov, nil
	}
	cov.Status = model.Failed
	clone := filepath.Join(work, "history.git")
	got, err := c.Git(ctx, work, "clone", "--quiet", "--mirror", "--no-hardlinks", "--template=", "--", s.Root, clone)
	if err != nil {
		cov.Detail = err.Error()
		return cov, nil
	}
	if got.ExitCode != 0 {
		cov.Detail = "git history could not be copied: " + reason(got.Stderr)
		return cov, nil
	}
	command := []string{"git", clone}
	// Show what merges and stashes add themselves. Gitleaks reports "no leaks" if git
	// does not know this option (before 2.35), so try it first.
	const merges = "--remerge-diff"
	if got, err := c.Git(ctx, clone, "log", "-1", merges, "--format="); err == nil && got.ExitCode == 0 {
		command = append(command, "--log-opts=--full-history --all "+merges)
	}
	old, _, err := c.search(ctx, work, s.Root, mode, out, command...)
	if err != nil {
		cov.Detail = err.Error()
		return cov, nil
	}
	cov.Status, cov.Detail = model.Completed, "searched"
	if !st.IsDir() {
		cov.Detail = "searched; it is stored in another folder"
	}
	shallow, err1 := c.Git(ctx, clone, "rev-parse", "--is-shallow-repository")
	// This fails if anything that a commit needs is missing.
	whole, err2 := c.Git(ctx, clone, "rev-list", "--objects", "--all", "--quiet")
	switch {
	case err1 != nil || shallow.ExitCode != 0 || strings.TrimSpace(string(shallow.Stdout)) == "true":
		cov.Status, cov.Detail = model.Skipped, "only part of the history is on this computer, so older keys may be missed"
	case err2 != nil || whole.ExitCode != 0:
		cov.Status, cov.Detail = model.Skipped, "some files are missing from the history on this computer, so older keys may be missed"
	}
	return cov, old
}

// reason picks git's own explanation from its messages.
func reason(stderr []byte) string {
	for _, l := range strings.Split(string(stderr), "\n") {
		if strings.HasPrefix(l, "fatal: ") {
			return l
		}
	}
	return place.LastLine(stderr)
}
