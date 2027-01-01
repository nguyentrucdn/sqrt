package secrets

import (
	"context"
	"os"
	"path/filepath"

	"sqrt/internal/check/place"
	"sqrt/internal/model"
)

// history searches old commits of your own app.
//
// Reading a repository's log runs programs named in its .git/config, so this
// never happens in the target. It makes a bare clone with fresh settings first.
func (c Check) history(ctx context.Context, work string, s *model.Snapshot, mode model.Mode, out model.Sink) (model.Coverage, []result) {
	cov := model.Coverage{Part: "git history", Status: model.Skipped}
	_, err := os.Lstat(filepath.Join(s.Root, ".git"))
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
	got, err := c.Git(ctx, work, "clone", "--quiet", "--bare", "--no-hardlinks", "--template=", "--", s.Root, clone)
	if err != nil {
		cov.Detail = err.Error()
		return cov, nil
	}
	if got.ExitCode != 0 {
		cov.Detail = "git history could not be copied: " + place.LastLine(got.Stderr)
		return cov, nil
	}
	old, err := c.search(ctx, work, s.Root, mode, out, "git", clone)
	if err != nil {
		cov.Detail = err.Error()
		return cov, nil
	}
	return model.Coverage{Part: "git history", Status: model.Completed, Detail: "searched"}, old
}
