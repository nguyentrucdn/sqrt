package source

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// Folder scans a folder on this computer, in place.
type Folder struct{}

// prefixed matches "word:..." such as "ftp://x", which is never a folder here.
var prefixed = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`)

func (Folder) Match(ref string) bool { return ref != "" && !prefixed.MatchString(ref) }

func (Folder) Acquire(_ context.Context, ref string, _ *guard.Guard) (*model.Snapshot, error) {
	root, err := filepath.Abs(ref)
	if err != nil {
		return nil, err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return nil, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", ref)
	}
	return &model.Snapshot{
		Root:    root,
		Target:  model.Target{Raw: ref, Kind: "folder", Name: filepath.Base(root)},
		Cleanup: func() error { return nil },
	}, nil
}
