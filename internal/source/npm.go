package source

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"regexp"
	"strings"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// NPM fetches packages from an npm registry.
type NPM struct{ BaseURL string }

var npmName = regexp.MustCompile(`^(@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*$`)

func (NPM) Match(ref string) bool { return strings.HasPrefix(ref, "npm:") }

func (n NPM) Acquire(ctx context.Context, ref string, g *guard.Guard) (*model.Snapshot, error) {
	name, version, err := splitVersion(strings.TrimPrefix(ref, "npm:"))
	if err != nil {
		return nil, err
	}
	if !npmName.MatchString(name) {
		return nil, fmt.Errorf("invalid npm package name %q", name)
	}
	if version == "" {
		version = "latest"
	}
	var meta struct {
		Version string
		Dist    struct{ Tarball, Integrity, Shasum string }
	}
	url := n.BaseURL + "/" + strings.Replace(name, "/", "%2F", 1) + "/" + version
	if err := getJSON(ctx, g, url, ref, &meta); err != nil {
		return nil, err
	}
	if !versionPattern.MatchString(meta.Version) {
		return nil, fmt.Errorf("the registry returned an invalid version for %s", ref)
	}
	h, want, weak, err := npmChecksum(meta.Dist.Integrity, meta.Dist.Shasum)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ref, err)
	}
	t := model.Target{Raw: ref, Kind: "npm", Name: name, Version: meta.Version}
	return newSnapshot(t, func(root string) (notes []string, err error) {
		err = fetchArchive(ctx, g, meta.Dist.Tarball, h, want, func(f *os.File, _ int64) error {
			notes, err = ExtractTarGz(f, root, DefaultLimits)
			return err
		})
		if weak {
			notes = append(notes, NoteWeakChecksum)
		}
		return notes, err
	})
}

func npmChecksum(integrity, shasum string) (h hash.Hash, want []byte, weak bool, err error) {
	for _, part := range strings.Fields(integrity) {
		if b64, ok := strings.CutPrefix(part, "sha512-"); ok {
			want, err = base64.StdEncoding.DecodeString(b64)
			return sha512.New(), want, false, err
		}
	}
	if shasum != "" {
		want, err = hex.DecodeString(shasum)
		return sha1.New(), want, true, err
	}
	return nil, nil, false, fmt.Errorf("the registry gave no usable checksum")
}
