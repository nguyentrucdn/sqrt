#!/usr/bin/env bash
# Builds the release files into dist/. Usage: ./build-release.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")"
tag="${1:-}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "give a version such as v0.1.0" >&2; exit 2; }
[[ ! -e dist ]] || { echo "dist already exists" >&2; exit 2; }
mkdir dist
for system in darwin linux; do
  for chip in amd64 arm64; do
    name="sqrt_${tag#v}_${system}_${chip}"
    mkdir "dist/$name"
    CGO_ENABLED=0 GOOS=$system GOARCH=$chip go build -trimpath -ldflags "-s -w -X main.version=${tag#v}" -o "dist/$name/sqrt" ./cmd/sqrt
    cp README.md LICENSE "dist/$name/"
    tar -czf "dist/$name.tar.gz" -C dist "$name"
    rm -r "dist/$name"
  done
done
cd dist
if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz; else shasum -a 256 ./*.tar.gz; fi | sed 's|\./||' > checksums.txt
