#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-dev}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo local)}"
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}"

mkdir -p bin dist

echo "=== Building local native binary: bin/cachesail ==="
go build -trimpath -ldflags="$LDFLAGS" -o bin/cachesail ./cmd/cachesail

TARGETS=(
  "darwin/arm64"
  "darwin/amd64"
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
)

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  ext=""
  if [ "$GOOS" = "windows" ]; then
    ext=".exe"
  fi
  out="dist/cachesail_${VERSION}_${GOOS}_${GOARCH}${ext}"
  echo "Building $out"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags="$LDFLAGS" -o "$out" ./cmd/cachesail
done

(
  cd dist
  shasum -a 256 cachesail_* > checksums.txt
)

echo "=== Done! Local binary: bin/cachesail | Release artifacts: dist/ ==="
