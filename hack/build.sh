#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=${MARMOT_VERSION:-0}
repo=$(cat release.repo 2>/dev/null || true)
key=$(cat release.pub 2>/dev/null || true)
flags="-s -w -X main.buildVersion=$version -X main.releaseRepo=$repo -X main.releaseKey=$key"
rm -rf dist
mkdir -p dist
for target in linux/amd64 linux/arm64 linux/arm darwin/arm64 darwin/amd64; do
	os=${target%/*}
	arch=${target#*/}
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$flags" -o "dist/marmot-$os-$arch" .
done
ls -l dist
