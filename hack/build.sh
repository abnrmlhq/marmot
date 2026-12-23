#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
for target in linux/amd64 linux/arm64 linux/arm darwin/arm64 darwin/amd64; do
	os=${target%/*}
	arch=${target#*/}
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "dist/marmot-$os-$arch" .
done
ls -l dist
