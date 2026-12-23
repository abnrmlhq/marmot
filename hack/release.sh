#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
key=${MARMOT_RELEASE_KEY:-$HOME/.config/marmot/release.key}
if [ ! -s release.repo ] || [ ! -s release.pub ] || [ ! -f "$key" ]; then
	echo "release needs release.repo, release.pub and the private key at $key" >&2
	exit 1
fi
if [ -n "$(git status --porcelain)" ]; then
	echo "commit or stash changes first: a release is built from a clean tree" >&2
	exit 1
fi
version=$(date -u +%Y%m%d%H%M%S)
MARMOT_VERSION=$version ./hack/build.sh >/dev/null
go run ./hack/release sign "$version" dist "$key"
echo "version $version is built and signed in dist/"
echo "publish it with:"
echo "  gh release create v$version dist/* --repo $(cat release.repo) --title v$version --notes \"$(git log -1 --format=%s)\""
