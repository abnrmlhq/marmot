#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
PATH="/opt/homebrew/bin:$PATH"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
flags="-isysroot $sdk -miphoneos-version-min=17.0 -arch arm64"
mkdir -p ios/build
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC="$(xcrun --sdk iphoneos --find clang)" CGO_CFLAGS="$flags" CGO_LDFLAGS="$flags" \
	go build -trimpath -ldflags=-s -buildmode=c-archive -o ios/build/libmarmot.a .
ls -l ios/build/libmarmot.a
