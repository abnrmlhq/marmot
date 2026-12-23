#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -f Config/Local.xcconfig ]; then
	echo "create ios/Config/Local.xcconfig with DEVELOPMENT_TEAM and BUNDLE_PREFIX first" >&2
	exit 1
fi
phone=${1:-}
if [ -z "$phone" ]; then
	echo "usage: ios/install.sh <device name or identifier from: xcrun devicectl list devices>" >&2
	exit 1
fi
./build-core.sh
xcodebuild -project Marmot.xcodeproj -scheme Marmot -configuration Debug -sdk iphoneos \
	-derivedDataPath build/derived -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
xcrun devicectl device install app --device "$phone" build/derived/Build/Products/Debug-iphoneos/Marmot.app
