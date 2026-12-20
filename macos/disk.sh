#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work="${TC2_BUILD:-/private/tmp/TC2-release}"
stage=$(mktemp -d)
app="$work/dist/TC2.app"
dmg="$work/TC2-0.3.0-arm64.dmg"
codesign --verify --strict --deep "$app"
ditto --norsrc --noextattr "$app" "$stage/TC2.app"
ln -s /Applications "$stage/Applications"
cp macos/INSTALL.txt "$stage/Read Me.txt"
hdiutil create -fs HFS+ -format UDZO -volname "TC2 0.3.0" -srcfolder "$stage" "$dmg"
codesign --timestamp --sign "${TC2_SIGNER:?}" "$dmg"
codesign --verify --verbose=2 "$dmg"
hdiutil verify "$dmg"
