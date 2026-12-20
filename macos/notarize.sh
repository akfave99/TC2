#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
profile="${TC2_PROFILE:?Set TC2_PROFILE}"
dmg="release/TC2-0.3.0-arm64.dmg"
codesign --verify --strict "$dmg"
xcrun notarytool submit "$dmg" --keychain-profile "$profile" --wait --output-format json > release/apple-status-0.3.0.json
cat release/apple-status-0.3.0.json
test "$(plutil -extract status raw release/apple-status-0.3.0.json)" = Accepted
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
spctl -a -t open --context context:primary-signature -vv "$dmg"
shasum -a 256 "$dmg" >release/SHA256SUMS-0.3.0
