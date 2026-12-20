#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
app="$work/TC2.app"
mkdir -p "$app/Contents/"{MacOS,Resources} "$work/TC2.iconset"
.venv/bin/python macos/icon.py "$work/TC2.iconset" "$app/Contents/Resources/TC2.icns"
cp "$work/TC2.iconset/icon_256x256.png" macos/TC2.png
cp TC2.py maintenance.py guide.py forensic_jobs.py evidence.py review.py "$app/Contents/Resources/"
cp macos/Info.plist "$app/Contents/"
py=/opt/homebrew/opt/python@3.12/Frameworks/Python.framework/Versions/3.12
clang -fobjc-arc -framework Cocoa -I"$py/include/python3.12" macos/main.m -L"$py/lib" -lpython3.12 -o "$app/Contents/MacOS/TC2"
codesign --force --sign - "$app"
codesign --verify --strict --deep "$app"
if [[ -e TC2.app ]]; then mv TC2.app "$work/previous.app"; fi
mv "$app" TC2.app
echo "Build workspace: $work"
