#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work="${TC2_BUILD:-/private/tmp/TC2-release}"
export PYINSTALLER_CONFIG_DIR="$work/cache-pyi"
"$work/.venv/bin/python" -m PyInstaller --noconfirm --windowed --onedir --name TC2 --osx-bundle-identifier org.example.TC2 --icon "$PWD"/TC2.app/Contents/Resources/TC2.icns --add-binary /opt/homebrew/bin/uv:. --add-data "$PWD"/macos/licenses:licenses --specpath "$work" --workpath "$work/build" --distpath "$work/dist" --exclude-module PySide6.QtNetwork --exclude-module PySide6.QtQml --exclude-module PySide6.QtQuick --exclude-module PySide6.QtOpenGL --exclude-module tkinter TC2.py
app="$work/dist/TC2.app"
plutil -replace CFBundleShortVersionString -string 0.3.0 "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string 5 "$app/Contents/Info.plist"
plutil -insert LSApplicationCategoryType -string public.app-category.utilities "$app/Contents/Info.plist"
codesign --force --sign - "$app"
