#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
plutil -lint TC2.app/Contents/Info.plist
cmp TC2.py TC2.app/Contents/Resources/TC2.py
.venv/bin/python -B - <<'PY'
import sys
sys.path.insert(0,'TC2.app/Contents/Resources')
import test_gui
c=test_gui.c
assert c.BUNDLED and c.ROOT==c.Path.cwd()
for _,tool,*_ in c.checks:
    if tool:
        assert c.shutil.which(tool,path=c.PATH),tool
test_gui.test_runs()
print('Bundled GUI and executable discovery passed')
PY
codesign --verify --deep --verbose=2 TC2.app
# File Provider adds FinderInfo to the synced directory. Verify the same
# sealed contents in a fresh local copy without Finder metadata.
stage=$(mktemp -d)
ditto --norsrc --noextattr TC2.app "$stage/TC2.app"
codesign --verify --strict --deep --verbose=2 "$stage/TC2.app"
