"""Sign nested code before its parents. Specify a Developer ID Application identity."""

import os, sys, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

app = Path(sys.argv[1]).resolve()
identity = os.environ["TC2_SIGNER"]


def sign(path):
    subprocess.run(
        [
            "/usr/bin/codesign",
            "--force",
            "--sign",
            identity,
            "--timestamp",
            "--options",
            "runtime",
            str(path),
        ],
        check=True,
    )


frameworks = app / "Contents/Frameworks"
targets = []
for p in frameworks.rglob("*"):
    if p.is_symlink() or not p.is_file():
        continue
    if any(x.suffix == ".framework" and x.stem == p.name for x in p.parents):
        continue
    with p.open("rb") as f:
        if f.read(4) in [
            bytes.fromhex(x) for x in ("cffaedfe", "feedfacf", "cafebabe", "cafebabf")
        ]:
            targets.append(p)
with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(sign, targets))
for path in sorted(frameworks.rglob("*.framework"), key=lambda p: -len(p.parts)):
    if not path.is_symlink():
        sign(path)
sign(app)
subprocess.run(
    ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)], check=True
)
