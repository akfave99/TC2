"""Concatenate intact ET Open rule files, excluding retired, deleted and duplicate port-grouped botcc."""

from pathlib import Path

root = Path(__file__).resolve().parent / ".tools/rules"
files = sorted(
    p
    for p in (root / "rules").glob("*.rules")
    if p.name
    not in {
        "emerging-deleted.rules",
        "emerging-retired.rules",
        "botcc.portgrouped.rules",
    }
)
if not files:
    raise SystemExit("Unpack the ET Open archive first")
with (root / "et-open.rules").open("wb") as out:
    for path in files:
        out.write(path.read_bytes() + b"\n")
