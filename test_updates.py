"""No downloads or changes to the current user's scanner installation."""

from unittest.mock import patch
from pathlib import Path
import hashlib, tempfile, time, os
import maintenance as m


def test_updates():
    with tempfile.TemporaryDirectory() as t:
        base = Path(t)
        live = base / "Scanners"
        with (
            patch.object(m, "BASE", base),
            patch.object(m, "LIVE", live),
            patch.object(m, "FLAGS", base / "weekly"),
        ):
            assert not m.due()
            m.FLAGS.touch()
            assert m.due()
            live.mkdir()
            stamp = live / "updated"
            stamp.touch()
            assert not m.due()
            old = time.time() - 8 * m.DAY
            os.utime(stamp, (old, old))
            assert m.due()
            os.environ["PATH"] = os.environ.get("PATH", "")
            with (
                patch.dict(os.environ),
                patch.object(m, "rules", side_effect=ValueError("invalid feed")),
            ):
                try:
                    m.refresh()
                except ValueError:
                    pass
                else:
                    raise AssertionError("Accepted an invalid update")
                assert stamp.exists() and not list(base.glob("tools-*"))
            cache = base / "Downloads"
            cache.mkdir()
            package = base / "fixture"
            cached = cache / "fixture"
            cached.write_bytes(b"test")
            digest = hashlib.sha256(cached.read_bytes()).hexdigest()
            with patch.object(m, "fetch") as fetch:
                m.verified_download("unused", package, digest)
                fetch.assert_not_called()
                assert package.read_bytes() == b"test"
                cached.write_bytes(b"corrupt")
                fetch.return_value = "incorrect"
                try:
                    m.verified_download("unused", package, digest)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Accepted corrupt package")


if __name__ == "__main__":
    test_updates()
    print("Schedule, failed-update preservation and digest checks passed")
