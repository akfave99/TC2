"""Exercise installed tools in disposable directories. Live mode filters loopback UDP to a test socket."""

import os, sys, tempfile, sqlite3, plistlib, socket, subprocess, time, urllib.request
from pathlib import Path
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
import TC2 as c
from PySide6.QtTest import QTest


def fixtures(root):
    ios = root / "ios"
    ios.mkdir()
    for name, data in [
        ("Info", {"Device Name": "TC2 Fixture", "Product Version": "17.0"}),
        ("Manifest", {"IsEncrypted": False}),
        ("Status", {}),
    ]:
        (ios / (name + ".plist")).write_bytes(plistlib.dumps(data))
    with sqlite3.connect(ios / "Manifest.db") as conn:
        conn.execute(
            "CREATE TABLE Files(fileID TEXT PRIMARY KEY,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)"
        )
    android = root / "android"
    android.mkdir()
    (android / "getprop.txt").write_text("[ro.product.model]: [TC2 Fixture]\n")
    (android / "acquisition.json").write_text("{}")
    cap = root / "test traffic.pcap"
    # A single offline DNS question for example.invalid, encoded by Wireshark.
    subprocess.run(
        [
            "/Applications/Wireshark.app/Contents/MacOS/text2pcap",
            "-q",
            "-F",
            "pcap",
            "-u",
            "40000,53",
            "-",
            str(cap),
        ],
        input=b"0000 00 01 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6d 70 6c 65 07 69 6e 76 61 6c 69 64 00 00 01 00 01\n",
        check=True,
    )
    return ios, android, cap


def exercise(root, indices):
    c.HOME = root / "Runs"
    os.environ.update(
        HOME=str(root),
        XDG_DATA_HOME=str(root / "data"),
        XDG_CONFIG_HOME=str(root / "config"),
    )
    app = c.QApplication([])
    ios, android, cap = fixtures(root)
    h = c.Home()
    h.show()
    failures = []
    for idx in indices:
        h.list.setCurrentRow(idx)
        app.processEvents()
        tool = h.item[1]
        print("Checking", tool, flush=True)
        if idx == 1:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            h.interface.setCurrentText("lo0")
            assert h.interface.currentData() == "lo0"
            args = h.item[2].copy()
            args[args.index("duration:30")] = "duration:4"
            h.item = (
                *h.item[:2],
                args + ["-f", "udp dst port " + str(sock.getsockname()[1])],
                *h.item[3:],
            )
        with (
            patch.object(c.QFileDialog, "getOpenFileName", return_value=(str(cap), "")),
            patch.object(
                c.QFileDialog,
                "getExistingDirectory",
                return_value=str(ios if idx == 7 else android),
            ),
        ):
            h.start.click()
        if not h.proc:
            failures.append((tool, h.state.text()))
            continue
        until = time.monotonic() + 90
        ready = False
        while h.proc and time.monotonic() < until:
            QTest.qWait(100)
            if idx == 1:
                sock.sendto(b"TC2 test", sock.getsockname())
            if idx == 6 and h.web.isEnabled() and not h.cancelled:
                with patch.object(
                    c.QDesktopServices, "openUrl", return_value=True
                ) as launch:
                    h.web.click()
                    url = launch.call_args.args[0].toString()
                    try:
                        with urllib.request.build_opener(
                            urllib.request.HTTPCookieProcessor()
                        ).open(url, timeout=5) as r:
                            ready = r.status == 200 and bool(r.read(200))
                    except Exception as exc:
                        print(type(exc).__name__, getattr(exc, "code", None))
                        ready = False
                    assert h.token not in (h.dest / "output.txt").read_text()
                h.stop.click()
        if h.proc:
            h.stop.click()
            QTest.qWait(3000)
        if idx == 1:
            sock.close()
        status = h.meta["status"]
        log = (h.dest / "output.txt").read_text(errors="replace")
        print(status, [x.name for x in h.dest.iterdir()][:12], flush=True)
        ok = status == "Completed"
        if idx == 6:
            ok = ready and status == "Stopped"
        if idx == 1:
            ok = ok and "127.0.0.1" in log
        if idx == 3:
            text = (h.dest / "suricata.log").read_text()
            print(
                [
                    l
                    for l in text.splitlines()
                    if "rules successfully" in l or "failed to load" in l
                ][:2]
            )
            ok = ok and (h.dest / "eve.json").is_file()
        if idx == 5:
            print(
                [
                    l
                    for l in log.splitlines()
                    if "rules loaded" in l or "total rules" in l
                ][:3]
            )
        for file_index in range(h.files.count()):
            h.files.setCurrentIndex(file_index)
            assert h.view.toPlainText() != "Report unavailable."
        if idx == 4:
            ok = ok and (h.dest / "conn.log").is_file()
        if idx in (7, 8):
            print("MVT files", [x.name for x in (h.dest / "results").glob("*")][:10])
            command_log = (h.dest / "results" / "command.log").read_text()
            ok = ok and "unique indicators" in command_log and "Traceback" not in log
            expected = "aqf_get_prop.json" if idx == 8 else "backup_info.json"
            ok = ok and (h.dest / "results" / expected).is_file()
        if not ok:
            failures.append((tool, status))
            if idx not in (0, 2, 6):
                print(log[-650:])
    h.close()
    assert not failures, failures


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), list(map(int, sys.argv[1:])) or [3, 4, 5, 6, 7, 8])
