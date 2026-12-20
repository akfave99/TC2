import os, sys, tempfile, json, plistlib, subprocess, tarfile
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from test_scanners import fixtures
import TC2 as tc
from guide import Guide, TASKS
from PySide6.QtTest import QTest
from forensic_jobs import Job
from evidence import analyze
from unittest.mock import patch


def main():
    app = tc.QApplication([])
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        tc.HOME = t / "runs"
        h = tc.Home()
        g = Guide(h, tc.HOME, tc.TOOLS, tc.PATH)
        g.show()
        for idx, key in enumerate(TASKS):
            g.menu.setCurrentRow(idx)
            app.processEvents()
            assert g.key == key
            assert g.title.text() == TASKS[key][0]
            assert all(x.text() for x in g.steps)
            if key == "records":
                g.grab().save("/tmp/TC2-guide.png")
        g.menu.setCurrentRow(list(TASKS).index("domain"))
        g.host.setText("example.org")
        g.start.click()
        for _ in range(600):
            app.processEvents()
            __import__("time").sleep(0.02)
            if not g.job:
                break
        assert not g.job and g.meta["status"] == "Completed", g.log.toPlainText()
        assert h.history.count() == 1
        g.reject()
        ios, _, cap = fixtures(t)

        def run(task, files=(), external=None, expect=("Completed", "Review")):
            dest = tc.HOME / task
            dest.mkdir()
            j = Job(task, files, dest, tc.TOOLS, tc.PATH, external)
            j.run()
            print(task, j.status, flush=True)
            if j.status not in expect:
                print(j.messages[-1][:300])
                for file in dest.rglob("*.log"):
                    print(file.name, file.read_text(errors="replace")[-350:])
                raise AssertionError(task)
            return dest

        d = run("traffic", [cap])
        assert (d / "zeek/dns.log").is_file()
        assert (d / "suricata/eve.json").is_file()
        assert "total rules loaded" in (d / "snort/snort.log").read_text()
        assert "example.invalid" in (d / "domains.json").read_text()
        assert "example.invalid" in (d / "tshark/packets.tsv").read_text()
        run("preserve", [cap], t)
        profile = t / "sample.mobileconfig"
        subprocess.run(
            [
                "/usr/bin/openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                t / "key",
                "-out",
                t / "public.pem",
                "-days",
                "1",
                "-subj",
                "/CN=TC2 Test",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        profile.write_bytes(
            plistlib.dumps(
                dict(
                    PayloadType="Configuration",
                    PayloadContent=[
                        dict(
                            PayloadType="com.apple.security.pem",
                            PayloadContent=(t / "public.pem").read_bytes(),
                        )
                    ],
                )
            )
        )
        cert = run("profile", [profile])
        assert "TC2 Test" in (cert / "certificate-2.txt").read_text()
        csv = t / "timeline.csv"
        csv.write_text(
            "UTC Timestamp,Plugin,Event,Description\n2024-02-03 02:01:01,Calls,call,Test\n"
        )
        nd = t / "test.ndjson"
        nd.write_text(
            '{"timeStamp":"2024-02-03T03:00:00+02:00","domain":"example.org","bundleID":"test"}\n'
        )
        r = run("timeline", [csv, nd])
        assert json.loads((r / "events.json").read_text())[0]["source"].startswith(
            str(nd)
        )
        from review import Explorer

        data = t / "datausage.json"
        data.write_text(
            json.dumps(
                [
                    dict(
                        bundle_id="org.example.test",
                        proc_name="Fixture",
                        wifi_in=0,
                        wwan_out=40,
                        isodate="2024-02-01 00:00:00",
                    )
                ]
            )
        )
        nd.write_text(
            json.dumps(
                dict(
                    timeStamp="2024-02-03T03:00:00+02:00",
                    firstTimeStamp="2024-02-02T22:00:00Z",
                    domain="example.org",
                    hits=10,
                    bundleID="org.example.test",
                    type="networkActivity",
                )
            )
            + "\n"
        )
        history = run("history", [data, nd])
        viewer = Explorer(h, history)
        viewer.show()
        app.processEvents()
        assert viewer.model.rowCount() == 2
        assert not viewer.model.items[0]["domains"]
        viewer.search.setText("example.org")
        assert viewer.model.rowCount() == 1
        assert viewer.model.visible[0]["hits"] == 10
        viewer.day.setText("2024-02-02")
        assert viewer.model.rowCount() == 1
        viewer.day.setText("2024-02-01")
        assert viewer.model.rowCount() == 0
        viewer.day.clear()
        viewer.search.clear()
        app.processEvents()
        viewer.grab().save("/tmp/TC2-review.png")
        viewer.close()
        rec = t / "mvt"
        rec.mkdir()
        (rec / "sms.json").write_text(
            json.dumps(
                [dict(isodate="2024-02-03 01:00:00", links=["https://example.org/a"])]
            )
        )
        run("records", [rec])
        b = run("backup", [ios])
        run("recheck", [b / "results"])
        fs = t / "tree"
        (fs / "private/var/mobile").mkdir(parents=True)
        run("fs", [fs])
        arc = t / "sample.tar.gz"
        with tarfile.open(arc, "w:gz") as tar:
            tar.add(csv, arcname="sysdiagnose/test.csv")
        run("sys", [arc])
        h.close()


if __name__ == "__main__":
    main()
