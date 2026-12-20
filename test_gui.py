import os

os.environ["QT_QPA_PLATFORM"] = "offscreen"
import tempfile
from pathlib import Path
from unittest.mock import patch
import TC2 as c
from PySide6.QtTest import QTest


def test_runs():
    app = c.QApplication.instance() or c.QApplication([])
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.object(c, "HOME", Path(tmp) / "runs"),
        patch.object(c, "checks", c.checks.copy()),
    ):
        h = c.Home()
        h.show()
        app.processEvents()
        for idx in range(len(c.checks)):
            h.list.setCurrentRow(idx)
            app.processEvents()
            assert h.title.text() == c.checks[idx][0]
            assert h.web.isVisible() == (idx == 6)
            assert h.interface.isVisible() == (idx == 1)
            if h.docs.isVisible():
                with patch.object(
                    c.QDesktopServices, "openUrl", return_value=True
                ) as opened:
                    h.docs.click()
                    assert opened.call_args.args[0].toString() == c.checks[idx][4]
        with patch.object(c.QFileDialog, "getOpenFileName", return_value=("", "")):
            h.start.click()
            assert h.history.count() == 0
        for tool, args, state in [
            ("/bin/echo", ["fixture"], "Completed"),
            ("/usr/bin/false", [], "Failed"),
            ("/bin/sleep", ["10"], "Stopped"),
        ]:
            h.item = ("Test", tool, args, "", "")
            h.run()
            if state == "Stopped":
                QTest.qWait(60)
                with patch.object(c.QMessageBox, "information") as warning:
                    assert not h.close()
                    warning.assert_called_once()
                h.stop.click()
            for _ in range(200):
                QTest.qWait(20)
                if not h.proc:
                    break
            assert state in h.history.currentText(), h.history.currentText()
            if state == "Completed":
                assert "fixture" in h.view.toPlainText()
        src = Path(tmp) / "report.txt"
        src.write_text("test report")
        h.choose()
        with patch.object(
            c.QFileDialog, "getOpenFileName", return_value=(str(src), "")
        ):
            h.run()
        h.close()
        other = c.Home()
        assert other.history.count() == 4
        assert other.view.toPlainText() == "test report"
        with patch.object(c.QDesktopServices, "openUrl", return_value=True) as opened:
            other.folder.click()
            assert opened.call_args.args[0].toLocalFile() == str(
                other.history.currentData()
            )
            next(
                b
                for b in other.findChildren(c.QPushButton)
                if b.text() == "Show all run folders"
            ).click()
            assert opened.call_args.args[0].toLocalFile() == str(c.HOME)
        other.files.setCurrentIndex(other.files.findText("run.json"))
        assert c.json.loads(other.view.toPlainText())["status"] == "Imported"
        other.history.setCurrentIndex(3)
        assert "fixture" in other.view.toPlainText()
        other.close()


if __name__ == "__main__":
    test_runs()
    print("GUI smoke passed")
