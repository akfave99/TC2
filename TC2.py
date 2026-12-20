import sys
from pathlib import Path
import secrets

if Path(__file__).parent.name == "Resources" and not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).parent))
import maintenance as updates
from guide import Guide
from PySide6.QtWidgets import QCheckBox
from PySide6.QtCore import QProcessEnvironment
import os, shutil, json, uuid
from datetime import datetime
from PySide6.QtCore import Qt, QProcess, QUrl, QTimer
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QWidget,
    QHBoxLayout,
    QVBoxLayout,
    QLabel,
    QPushButton,
    QListWidget,
    QPlainTextEdit,
    QFileDialog,
    QMessageBox,
    QComboBox,
)

HOME = Path.home() / "Library/Application Support/TC2/Runs"
SOURCE = Path(__file__).resolve().parent
BUNDLED = SOURCE.parts[-3:] == ("TC2.app", "Contents", "Resources")
ROOT = SOURCE.parents[2] if BUNDLED else SOURCE
FROZEN = getattr(sys, "frozen", False)
TOOLS = updates.LIVE if FROZEN else ROOT / ".tools"
RULES = TOOLS / "rules"
PATH = os.pathsep.join(
    [
        str(TOOLS / "bin"),
        str(TOOLS / "platform-tools"),
        str(TOOLS / "mvt/bin"),
        str(TOOLS / "isdi-scanner/bin"),
        str(Path.home() / ".local/bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/Applications/Wireshark.app/Contents/MacOS",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
    ]
)
# title, executable, arguments, guidance, documentation
checks = [
    (
        "Network connections",
        "lsof",
        ["-nP", "-i"],
        "Take a snapshot of visible sockets. Look for LISTEN and ESTABLISHED next to app names. A connection alone does not indicate intrusion. Visibility depends on your account.",
        "",
    ),
    (
        "Live traffic",
        "tshark",
        [
            "-n",
            "-p",
            "-a",
            "duration:30",
            "-c",
            "500",
            "-T",
            "fields",
            "-e",
            "frame.time",
            "-e",
            "ip.src",
            "-e",
            "ipv6.src",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.dst",
            "-e",
            "_ws.col.Protocol",
        ],
        "On an authorized network, capture up to 500 packets or 30 seconds on the selected interface. Saves timestamps, addresses and protocols. Requires Wireshark and capture permission. No automatic threat classification.",
        "https://www.wireshark.org/docs/man-pages/tshark.html",
    ),
    (
        "Startup items",
        "osqueryi",
        ["--json", "SELECT * FROM startup_items;"],
        "List startup entries with osquery. Compare paths and names to apps you expect to launch at login. Unknown entries need investigation.",
        "https://osquery.io/downloads/official/",
    ),
    (
        "Suricata • capture",
        "suricata",
        [
            "-r",
            "INPUT",
            "-l",
            ".",
            "-S",
            str(RULES / "et-open.rules"),
            "--runmode",
            "single",
        ],
        "Select a saved network capture. Uses the local Emerging Threats Open rule snapshot. Review fast.log and eve.json in the run folder. Missing rules limit detection.",
        "https://docs.suricata.io/",
    ),
    (
        "Zeek • capture",
        "zeek",
        ["-r", "INPUT"],
        "Choose a saved packet capture. Review conn.log and other generated protocol logs in this run. These are observations of traffic.",
        "https://docs.zeek.org/",
    ),
    (
        "Snort • capture",
        "snort",
        [
            "-c",
            "/opt/homebrew/etc/snort/snort.lua",
            "-R",
            str(RULES / "snort3-community-rules/snort3-community.rules"),
            "--pcap-file",
            "INPUT",
            "-A",
            "alert_fast",
            "-l",
            ".",
        ],
        "Select a saved capture. Uses Homebrew’s Snort 3 configuration and local community rules. Review alerts and run logs.",
        "https://docs.snort.org/",
    ),
    (
        "USB phone • ISDi",
        "isdi",
        ["run", "--host", "127.0.0.1", "--port", "6200", "--no-browser"],
        "Connect your own unlocked phone. Android requires adb and approved USB debugging. On iOS trust this Mac. Start ISDi, then use Open scanner when enabled. Finish there, stop here and import the exported report. Server logs alone do not confirm a scan.",
        "https://pypi.org/project/isdi-scanner/",
    ),
    (
        "iPhone • MVT",
        "mvt-ios",
        ["--disable-update-check", "check-backup", "--output", "results", "INPUT"],
        "Run check on a decrypted backup. For encrypted backups, select Guided forensics → Decrypt and analyze.",
        "https://docs.mvt.re/en/latest/ios/backup/check/",
    ),
    (
        "Android • MVT",
        "mvt-android",
        [
            "--disable-update-check",
            "check-androidqf",
            "--non-interactive",
            "--output",
            "results",
            "INPUT",
        ],
        "Collect your own phone with AndroidQF first. Choose the extracted collection directory. Review the results folder and verify any indicator matches with an expert.",
        "https://docs.mvt.re/",
    ),
    (
        "Import a report",
        None,
        [],
        "Bring in an existing text, JSON, CSV or log export from Wazuh, TinyCheck, AndroDR, ISDi or another tool. This copies the file locally without running a scan. The source stays unchanged.",
        "",
    ),
]


def reveal(path):
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))


class Home(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("TC2  /  Security checks")
        self.resize(1000, 710)
        self.proc = None
        self.updater = None
        HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(20, 20, 20, 20)
        left = QVBoxLayout()
        outer.addLayout(left)
        right = QVBoxLayout()
        outer.addLayout(right, 1)

        def label(layout, name, size=14):
            obj = QLabel(name)
            obj.setWordWrap(True)
            obj.setStyleSheet(f"font-size:{size}px;font-weight:600")
            layout.addWidget(obj)
            return obj

        def button(layout, name, action):
            b = QPushButton(name)
            b.clicked.connect(action)
            layout.addWidget(b)
            return b

        label(left, "TC2", 25)
        self.forensics = button(left, "Guided forensics  →", self.open_guide)
        self.forensics.setObjectName("primary")
        label(left, "LOCAL CHECKS", 11)
        self.list = QListWidget()
        self.list.setFixedWidth(218)
        self.list.addItems([x[0] for x in checks])
        left.addWidget(self.list)
        self.manage = button(left, "Install / update scanners", self.update_tools)
        self.manage.setVisible(FROZEN)
        self.weekly = QCheckBox("Update weekly on launch")
        self.weekly.setChecked(updates.FLAGS.exists())
        self.weekly.clicked.connect(self.schedule_updates)
        self.weekly.setVisible(FROZEN)
        left.addWidget(self.weekly)
        self.progress = label(left, "", 12)
        self.progress.setFixedWidth(210)
        self.progress.setText(
            "Scanners updated " + (updates.LIVE / "updated").read_text()[:10]
            if (updates.LIVE / "updated").is_file()
            else "Install scanners for additional checks."
            if FROZEN
            else "Development tools"
        )
        self.logbutton = button(left, "Update log", self.show_update_log)
        self.logbutton.setVisible(updates.STATUS.exists())
        if FROZEN and updates.due():
            QTimer.singleShot(500, lambda: self.update_tools(automatic=True))
        button(left, "Show all run folders", lambda: reveal(HOME))
        self.title = label(right, "", 24)
        self.guide = label(right, "")
        self.interface = QComboBox()
        self.interface.addItem("Default capture interface", "")
        import socket

        for _, name in socket.if_nameindex():
            self.interface.addItem(name, name)
        right.addWidget(self.interface)
        self.state = label(right, "", 12)
        row = QHBoxLayout()
        right.addLayout(row)
        self.start = button(row, "Run check", self.run)
        self.start.setObjectName("primary")
        self.stop = button(row, "Stop", self.cancel)
        self.stop.setEnabled(False)
        self.docs = button(
            row, "Setup guide", lambda: QDesktopServices.openUrl(QUrl(self.item[4]))
        )
        self.web = button(
            row,
            "Open scanner",
            lambda: QDesktopServices.openUrl(
                QUrl("http://127.0.0.1:6200/?token=" + self.token)
            ),
        )
        label(right, "RESULTS   /   Newest first", 11)
        self.history = QComboBox()
        self.history.setMinimumContentsLength(25)
        self.history.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        right.addWidget(self.history)
        self.explore = button(
            right, "Explore timeline and app connections", self.explore_events
        )
        self.explore.hide()
        self.files = QComboBox()
        self.files.hide()
        self.files.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.files.currentIndexChanged.connect(self.preview)
        right.addWidget(self.files)
        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        right.addWidget(self.view, 1)
        self.folder = button(
            right,
            "Show selected run in Finder",
            lambda: reveal(self.history.currentData()),
        )
        label(
            right,
            "Use only with permission. Logs may contain sensitive data and stay on disk in plain text until removed. A completed check cannot rule out spyware.",
            12,
        )
        self.history.currentIndexChanged.connect(self.load_files)
        self.list.currentRowChanged.connect(self.choose)
        self.list.setCurrentRow(0)
        self.refresh()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.preview)
        self.setStyleSheet("""
        QWidget{background:#f3f6fa;color:#152f44;font:14px 'Helvetica Neue'}
        QPushButton,QComboBox,QListWidget,QPlainTextEdit{background:white;border:1px solid #ccdbe1;border-radius:8px;padding:9px}
        QPushButton:hover{border-color:#078376} QPushButton:disabled{color:#83949d}
        QPushButton#primary,QListWidget::item:selected{background:#08695f;color:white}
        QListWidget::item{padding:10px 4px;border-radius:5px}
        QPlainTextEdit{font:12px Menlo;background:#102b3c;color:#e1f5ef}
        """)

    def open_guide(self, checked=False, action="history"):
        if self.proc or self.updater:
            QMessageBox.information(
                self, "TC2", "Stop the current check or wait for updates first."
            )
            return
        guide = Guide(self, HOME, TOOLS, PATH, action)
        guide.exec()
        guide.deleteLater()

    def show_update_log(self):
        if updates.STATUS.is_file():
            self.view.setPlainText(updates.STATUS.read_text(errors="replace")[-96000:])

    def schedule_updates(self, checked):
        if checked:
            if (
                QMessageBox.question(
                    self,
                    "Enable automatic updates?",
                    "When TC2 opens after seven days, update mobile tools, adb, osquery, public indicators, and Snort and Suricata rules. Also update installed Homebrew network scanners and their shared dependencies. This may affect other apps. Wireshark and its driver stay under your control.",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                != QMessageBox.Yes
            ):
                self.weekly.setChecked(False)
                return
            updates.FLAGS.write_text("enabled")
            if updates.due():
                self.update_tools(automatic=True)
        else:
            updates.FLAGS.unlink(missing_ok=True)

    def update_tools(self, checked=False, automatic=False):
        if self.proc or self.updater:
            return
        system = automatic
        if not automatic:
            dialog = QMessageBox(self)
            dialog.setWindowTitle("TC2 scanner setup")
            dialog.setText("Install or refresh the scanner tools for this user?")
            dialog.setInformativeText(
                "Download osquery, Android platform tools, Python tools from PyPI, ISDi data, MVT indicators and community rules from their providers. TC2 keeps the previous set on failure. Wireshark needs separate installation."
            )
            brew = QCheckBox(
                "Install or upgrade Homebrew network scanners and shared dependencies"
            )
            brew.setEnabled(updates.ENGINE.exists())
            dialog.setCheckBox(brew)
            dialog.setStandardButtons(QMessageBox.Ok | QMessageBox.Cancel)
            if dialog.exec() != QMessageBox.Ok:
                return
            system = brew.isChecked()
        self.updater = QProcess(self)
        self.updater.setWorkingDirectory(str(updates.BASE))
        self.updater.setProcessChannelMode(QProcess.MergedChannels)
        self.updater.setStandardOutputFile(str(updates.STATUS))
        self.updater.setStandardInputFile(QProcess.nullDevice())
        self.updater.finished.connect(
            lambda code, state: self.update_finished(
                code == 0 and state == QProcess.NormalExit
            )
        )
        self.updater.errorOccurred.connect(
            lambda err: (
                self.update_finished(False) if err == QProcess.FailedToStart else None
            )
        )
        for w in (self.manage, self.start, self.weekly):
            w.setEnabled(False)
        self.progress.setText("Updating scanners…")
        self.logbutton.show()
        args = ["--refresh"] if FROZEN else [str(ROOT / "maintenance.py")]
        if system:
            args.append("--system")
        self.updater.start(sys.executable, args)

    def update_finished(self, ok):
        if not self.updater:
            return
        self.updater.deleteLater()
        self.updater = None
        for w in (self.manage, self.start, self.weekly):
            w.setEnabled(True)
        self.progress.setText(
            "Scanners updated" if ok else "Update failed. See update log."
        )
        self.choose()
        self.show_update_log()

    def choose(self):
        self.item = checks[self.list.currentRow()]
        title, tool, args, guide, url = self.item
        self.title.setText(title)
        self.interface.setVisible(tool == "tshark")
        self.guide.setText(
            guide
            + (
                " Update indicators before analysis. Public lists can miss infections."
                if tool and tool.startswith("mvt")
                else ""
            )
        )
        self.docs.setVisible(bool(url))
        self.web.setVisible(tool == "isdi")
        self.web.setEnabled(False)
        self.start.setText(
            "Import file"
            if not tool
            else "Start server"
            if tool == "isdi"
            else "Run check"
        )
        self.state.setText(
            (
                shutil.which(tool, path=PATH)
                or "Missing " + tool + " • Install first, then retry."
            )
            if tool
            else "Local file only"
        )

    def refresh(self):
        self.history.clear()
        for p in sorted(HOME.iterdir(), reverse=True):
            if p.is_symlink() or not p.is_dir():
                continue
            try:
                data = json.loads((p / "run.json").read_text())
            except (OSError, ValueError):
                continue
            if (
                not isinstance(data, dict)
                or not {"time", "check", "status"} <= data.keys()
            ):
                continue
            self.history.addItem(
                f"{data['time']}   /   {data['check']}   /   {data['status']}", p
            )
        self.folder.setEnabled(bool(self.history.count()))
        if not self.history.count():
            self.view.setPlainText("No runs yet. Select a check to begin.")

    def explore_events(self):
        from review import Explorer

        Explorer(self, self.history.currentData()).exec()

    def load_files(self):
        self.files.clear()
        folder = self.history.currentData()
        self.explore.setVisible(bool(folder and (folder / "events.json").is_file()))
        self.files.setVisible(bool(folder))
        if not folder:
            return
        self.files.addItem("Console or imported report", "output.txt")
        for path in sorted(folder.rglob("*")):
            if (
                path.suffix.lower()
                not in {".log", ".txt", ".csv", ".json", ".jsonl", ".tsv"}
                or path.name == "output.txt"
            ):
                continue
            if path.is_file() and path.resolve().is_relative_to(folder.resolve()):
                rel = str(path.relative_to(folder))
                self.files.addItem(rel, rel)

    def preview(self):
        p = self.history.currentData()
        if not p:
            return
        try:
            report = p / (self.files.currentData() or "output.txt")
            if not report.resolve().is_relative_to(p.resolve()) or not report.is_file():
                self.view.setPlainText("Report unavailable.")
                return
            with report.open("rb") as f:
                size = f.seek(0, 2)
                f.seek(max(0, size - 96000))
                content = f.read().decode(errors="replace")
            self.view.setPlainText(
                ("Showing last 96 KB\n" if size > 96000 else "") + content
            )
            bar = self.view.verticalScrollBar()
            bar.setValue(bar.maximum())
        except OSError as e:
            self.view.setPlainText(str(e))

    def save(self, status):
        self.meta["status"] = status
        tmp = self.dest / "run.tmp"
        tmp.write_text(json.dumps(self.meta, indent=2))
        tmp.replace(self.dest / "run.json")
        self.refresh()

    def run(self):
        title, tool, args, _, _ = self.item
        exe = shutil.which(tool, path=PATH) if tool else None
        if tool and not exe:
            self.choose()
            return
        args = args.copy()
        if tool == "tshark" and self.interface.currentData():
            args[:0] = ["-i", self.interface.currentData()]
        if not tool or "INPUT" in args:
            path = (
                QFileDialog.getExistingDirectory(self, "Select collection")
                if tool and tool.startswith("mvt")
                else QFileDialog.getOpenFileName(
                    self,
                    "Select capture" if tool else "Select report",
                    "",
                    "Captures (*.pcap *.pcapng *.cap)"
                    if tool
                    else "Reports (*.txt *.json *.jsonl *.csv *.log *.ndjson)",
                )[0]
            )
            if not path or not (
                Path(path).is_file()
                or (tool and tool.startswith("mvt") and Path(path).is_dir())
            ):
                return
            if tool == "mvt-ios" and not all(
                (Path(path) / f).is_file() for f in ["Manifest.db", "Info.plist"]
            ):
                self.state.setText(
                    "Select the decrypted backup directory with Manifest.db and Info.plist."
                )
                return
            if tool == "mvt-android" and not any(Path(path).iterdir()):
                self.state.setText(
                    "Choose an extracted AndroidQF collection. This directory is empty."
                )
                return
            if tool:
                args[args.index("INPUT")] = path
        now = datetime.now().astimezone()
        self.dest = HOME / (
            now.strftime("%Y%m%d-%H%M%S-%f") + "-" + uuid.uuid4().hex[:6]
        )
        self.meta = dict(
            time=now.isoformat(timespec="seconds"),
            check=title,
            command=[exe, *args] if tool else [],
            source=None if tool else path,
        )
        self.cancelled = False
        try:
            self.dest.mkdir(mode=0o700)
            if tool == "snort":
                ix = args.index("-R") + 1
                (self.dest / "community.rules").symlink_to(Path(args[ix]).resolve())
                args[ix] = "community.rules"
                if "\n" in path or "\r" in path:
                    raise ValueError("Use a capture filename without line breaks.")
                (self.dest / "capture.txt").write_text(path + "\n")
                args[args.index(path)] = "capture.txt"
                self.meta["command"] = [exe, *args]
                self.meta["source"] = path
            output = self.dest / "output.txt"
            if not tool:
                shutil.copyfile(path, output)
                self.save("Imported")
                return
            output.write_text("")
            self.save("Started • completion unconfirmed")
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "Storage error", str(e))
            return
        p = self.proc = QProcess(self)
        p.setWorkingDirectory(str(self.dest))
        p.setStandardInputFile(QProcess.nullDevice())
        p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PATH", PATH)
        if tool.startswith("mvt-"):
            env.insert(
                "MVT_CONFIG_FOLDER", str(TOOLS / "Library/Application Support/mvt")
            )
            env.insert(
                "MVT_DATA_FOLDER", str(TOOLS / "Library/Application Support/mvt")
            )
            env.insert("MVT_NETWORK_ACCESS_ALLOWED", "false")
        if tool == "isdi":
            self.token = secrets.token_urlsafe(32)
            env.insert("XDG_CACHE_HOME", str(TOOLS / "cache"))
            env.insert("ISDI_ACCESS_TOKEN", self.token)
            env.insert("PYTHONUNBUFFERED", "1")
            self.banner = b""
            output.write_text(
                "Starting ISDi locally. Server output is private and is not stored."
            )
            p.readyReadStandardOutput.connect(self.server_output)
        else:
            p.setStandardOutputFile(str(output))
        p.setProcessEnvironment(env)
        self.timer.start(1200)
        p.finished.connect(
            lambda code, status: self.done(
                "Completed"
                if code == 0 and status == QProcess.NormalExit
                else f"Failed ({code})"
            )
        )
        p.errorOccurred.connect(
            lambda err: (
                self.done("Launch failed") if err == QProcess.FailedToStart else None
            )
        )
        for w in (
            self.list,
            self.start,
            self.history,
            self.interface,
            self.manage,
            self.weekly,
        ):
            w.setEnabled(False)
        self.stop.setEnabled(True)
        self.web.setEnabled(False)
        self.state.setText("Running…")
        p.start(exe, args)

    def server_output(self):
        self.banner = (self.banner + bytes(self.sender().readAllStandardOutput()))[
            -8192:
        ]
        if (
            b"Running on http://127.0.0.1:6200" in self.banner
            and not self.web.isEnabled()
        ):
            self.web.setEnabled(True)
            self.state.setText("Local server ready. Open scanner to continue.")
            (self.dest / "output.txt").write_text(
                "ISDi server started. Import the exported report separately."
            )

    def cancel(self):
        self.cancelled = True
        p = self.proc
        p.terminate()
        QTimer.singleShot(2500, lambda: p.kill() if self.proc is p else None)

    def done(self, status):
        self.timer.stop()
        if self.item[1] == "snort":
            (self.dest / "community.rules").unlink(missing_ok=True)
        if self.item[1] == "isdi":
            if not self.web.isEnabled():
                (self.dest / "output.txt").write_text(
                    "ISDi did not start. Check that port 6200 is available and review setup."
                )
            self.token = ""
            self.banner = b""
        self.proc.deleteLater()
        self.proc = None
        for w in (
            self.list,
            self.start,
            self.history,
            self.interface,
            self.manage,
            self.weekly,
        ):
            w.setEnabled(True)
        self.stop.setEnabled(False)
        self.web.setEnabled(False)
        status = "Stopped" if self.cancelled else status
        if status == "Completed" and self.item[1] in ("mvt-ios", "mvt-android"):
            log = self.dest / "results/command.log"
            if not log.is_file() or "unique indicators" not in log.read_text(
                errors="replace"
            ):
                status = "Review • indicator loading unconfirmed"
        self.state.setText(status)
        try:
            self.save(status)
        except OSError as e:
            QMessageBox.warning(self, "Cannot save status", str(e))

    def closeEvent(self, event):
        if self.updater:
            event.ignore()
            QMessageBox.information(
                self, "Scanner setup", "Please wait for the update to finish."
            )
            return
        if self.proc:
            event.ignore()
            QMessageBox.information(
                self, "Active check", "Stop the current run before closing."
            )


if __name__ == "__main__":
    os.umask(0o077)
    os.environ["PATH"] = PATH
    if sys.argv[1:2] == ["--refresh"]:
        updates.refresh("--system" in sys.argv)
        sys.exit(0)
    app = QApplication(sys.argv)
    app.setApplicationName("TC2")
    from PySide6.QtGui import QIcon

    app.setApplicationVersion("0.3.0")
    if not FROZEN:
        app.setWindowIcon(
            QIcon(str(SOURCE / "TC2.icns" if BUNDLED else ROOT / "macos/TC2.png"))
        )
    home = Home()
    home.show()
    sys.exit(app.exec())
