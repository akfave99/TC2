from pathlib import Path
import shutil, uuid
from datetime import datetime
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QListWidget,
    QVBoxLayout,
    QHBoxLayout,
    QPushButton,
    QPlainTextEdit,
    QFileDialog,
    QMessageBox,
    QInputDialog,
    QLineEdit,
)
from forensic_jobs import Job
from evidence import save, now

TASKS = {
    "history": (
        "Past app connections",
        "many",
        "On iPhone open Settings → Privacy & Security → App Privacy Report. If already enabled, use Share and save the report privately to this Mac. Turning it on now cannot recover earlier days.",
        "Add the exported .ndjson file. You can also add a previous MVT results folder, saved Zeek logs or TC2 events.json. Avoid overlapping exports. No live recording starts.",
        "Select Start, then Explore timeline. Filter by app ID, domain or date. Select a row to see its source, date range and limits.",
    ),
    "create": (
        "Create encrypted backup",
        "",
        "Connect one unlocked iPhone by USB. Approve Trust on the phone only if this Mac is yours.",
        "In Finder, select the phone → General → Encrypt local backup. Keep the password private. Wait for any Finder backup to finish.",
        "Choose an empty destination with enough free space. TC2 checks encryption before creating a separate backup. Keep the cable connected.",
    ),
    "decrypt": (
        "Decrypt and analyze",
        "folder",
        "Choose the encrypted backup folder containing Manifest.plist and Manifest.db. Finder → Manage Backups → Show in Finder can locate it.",
        "Select a private destination with room for a decrypted copy. Use an encrypted drive. Enter your backup password only in TC2’s masked prompt.",
        "TC2 runs MVT on the working copy. Open results/timeline.csv and alerts.json if present. A partial backup can omit evidence. The decrypted copy stays on disk.",
    ),
    "backup": (
        "Analyze backup",
        "folder",
        "Choose a decrypted Finder backup containing Manifest.db and Info.plist. For encrypted data use Decrypt and analyze.",
        "Run the local MVT check. TC2 records input hashes and does not request a phone connection.",
        "Review available call, message-link, browser and profile records under results. Missing rows do not prove an activity never happened.",
    ),
    "records": (
        "Communications history",
        "folder",
        "Choose a previous MVT iOS results folder. For an encrypted backup run Decrypt and analyze first. No phone connection is required.",
        "Index available call, SMS/iMessage and Safari history JSON. Reports can include sensitive handles, times and link domains. TC2 does not reconstruct missing or deleted messages.",
        "Choose Back to results → Explore timeline. A link in a message does not show that anyone opened it. Compare with visits and saved network evidence.",
    ),
    "traffic": (
        "Analyze a capture",
        "capture",
        "Select a PCAP or PCAPNG that you have permission to inspect. Keep the original.",
        "TC2 runs TShark, Suricata, Zeek and Snort against that file. Missing engines are reported individually.",
        "Compare explanation.txt, timeline.txt and domains.json with the raw logs. A lookup does not identify a person.",
    ),
    "profiles": (
        "List iPhone profiles",
        "",
        "Connect one trusted, unlocked iPhone by USB. Nothing will be installed or removed.",
        "Read the available profile list. Compare it with Settings → General → VPN & Device Management.",
        "Review unexpected organizations with the device administrator. For certificate details use Inspect file with an exported profile or certificate.",
    ),
    "profile": (
        "Inspect file • certificates",
        "profile",
        "Select a public certificate (.cer, .crt, .pem, .der) or a .mobileconfig file. Do not choose a private key.",
        "Review payload types, issuers, fingerprints and dates. Signed profiles are decoded locally. Embedded public certificates are inspected when available.",
        "Check Settings → General → About → Certificate Trust Settings on the phone. Exported metadata cannot confirm current trust. Do not remove profiles based solely on this report.",
    ),
    "sys": (
        "Analyze sysdiagnose",
        "sys",
        "Use an existing iOS sysdiagnose archive. On iPhone check Settings → Privacy & Security → Analytics & Improvements → Analytics Data.",
        "Share the sysdiagnose .tar.gz privately to this Mac and choose it here. Diagnostics can contain account and network details.",
        "Review MVT results and command.log for time coverage, unsupported formats and module errors.",
    ),
    "fs": (
        "Analyze filesystem",
        "folder",
        "Use an existing lawfully acquired iOS filesystem extraction. This check does not unlock or extract the device.",
        "Choose the extracted root containing private/var. TC2 hashes regular files and runs MVT check-fs. Large images can take time.",
        "Check command.log and any alerts against the original extraction. Keep the original read-only.",
    ),
    "update": (
        "Refresh indicators",
        "",
        "Connect to the internet. Only public indicator files are requested from MVT feed providers.",
        "Start the update and wait for file validation. Existing indicators stay available if retrieval fails.",
        "Select Recheck MVT results after a successful refresh. feeds.jsonl records the downloaded file hashes.",
    ),
    "recheck": (
        "Recheck MVT results",
        "folder",
        "Refresh indicators first. Choose a prior iOS results folder containing MVT module JSON files.",
        "TC2 copies the JSON files and checks the copies against local indicators. The original results are preserved.",
        "Read recheck.txt. New matches may reflect updated intelligence rather than new device activity.",
    ),
    "timeline": (
        "Timeline & explanations",
        "many",
        "Add reports from one or more runs. Use Add files repeatedly across folders. Include MVT timeline.csv, TC2 events.json, Zeek logs, Suricata eve.json or Snort alerts.",
        "For app attribution you can also add an exported iPhone App Privacy Report (.ndjson). Select one representation per event source to limit duplicates.",
        "Open timeline.txt for UTC order and source references. Review explanation.txt and domains.json. Time proximity is a lead, not proof of causation.",
    ),
    "domain": (
        "Look up domain",
        "domain",
        "Enter a hostname observed in a report, without account details. No DNS or reputation request is sent.",
        "TC2 compares exact domain terms against local STIX files. Update indicators first for current coverage.",
        "Open domains.json for the pattern, feed and references. A match may be stale, shared or only part of a more complex rule.",
    ),
    "preserve": (
        "Preserve evidence",
        "either",
        "Select a file or folder that is no longer changing. Prefer a read-only original.",
        "Choose another private destination with enough free space. Each regular file is copied and independently hashed with SHA-256. Symlinks are excluded.",
        "Keep originals.jsonl with the copy. It documents paths, times and digests. This is a logical copy and does not preserve all filesystem metadata.",
    ),
}
FILTERS = {
    "capture": "Captures (*.pcap *.pcapng *.cap)",
    "sys": "Diagnostics (*.tar.gz *.tgz)",
    "profile": "Profiles and certificates (*.mobileconfig *.cer *.crt *.pem *.der)",
    "many": "Reports (*.json *.jsonl *.ndjson *.log *.tsv *.csv *.txt)",
}


def network_reports(folder):
    from evidence import NETWORK

    return [
        p
        for p in sorted(folder.glob("*.json"))
        if p.name in NETWORK and not p.is_symlink()
    ]


class Guide(QDialog):
    def __init__(self, parent, home, tools, search, action="history"):
        super().__init__(parent)
        self.home, self.tools, self.search = home, tools, search
        self.job = None
        self.dest = None
        self.setWindowTitle("TC2 • Guided forensics")
        self.resize(1000, 735)
        frame = QHBoxLayout(self)
        self.menu = QListWidget()
        self.menu.setFixedWidth(248)
        self.menu.addItems([x[0] for x in TASKS.values()])
        frame.addWidget(self.menu)
        right = QVBoxLayout()
        frame.addLayout(right, 1)

        def label():
            x = QLabel()
            x.setTextFormat(Qt.PlainText)
            x.setWordWrap(True)
            right.addWidget(x)
            return x

        def button(layout, title, fn):
            b = QPushButton(title)
            b.clicked.connect(fn)
            layout.addWidget(b)
            return b

        self.title = label()
        self.title.setStyleSheet("font-size:23px;font-weight:700;color:#08695f")
        self.steps = [label() for i in range(3)]
        self.space = label()
        self.space.setStyleSheet("font-size:12px;color:#465a69")
        row = QHBoxLayout()
        right.addLayout(row)
        self.pick = button(row, "Choose input", self.select)
        self.folder = button(row, "Choose folder", lambda: self.select(folder=True))
        self.previous = button(row, "Use selected run", self.previous_run)
        self.clear = button(row, "Clear", self.reset)
        self.path = label()
        self.path.setMaximumHeight(65)
        self.host = QLineEdit()
        self.host.setPlaceholderText("example.org")
        right.addWidget(self.host)
        row = QHBoxLayout()
        right.addLayout(row)
        self.target = button(row, "Choose destination", self.destination)
        self.start = button(row, "Start", self.launch)
        self.start.setObjectName("primary")
        self.stop = button(row, "Stop", self.cancel)
        self.stop.setEnabled(False)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        right.addWidget(self.log, 1)
        self.state = label()
        bottom = QHBoxLayout()
        right.addLayout(bottom)
        self.explore = button(bottom, "Explore timeline", self.explore_events)
        self.showfiles = button(bottom, "Show run folder", self.reveal)
        self.back = button(bottom, "Back to results", self.reject)
        self.menu.currentRowChanged.connect(self.choose)
        self.menu.setCurrentRow(list(TASKS).index(action))

    def choose(self):
        self.key = list(TASKS)[self.menu.currentRow()]
        title, self.mode, *steps = TASKS[self.key]
        self.title.setText(title)
        for i, (widget, step) in enumerate(zip(self.steps, steps), 1):
            widget.setText(f"{i}.  {step}")
        self.pick.setVisible(self.mode in FILTERS or self.mode == "either")
        self.pick.setText("Add files" if self.mode == "many" else "Choose file")
        self.folder.setVisible(
            self.mode in ("folder", "either") or self.key == "history"
        )
        self.folder.setText(
            "Add MVT folder" if self.key == "history" else "Choose folder"
        )
        self.previous.setVisible(
            self.key in ["recheck", "timeline", "records", "history"]
        )
        self.host.setVisible(self.mode == "domain")
        self.clear.setVisible(bool(self.mode))
        self.target.setVisible(self.key in ["decrypt", "preserve", "create"])
        self.start.setText("Start")
        self.reset()

    def reset(self):
        self.inputs = []
        self.external = None
        self.dest = None
        self.log.setPlainText(
            {
                "history": "Start with the record that matches your question.\n\nApp Privacy Report • app and domain, first and last contact, and reported hits for up to seven days.\n\nEarlier dates • try archived reports and backups. WebKit and Safari may retain domain traces. Process usage counters cannot identify a destination.\n\nSaved captures • choose Analyze a capture. A packet alone rarely identifies an app. No historical feed can be created retroactively.",
                "records": "What the records can show\n\nCalls • a call-history entry and recorded duration, not audio or proof of who spoke.\n\nMessages • available records, direction flags and links, not proof of delivery or a complete transcript.\n\nSafari • a recorded visit may reflect a redirect. Verify the time and URL in the original file.",
                "timeline": "How to compare sources\n\nStart with a known date and select the relevant reports. Search for the same domain or time on either side of an event. Look for benign explanations such as automatic link previews, redirects or background refresh.\n\nA new monitoring session cannot recreate old network packets.",
                "traffic": "Historical evidence only • TC2 reads an existing capture. Encryption can hide message contents, names and recipients. An IP address may serve many unrelated apps.",
                "create": "Already have a backup? Preserve it before creating another. Choose Preserve evidence to make a verified copy. A new backup shows only data that remains available now.",
                "backup": "Review the original time range, not just the scan date. Use Communications history on the resulting folder to examine call, message and web records.",
            }.get(
                self.key,
                "Choose the source described above, then select Start. Reports remain on this Mac.",
            )
        )
        self.host.clear()
        self.showfiles.setEnabled(False)
        self.explore.setEnabled(False)
        self.state.setText(
            "Local reports are unencrypted. Use only devices and sources you are authorized to examine."
        )
        self.describe()

    def describe(self):
        self.path.setText(
            (
                "Inputs • " + str(len(self.inputs)) + "   " + self.inputs[-1].name
                if self.inputs
                else ""
            )
            + ("   → " + str(self.external) if self.external else "")
        )
        self.space.setText(
            f"Free at destination • {shutil.disk_usage(self.external or self.home).free / 2**30:.1f} GiB. Keep space for reports on this Mac."
        )
        if self.inputs:
            self.log.setPlainText("\n".join(map(str, self.inputs)))

    def select(self, checked=False, folder=False):
        if folder:
            items = [
                QFileDialog.getExistingDirectory(
                    self,
                    "Select evidence folder",
                    str(self.home if self.key == "recheck" else Path.home()),
                )
            ]
        elif self.mode == "many":
            items = QFileDialog.getOpenFileNames(
                self, "Select reports", str(self.home), FILTERS["many"]
            )[0]
        else:
            items = [
                QFileDialog.getOpenFileName(
                    self, "Choose evidence", "", FILTERS.get(self.mode, "All files (*)")
                )[0]
            ]
        chosen = [Path(x).resolve() for x in items if x]
        if folder and chosen and self.key == "history":
            chosen = network_reports(chosen[0])
            if not chosen:
                self.state.setText(
                    "No supported reports. Choose a results folder containing datausage.json, netusage.json, WebKit or Safari records."
                )
                return
        if chosen:
            self.inputs = (
                list(dict.fromkeys(self.inputs + chosen))
                if self.mode == "many"
                else chosen
            )
            self.describe()

    def previous_run(self):
        p = self.parent().history.currentData()
        if not p:
            return
        if self.key == "history":
            items = network_reports(p / "results") or (
                [p / "events.json"] if (p / "events.json").exists() else []
            )
        elif self.key in ("recheck", "records"):
            items = [p / "results"]
        else:
            items = (
                [p / "events.json"]
                if (p / "events.json").exists()
                else [
                    q
                    for q in p.rglob("*")
                    if q.name
                    in (
                        "timeline.csv",
                        "alerts_timeline.csv",
                        "eve.json",
                        "dns.log",
                        "conn.log",
                        "alert_fast.txt",
                        "snort.log",
                    )
                ]
            )
        if not items or not all(x.exists() for x in items):
            self.state.setText(
                "The selected run has no matching report. Choose one manually."
            )
            return
        self.inputs = (
            list(dict.fromkeys(self.inputs + items)) if self.mode == "many" else items
        )
        self.describe()

    def destination(self):
        d = QFileDialog.getExistingDirectory(self, "Choose private destination")
        if d:
            self.external = Path(d)
            self.describe()

    def launch(self):
        if self.job:
            return
        if self.mode == "domain" and not self.host.text().strip():
            self.state.setText("Enter a domain first.")
            return
        if self.mode not in ("", "domain") and not self.inputs:
            self.state.setText("Choose an input first.")
            return
        if self.key in ["decrypt", "preserve", "create"] and not self.external:
            self.state.setText("Choose a private destination first.")
            return
        if (
            self.key in ("backup", "decrypt")
            and not (self.inputs[0] / "Manifest.db").is_file()
        ):
            self.state.setText("Select the directory containing Manifest.db.")
            return
        if self.key == "fs" and not (self.inputs[0] / "private/var").is_dir():
            self.state.setText("Choose the extraction root containing private/var.")
            return
        if self.key in ("create", "profiles", "decrypt"):
            if (
                QMessageBox.question(
                    self,
                    "Confirm authorized examination",
                    TASKS[self.key][0]
                    + "? Sensitive records can remain on this Mac or your chosen drive. Continue only with permission.",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                != QMessageBox.Yes
            ):
                return
        secret = None
        if self.key == "decrypt":
            secret, ok = QInputDialog.getText(
                self,
                "Encrypted backup",
                "Local backup password (not your Apple account password)",
                QLineEdit.Password,
            )
            if not ok or not secret:
                return
        self.dest = self.home / (
            datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + uuid.uuid4().hex[:6]
        )
        self.dest.mkdir(mode=0o700)
        self.meta = dict(
            time=now(),
            check=self.title.text(),
            status="Started • completion unconfirmed",
            sources=list(map(str, self.inputs)),
        )
        save(self.dest / "run.json", self.meta)
        self.job = Job(
            self.key,
            self.inputs,
            self.dest,
            self.tools,
            self.search,
            self.external,
            secret,
            self.host.text().strip(),
        )
        self.log.clear()
        self.state.setText("Running…")
        self.job.notice.connect(self.log.appendPlainText)
        self.job.finished.connect(self.job_finished)
        self.busy(True)
        self.job.start()

    def busy(self, value):
        for w in (
            self.menu,
            self.start,
            self.pick,
            self.folder,
            self.previous,
            self.target,
            self.clear,
            self.host,
            self.back,
        ):
            w.setEnabled(not value)
        self.stop.setEnabled(value)
        self.showfiles.setEnabled(True)

    def cancel(self):
        if self.job:
            self.job.cancel.set()
            self.state.setText("Stopping…")

    def job_finished(self):
        self.meta.update(status=self.job.status, finished=now())
        save(self.dest / "run.json", self.meta)
        self.state.setText(self.job.status + " • Back to results opens your reports.")
        self.job.deleteLater()
        self.job = None
        self.busy(False)
        self.explore.setEnabled((self.dest / "events.json").exists())
        self.parent().refresh()

    def explore_events(self):
        from review import Explorer

        Explorer(self, self.dest).exec()

    def reveal(self):
        if self.dest:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.dest)))

    def reject(self):
        if not self.job:
            super().reject()

    def closeEvent(self, e):
        if self.job:
            e.ignore()
        else:
            super().closeEvent(e)
