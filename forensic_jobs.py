import json, os, plistlib, re, shutil, subprocess, tempfile, time, uuid, threading, signal
from pathlib import Path
from PySide6.QtCore import QThread, Signal
from evidence import now, save, inventory, hash_file, analyze


class Cancelled(Exception):
    pass


class Job(QThread):
    notice = Signal(str)

    def __init__(
        self, action, inputs, dest, tools, search, external=None, secret=None, host=""
    ):
        super().__init__()
        (
            self.action,
            self.inputs,
            self.dest,
            self.tools,
            self.external,
            self.secret,
            self.host,
        ) = action, inputs, dest, tools, external, secret, host
        self.cancel = threading.Event()
        self.commands = []
        self.messages = []
        self.partial = False
        self.status = "Running"
        self.env = dict(
            os.environ,
            PATH=search,
            MVT_CONFIG_FOLDER=str(tools / "Library/Application Support/mvt"),
            MVT_DATA_FOLDER=str(tools / "Library/Application Support/mvt"),
            MVT_NETWORK_ACCESS_ALLOWED="false",
        )
        for key in list(self.env):
            if key.startswith(("DYLD_", "PYTHON", "_PYI_", "MVT_IOS_BACKUP_PASSWORD")):
                self.env.pop(key)
        self.feeds = tools / "Library/Application Support/mvt/indicators"

    def say(self, msg):
        self.messages.append(msg)
        self.notice.emit(msg)
        (self.dest / "output.txt").write_text("\n\n".join(self.messages))

    def check(self):
        if self.cancel.is_set():
            raise Cancelled

    def command(
        self,
        name,
        args,
        output=None,
        timeout=None,
        password=False,
        cwd=None,
        quiet=False,
    ):
        self.check()
        exe = shutil.which(name, path=self.env["PATH"])
        if not exe:
            raise RuntimeError(
                f"{name} missing. Use Install / update scanners or the setup guide."
            )
        cmd = [exe, *map(str, args)]
        record = dict(
            tool=name,
            started=now(),
            args=cmd[1:] if name != "pymobiledevice3" else cmd[1:3],
        )
        self.commands.append(record)
        log = self.dest / "activity.log"
        with (
            log.open("ab") as err,
            (
                output.open("wb")
                if output
                else open(os.devnull, "wb")
                if quiet
                else log.open("ab")
            ) as out,
        ):
            p = subprocess.Popen(
                cmd,
                cwd=cwd or self.dest,
                env=self.env,
                stdin=subprocess.PIPE if password else subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                start_new_session=True,
            )
            start = time.monotonic()
            try:
                if password:
                    p.stdin.write(self.secret.encode())
                    p.stdin.close()
                    self.secret = None
                while p.poll() is None:
                    self.check()
                    if timeout and time.monotonic() - start > timeout:
                        raise TimeoutError("Time limit reached")
                    self.msleep(150)
            finally:
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGINT)
                    try:
                        p.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        os.killpg(p.pid, signal.SIGKILL)
                        p.wait()
                record.update(exit_code=p.returncode, finished=now())
            if p.returncode:
                raise RuntimeError(
                    f"{name} returned {p.returncode}. Review activity.log and the tool report."
                )

    def device(self):
        self.say("Checking for one USB device. Keep the phone unlocked.")
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "usb"
            self.command(
                "pymobiledevice3",
                ["--no-color", "usbmux", "list", "--usb", "--simple"],
                p,
                25,
            )
            devices = json.loads(p.read_text())
        if len(devices) != 1:
            raise ValueError(
                "Connect exactly one authorized iPhone by USB, unlock it, confirm trust and retry."
            )
        return ["--udid", devices[0]]

    def certificate(self, src, n):
        dest = self.dest / f"certificate-{n}.txt"
        fmt = "PEM" if src.read_bytes().lstrip().startswith(b"-----BEGIN") else "DER"
        self.command(
            "/usr/bin/openssl",
            [
                "x509",
                "-inform",
                fmt,
                "-in",
                src,
                "-noout",
                "-subject",
                "-issuer",
                "-serial",
                "-dates",
                "-fingerprint",
                "-sha256",
                "-text",
            ],
            dest,
        )
        self.say(
            "Certificate metadata • "
            + dest.name
            + "\n"
            + "\n".join(dest.read_text().splitlines()[:6])
            + "\nCompare this fingerprint with the issuer independently. This does not establish iOS trust or ownership."
        )

    def profile(self, p):
        if p.stat().st_size > 32 * 1024**2:
            raise ValueError("Choose a single profile or certificate under 32 MiB.")
        if p.suffix.lower() != ".mobileconfig":
            return self.certificate(p, 1)
        with tempfile.TemporaryDirectory() as t:
            try:
                obj = plistlib.loads(p.read_bytes())
            except plistlib.InvalidFileException:
                decoded = Path(t) / "decoded"
                self.command("/usr/bin/security", ["cms", "-D", "-i", p], decoded)
                obj = plistlib.loads(decoded.read_bytes())
            rows = []

            def visit(item):
                if not isinstance(item, dict):
                    return
                typ = item.get("PayloadType", "")
                rows.append(
                    {
                        k: item[k]
                        for k in [
                            "PayloadType",
                            "PayloadIdentifier",
                            "PayloadDisplayName",
                            "PayloadOrganization",
                            "PayloadRemovalDisallowed",
                        ]
                        if k in item
                    }
                )
                sub = item.get("PayloadContent")
                if isinstance(sub, list):
                    for x in sub:
                        visit(x)
                if typ in (
                    "com.apple.security.root",
                    "com.apple.security.pkcs1",
                    "com.apple.security.pem",
                ) and isinstance(sub, bytes):
                    cert = Path(t) / "cert"
                    cert.write_bytes(sub)
                    self.certificate(cert, len(rows))

            visit(obj)
            save(self.dest / "profile-summary.json", rows)
            self.say(
                "Profile payloads • "
                + ", ".join(str(x.get("PayloadType", "unknown")) for x in rows)
                + ". Check management, VPN, proxy, DNS and root certificate entries against your administrator’s records. This inspection does not verify the signer or install the profile."
            )

    def external_folder(self):
        if not self.external:
            raise ValueError("Choose a private destination.")
        d = self.external / ("TC2-" + self.action + "-" + self.dest.name)
        if any(
            d.resolve().is_relative_to(x.resolve()) for x in self.inputs if x.is_dir()
        ):
            raise ValueError("Choose a destination outside the original.")
        if d.resolve().is_relative_to(self.dest.parent.resolve()):
            raise ValueError("Keep large evidence outside the TC2 Runs folder.")
        d.mkdir(mode=0o700)
        self.say("Private destination • " + str(d))
        return d

    def traffic(self, p):
        rules = self.tools / "rules"
        snort = self.dest / "snort"
        snort.mkdir()
        (snort / "capture.txt").write_text(str(p) + "\n")
        if "\n" in str(p) or "\r" in str(p):
            raise ValueError("Use a filename without line breaks.")
        link = snort / "community.rules"
        link.symlink_to(
            (rules / "snort3-community-rules/snort3-community.rules").resolve()
        )
        fields = [
            "frame.time_epoch",
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "_ws.col.Protocol",
            "dns.qry.name",
            "tls.handshake.extensions_server_name",
            "frame.comment",
        ]
        for engine, args, file in [
            (
                "tshark",
                [
                    "-n",
                    "-r",
                    p,
                    "-T",
                    "fields",
                    *[x for k in fields for x in ["-e", k]],
                ],
                "packets.tsv",
            ),
            (
                "suricata",
                [
                    "-r",
                    p,
                    "-l",
                    ".",
                    "-S",
                    rules / "et-open.rules",
                    "--runmode",
                    "single",
                ],
                "engine.txt",
            ),
            ("zeek", ["-r", p], "engine.txt"),
            (
                "snort",
                [
                    "-c",
                    "/opt/homebrew/etc/snort/snort.lua",
                    "-R",
                    "community.rules",
                    "--pcap-file",
                    "capture.txt",
                    "-A",
                    "alert_fast",
                    "-l",
                    ".",
                ],
                "snort.log",
            ),
        ]:
            folder = self.dest / engine
            folder.mkdir(exist_ok=True)
            self.say("Reading the same capture with " + engine)
            try:
                self.command(engine, args, folder / file, cwd=folder)
            except (RuntimeError, OSError) as e:
                self.say(str(e))
                self.partial = True
        link.unlink(missing_ok=True)
        self.review(
            [
                x
                for x in self.dest.glob("*/*")
                if x.name
                in {
                    "packets.tsv",
                    "conn.log",
                    "dns.log",
                    "ssl.log",
                    "http.log",
                    "eve.json",
                    "snort.log",
                    "alert_fast.txt",
                }
            ]
        )

    def review(self, files):
        note, warn = analyze(files, self.dest, self.feeds, self.check, self.host)
        self.partial |= warn
        self.say(note)

    def mvt(self, action, src):
        flags = ["--disable-update-check", "--disable-indicator-update-check"]
        output = self.dest / "results"
        if action == "recheck":
            output.mkdir()
            for p in src.glob("*.json"):
                self.check()
                if p.is_file() and not p.is_symlink():
                    shutil.copyfile(p, output / p.name)
            if not any(output.iterdir()):
                raise ValueError("Select the folder containing MVT module JSON files.")
            self.command(
                "mvt-ios", flags + ["check-iocs", output], self.dest / "recheck.txt"
            )
            self.say(
                "Read recheck.txt for this comparison. Old JSON files were copied to results and are not new findings."
            )
            return
        if action == "decrypt":
            destination = self.external_folder()
            if not (src / "Manifest.plist").is_file():
                raise ValueError("Select the iPhone backup folder with Manifest.plist.")
            if not plistlib.loads((src / "Manifest.plist").read_bytes()).get(
                "IsEncrypted"
            ):
                raise ValueError(
                    "This backup is not marked encrypted. Use Analyze backup instead."
                )
            # Read only from a private pipe. No password in process arguments, environment or reports.
            code = "import sys; from mvt.ios.decrypt import DecryptBackup; b=DecryptBackup(sys.argv[1],sys.argv[2],max_workers=2); b.decrypt_with_password(sys.stdin.buffer.read().decode()); b.can_process() or sys.exit(1); b.process_backup()"
            self.say("Decrypting a separate working copy. Keep it private.")
            self.command(
                str(self.tools / "mvt/bin/python"),
                ["-I", "-c", code, src, destination],
                password=True,
            )
            src = destination
            if not (src / "Manifest.db").exists():
                raise ValueError("No decrypted manifest was created.")
            inventory(src, self.dest / "working-copy.jsonl", self.check)
        mode = {
            "decrypt": "check-backup",
            "backup": "check-backup",
            "fs": "check-fs",
            "sys": "check-sysdiagnose",
        }[action]
        self.say(
            "Running MVT "
            + mode
            + " with local indicators. Review command.log for unsupported artifacts and module errors."
        )
        self.command(
            "mvt-ios", flags + [mode, "--output", output, src], self.dest / "mvt.txt"
        )
        if not (output / "command.log").is_file():
            raise ValueError("No MVT command log. Check mvt.txt.")
        self.review(
            [
                p
                for p in output.iterdir()
                if p.name
                in [
                    "timeline.csv",
                    "alerts_timeline.csv",
                    "alerts.json",
                    "datausage.json",
                    "netusage.json",
                    "webkit_resource_load_statistics.json",
                    "webkit_session_resource_log.json",
                ]
            ]
        )

    def perform(self):
        a = self.action
        src = self.inputs[0] if self.inputs else None
        if a == "preserve":
            d = self.external_folder()
            self.say(
                "Copying regular files and comparing SHA-256 digests. Symlinks are skipped."
            )
            inventory(src, self.dest / "originals.jsonl", self.check, d)
            self.say(
                "Verified copies are listed in originals.jsonl. This is a logical copy, not a disk image."
            )
            return
        for p in self.inputs:
            self.say("Hashing input • " + p.name)
            inventory(p, self.dest / "inputs.jsonl", self.check)
        if a in ("fs", "sys", "recheck", "decrypt", "backup"):
            self.mvt(a, src)
        elif a == "update":
            self.say("Fetching public MVT indicators. No phone or report is submitted.")
            with tempfile.TemporaryDirectory(dir=self.feeds.parent) as tmp:
                self.env.update(MVT_NETWORK_ACCESS_ALLOWED="true", MVT_DATA_FOLDER=tmp)
                self.command("mvt-ios", ["--disable-update-check", "download-iocs"])
                fresh = list((Path(tmp) / "indicators").glob("*.stix2"))
                if not fresh or len(fresh) < len(list(self.feeds.glob("*.stix2"))):
                    raise ValueError(
                        "Incomplete feed download. Existing files retained."
                    )
                for f in fresh:
                    if not json.loads(f.read_text()).get("objects"):
                        raise ValueError("Invalid STIX feed.")
                self.feeds.mkdir(exist_ok=True)
                for f in fresh:
                    f.replace(self.feeds / f.name)
            inventory(self.feeds, self.dest / "feeds.jsonl", self.check)
            self.say(
                "Indicator files refreshed. Recheck prior MVT results to look for new matches."
            )
        elif a == "profile":
            self.profile(src)
        elif a == "profiles":
            self.command(
                "pymobiledevice3",
                ["--no-color", "profile", "list", *self.device()],
                self.dest / "profiles.json",
                90,
            )
            records = json.loads((self.dest / "profiles.json").read_text())
            self.say(
                "Review profiles.json for listed identifiers, organizations and removal restrictions. A management entry may be expected. Metadata cannot establish all trust settings. Check Settings → General → About → Certificate Trust Settings on the phone."
            )
        elif a == "create":
            usb = self.device()
            state = self.dest / "encryption.txt"
            self.command(
                "pymobiledevice3",
                ["--no-color", "backup2", "encryption", *usb],
                state,
                60,
            )
            if state.read_text().strip() != "on":
                raise ValueError(
                    "Encryption is not confirmed. In Finder select your phone → General → Encrypt local backup. Save the password privately and retry after Finder finishes."
                )
            d = self.external_folder()
            self.say(
                "Creating a fresh encrypted backup. Keep the device attached and approve any passcode request on the phone."
            )
            self.command(
                "pymobiledevice3", ["--no-color", "backup2", "backup", *usb, d]
            )
            manifest = next(d.glob("*/Manifest.plist"), None)
            if not manifest or not plistlib.loads(manifest.read_bytes()).get(
                "IsEncrypted"
            ):
                raise ValueError("Backup encryption could not be verified.")
            inventory(d, self.dest / "backup.jsonl", self.check)
            self.say(
                "Encrypted backup ready. Choose Decrypt and analyze and select "
                + str(manifest.parent)
            )
        elif a == "records":
            files = [
                p
                for p in src.glob("*.json")
                if p.name in ("calls.json", "sms.json", "safari_history.json")
                and not p.is_symlink()
            ]
            if not files:
                raise ValueError(
                    "No supported MVT communications reports. Select the results folder containing calls.json, sms.json or safari_history.json. These records may be absent from the backup."
                )
            self.review(files)
        elif a == "traffic":
            self.traffic(src)
        elif a in ("timeline", "domain", "history"):
            self.review(self.inputs)
        else:
            raise ValueError("Unknown workflow")
        for p in self.inputs:
            self.check()
            inventory(p, self.dest / "after.jsonl", self.check)
        if self.inputs:

            def index(f):
                return {
                    x["path"]: (x.get("sha256"), x.get("modified_ns"))
                    for x in map(json.loads, (self.dest / f).open())
                }

            if index("inputs.jsonl") != index("after.jsonl"):
                self.say(
                    "Warning: source files changed during analysis. Review both inventories."
                )
                self.partial = True

    def run(self):
        try:
            self.perform()
            self.check()
            self.status = "Review" if self.partial else "Completed"
        except Cancelled:
            self.status = "Stopped"
            self.say("Stopped. Treat any existing files as incomplete.")
        except Exception as e:
            self.status = "Failed"
            self.say(str(e))
        finally:
            self.secret = None
            try:
                save(self.dest / "commands.json", self.commands)
                with (self.dest / "reports.jsonl").open("w") as log:
                    for p in self.dest.rglob("*"):
                        if (
                            p.is_file()
                            and not p.is_symlink()
                            and p.name not in ("run.json", "reports.jsonl")
                        ):
                            log.write(json.dumps(hash_file(p)) + "\n")
            except Exception as e:
                self.status = "Review"
                self.notice.emit(str(e))
