"""Independent per-user scanner installs. Never write into a signed bundle."""

import datetime, fcntl, hashlib, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, urllib.parse, uuid, zipfile
from pathlib import Path

BASE = Path.home() / "Library/Application Support/TC2"
LIVE = BASE / "Scanners"
ENGINE = Path("/opt/homebrew/bin/brew")
UV = (
    Path(sys._MEIPASS) / "uv"
    if getattr(sys, "frozen", False)
    else Path("/opt/homebrew/bin/uv")
)
FLAGS = BASE / "automatic.json"
STATUS = BASE / "maintenance.log"
DAY = 86400


def execute(*args, cwd=None, **env):
    merged = dict(os.environ, **env)
    for k in list(merged):
        if k.startswith(("DYLD_", "PYTHON", "_PYI_")):
            merged.pop(k)
    subprocess.run(
        list(map(str, args)),
        check=True,
        cwd=cwd,
        env=merged,
        timeout=1200,
        stdin=subprocess.DEVNULL,
    )


def fetch(url, dest):
    execute(
        "/usr/bin/curl",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "240",
        "--retry",
        "2",
        "-fsSL",
        url,
        "-o",
        dest,
    )
    return hashlib.sha256(dest.read_bytes()).hexdigest()


def verified_download(url, dest, digest):
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Invalid digest")
    cache = BASE / "Downloads"
    cache.mkdir(mode=0o700, exist_ok=True)
    source = cache / dest.name
    if source.is_file() and not source.is_symlink():
        shutil.copyfile(source, dest)
        if hashlib.sha256(dest.read_bytes()).hexdigest() == digest:
            print("Verified cached", dest.name, flush=True)
            return
    if fetch(url, dest) != digest:
        raise ValueError("Checksum mismatch: " + dest.name)
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as f:
        with dest.open("rb") as downloaded:
            shutil.copyfileobj(downloaded, f)
    Path(f.name).replace(source)


def archive(name, host, tmp):
    meta = tmp / (name + ".json")
    fetch("https://formulae.brew.sh/api/cask/" + name + ".json", meta)
    info = json.loads(meta.read_text())
    url = info["url"]
    if not url.startswith(host):
        raise ValueError("Unexpected vendor URL for " + name)
    package = tmp / (name + ".download")
    verified_download(url, package, info["sha256"])
    return package


def rules(tmp, out):
    out.mkdir()
    et = tmp / "et.tgz"
    sn = tmp / "snort.tgz"
    fetch(
        "https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz",
        et,
    )
    fetch("https://www.snort.org/downloads/community/snort3-community-rules.tar.gz", sn)
    with tarfile.open(et) as bundle, (out / "et-open.rules").open("wb") as dest:
        for name in sorted(bundle.getnames()):
            if not re.fullmatch(r"rules/[\w.-]+\.rules", name) or Path(name).name in {
                "botcc.portgrouped.rules",
                "emerging-deleted.rules",
                "emerging-retired.rules",
            }:
                continue
            if bundle.getmember(name).isfile():
                shutil.copyfileobj(bundle.extractfile(name), dest)
                dest.write(b"\n")
    sub = out / "snort3-community-rules"
    sub.mkdir()
    with tarfile.open(sn) as bundle:
        for item in bundle:
            if item.isfile() and Path(item.name).name in {
                "snort3-community.rules",
                "LICENSE",
                "VRT-License.txt",
                "AUTHORS",
            }:
                (sub / Path(item.name).name).write_bytes(
                    bundle.extractfile(item).read()
                )
    for file in [out / "et-open.rules", sub / "snort3-community.rules"]:
        if not any(
            line.startswith(b"alert ") for line in file.read_bytes().splitlines()
        ):
            raise ValueError("Invalid rule data")
    if shutil.which("suricata"):
        execute("suricata", "-T", "-S", out / "et-open.rules", "-l", tmp)
    if shutil.which("snort"):
        execute(
            "snort",
            "-T",
            "-c",
            "/opt/homebrew/etc/snort/snort.lua",
            "-R",
            "snort3-community.rules",
            "-l",
            tmp,
            cwd=sub,
        )


def phones(root, tmp):
    for name in ("mvt", "isdi-scanner"):
        target = root / name
        execute(UV, "venv", "--no-project", "--python", "3.12", target)
        execute(
            UV,
            "pip",
            "install",
            "--python",
            target / "bin/python",
            "--index-url",
            "https://pypi.org/simple",
            name,
        )
        execute(UV, "pip", "check", "--python", target / "bin/python")
    folder = root / "Library/Application Support/mvt"
    execute(
        root / "mvt/bin/mvt-ios",
        "--disable-update-check",
        "download-iocs",
        MVT_CONFIG_FOLDER=str(folder),
        MVT_DATA_FOLDER=str(folder),
    )
    files = list((folder / "indicators").glob("*.stix2"))
    if not files:
        raise ValueError("Missing MVT indicators")
    for f in files:
        json.loads(f.read_text())
    previous = LIVE / "Library/Application Support/mvt/indicators"
    if len(files) < len(list(previous.glob("*.stix2"))):
        raise ValueError("Incomplete indicator refresh")
    config = next(
        (root / "isdi-scanner/lib").glob("python*/site-packages/isdi/config.py")
    )
    digest = re.search(
        r'APP_INFO_DB_SHA256 = "([a-f0-9]{64})"', config.read_text()
    ).group(1)
    db = root / "cache/isdi/app-info.db"
    db.parent.mkdir(parents=True)
    verified_download(
        "https://github.com/stopipv/isdi/releases/download/app-info/app-info.db",
        db,
        digest,
    )
    with zipfile.ZipFile(
        archive(
            "android-platform-tools", "https://dl.google.com/android/repository/", tmp
        )
    ) as z:
        adb = root / "platform-tools/adb"
        adb.parent.mkdir()
        adb.write_bytes(z.read("platform-tools/adb"))
        adb.chmod(0o700)
        execute(adb, "version")
    execute(root / "isdi-scanner/bin/isdi", "--version")


def refresh(system=False):
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (BASE / "maintenance.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.environ["PATH"] = (
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        )
        if system and ENGINE.exists():
            for name in ["suricata", "zeek", "snort"]:
                execute(
                    ENGINE,
                    "upgrade" if shutil.which(name) else "install",
                    name,
                    HOMEBREW_NO_INSTALL_CLEANUP="1",
                )
        root = BASE / ("tools-" + uuid.uuid4().hex)
        root.mkdir(mode=0o700)
        try:
            with tempfile.TemporaryDirectory() as t:
                tmp = Path(t)
                print("Updating capture rules", flush=True)
                rules(tmp, root / "rules")
                print("Installing verified osquery package", flush=True)
                pkg = archive(
                    "osquery", "https://github.com/osquery/osquery/releases/", tmp
                )
                execute("/usr/sbin/pkgutil", "--expand-full", pkg, tmp / "osquery")
                (root / "bin").mkdir()
                shutil.move(
                    next((tmp / "osquery").rglob("osquery.app")), root / "osquery.app"
                )
                (root / "bin/osqueryi").symlink_to(
                    "../osquery.app/Contents/MacOS/osqueryd"
                )
                execute(root / "bin/osqueryi", "--version")
                print("Updating mobile tools and indicators", flush=True)
                phones(root, tmp)
            (root / "updated").write_text(
                datetime.datetime.now().astimezone().isoformat()
            )
            link = BASE / ("pending-" + root.name)
            link.symlink_to(root.name)
            link.replace(LIVE)
        except Exception:
            shutil.rmtree(root, ignore_errors=True)
            raise
        print("Scanner update complete", flush=True)
        if not ENGINE.exists():
            print("Homebrew is absent. Install network engines separately.")
        if not Path("/Applications/Wireshark.app").exists():
            print("Install Wireshark separately for live capture.")
        previous = sorted(
            (
                p
                for p in BASE.glob("tools-*")
                if re.fullmatch("tools-[a-f0-9]{32}", p.name)
                and (p / "updated").exists()
            ),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for p in previous[2:]:
            if p != root:
                shutil.rmtree(p, ignore_errors=True)


def due():
    return FLAGS.exists() and (
        not (LIVE / "updated").exists()
        or time.time() - (LIVE / "updated").stat().st_mtime > 7 * DAY
    )


if __name__ == "__main__":
    os.umask(0o077)
    refresh("--system" in sys.argv)
