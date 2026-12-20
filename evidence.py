"""Local, read-only parsers. Keep observations separate from interpretation."""

import csv, hashlib, json, re, shutil, os
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit


NETWORK = {
    "datausage.json",
    "netusage.json",
    "webkit_resource_load_statistics.json",
    "webkit_session_resource_log.json",
    "safari_history.json",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n")


def hash_file(path, check=lambda: None, copy=None):
    before = path.stat()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as src:
        while chunk := src.read(1024 * 1024):
            check()
            digest.update(chunk)
            if copy:
                copy.write(chunk)
    after = path.stat()
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise ValueError(f"File changed during reading: {path}")
    return dict(
        path=str(path),
        bytes=before.st_size,
        modified_ns=before.st_mtime_ns,
        sha256=digest.hexdigest(),
        read_utc=now(),
    )


def inventory(path, dest, check=lambda: None, copy=None):
    if path.is_dir() and (
        dest.resolve().is_relative_to(path.resolve())
        or (copy and copy.resolve().is_relative_to(path.resolve()))
    ):
        raise ValueError(
            "Choose a source outside the destination and a separate output folder."
        )

    def walk():
        if path.is_file():
            yield path
            return

        def fail(e):
            raise e

        for root, dirs, files in os.walk(path, onerror=fail):
            for name in dirs + files:
                p = Path(root) / name
                if p.is_symlink() or p.is_file():
                    yield p

    with dest.open("a") as log:
        for p in walk():
            check()
            if p.is_symlink():
                row = dict(path=str(p), skipped="symbolic link")
            elif copy:
                target = copy / (p.relative_to(path) if path.is_dir() else p.name)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as out:
                    row = hash_file(p, check, out)
                row["copy"] = str(target)
                if hash_file(target, check)["sha256"] != row["sha256"]:
                    raise ValueError("Copy digest mismatch")
            else:
                row = hash_file(p, check)
            log.write(json.dumps(row) + "\n")


def domain(raw):
    try:
        name = urlsplit(raw if "://" in raw else "//" + raw).hostname
        if not name:
            return ""
        name = name.rstrip(".").encode("idna").decode().lower()
        if len(name) <= 253 and re.fullmatch(
            r"(?:[a-z0-9-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*", name
        ):
            return name
    except (ValueError, UnicodeError):
        pass
    return ""


def indicators(folder, names, check):
    matches = {}
    sources = []
    for f in sorted(folder.glob("*.stix2")):
        check()
        data = json.loads(f.read_text())
        sources.append(hash_file(f, check))
        for obj in data.get("objects", []):
            if obj.get("revoked") or obj.get("type") != "indicator":
                continue
            pattern = obj.get("pattern", "")
            for host in re.findall(r"domain-name:value\s*=\s*'([^']+)'", pattern, re.I):
                name = domain(host)
                if name and name in names:
                    matches.setdefault(name, []).append(
                        dict(
                            feed=f.name,
                            id=obj.get("id"),
                            pattern=pattern,
                            valid_until=obj.get("valid_until"),
                            references=obj.get("external_references", []),
                        )
                    )
    return matches, sources


def utc(raw):
    try:
        if isinstance(raw, (float, int)) or re.fullmatch(r"\d{9,11}(\.\d+)?", str(raw)):
            return datetime.fromtimestamp(float(raw), timezone.utc).isoformat(
                timespec="microseconds"
            )
        d = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if d.tzinfo:
            return d.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError, OSError):
        pass
    return ""


def analyze(files, output, feeds, check, manual=""):
    events = []
    names = {}
    warnings = []
    notes = []

    def add(
        p,
        n,
        raw,
        kind,
        detail,
        hosts=(),
        app="",
        first=None,
        hits=None,
        attributes=None,
    ):
        check()
        ref = f"{p} • record {n}"
        event = dict(
            utc=utc(raw), original_time=raw, kind=kind, detail=detail, source=ref
        )
        event.update(
            app=app or "",
            first_utc=utc(first),
            first_raw=first,
            hits=hits,
            attributes=attributes or {},
        )
        event["domains"] = []
        events.append(event)
        for h in hosts:
            key = domain(str(h))
            if key:
                names.setdefault(key, ref)
                event["domains"].append(key)

    if manual:
        key = domain(manual)
        if not key:
            raise ValueError("Enter a DNS name such as example.org.")
        names[key] = "Typed by user"
    for p in files:
        check()
        try:
            with p.open(errors="replace") as f:
                if p.name == "packets.tsv":
                    for n, r in enumerate(csv.reader(f, delimiter="\t"), 1):
                        if len(r) != 10:
                            warnings.append(f"{p} line {n} missing fields")
                            continue
                        ts, num, v4, v6, d4, d6, proto, dns, sni, comment = r
                        add(
                            p,
                            n,
                            ts,
                            "packet",
                            f"Frame {num} {proto} {v4 or v6} → {d4 or d6} DNS {dns} TLS {sni} {comment}",
                            dns.split(",") + sni.split(","),
                        )
                elif p.name.endswith("timeline.csv"):
                    for n, r in enumerate(csv.DictReader(f), 2):
                        ts = r.get("UTC Timestamp", "")
                        if ts and not utc(ts):
                            ts += "Z"
                        add(
                            p,
                            n,
                            ts or r.get("Device Local Timestamp"),
                            r.get("Event", "MVT"),
                            r.get("Plugin", "") + " • " + r.get("Description", ""),
                            re.findall(
                                r"https?://[^\s]+", r.get("Description", ""), re.I
                            ),
                        )
                elif p.name in ("dns.log", "conn.log", "ssl.log", "http.log"):
                    keys = []
                    for n, line in enumerate(f, 1):
                        if line.startswith("#fields"):
                            keys = line.strip().split("\t")[1:]
                        elif not line.startswith("#"):
                            r = (
                                dict(zip(keys, line.rstrip().split("\t")))
                                if keys
                                else json.loads(line)
                            )
                            host = (
                                r.get("query")
                                or r.get("server_name")
                                or r.get("host", "")
                            )
                            add(
                                p,
                                n,
                                r.get("ts"),
                                "Zeek " + p.stem,
                                f"{r.get('id.orig_h')} → {r.get('id.resp_h')} {host}",
                                [host],
                            )
                elif p.name in (
                    "datausage.json",
                    "netusage.json",
                    "webkit_resource_load_statistics.json",
                ):

                    def ios_utc(value):
                        return (
                            value + "Z"
                            if isinstance(value, str) and value and not utc(value)
                            else value
                        )

                    for n, r in enumerate(json.load(f), 1):
                        if "registrable_domain" in r:
                            host = r.get("registrable_domain", "")
                            add(
                                p,
                                n,
                                ios_utc(r.get("last_seen_isodate")),
                                "WebKit • last seen",
                                f"Resource domain {host} • backup container {r.get('domain')} • interaction flag {r.get('had_user_interaction')}",
                                [host],
                                attributes=r,
                            )
                        else:
                            counters = " • ".join(
                                k
                                + " "
                                + str(r.get(k) if r.get(k) != None else "unavailable")
                                for k in ("wifi_in", "wifi_out", "wwan_in", "wwan_out")
                            )
                            add(
                                p,
                                n,
                                ios_utc(r.get("isodate")),
                                "Usage record",
                                f"Process {r.get('proc_name')} • byte counters • {counters}. No destination recorded.",
                                app=r.get("bundle_id") or r.get("proc_name"),
                                first=ios_utc(r.get("first_isodate")),
                                attributes=r,
                            )
                elif p.name == "webkit_session_resource_log.json":
                    for path, rows in json.load(f).items():
                        for n, r in enumerate(rows or [], 1):
                            hosts = [r.get("origin", ""), r.get("domain", "")]
                            if any(hosts):
                                add(
                                    p,
                                    f"{path} / {n}",
                                    None,
                                    "WebKit session",
                                    str(hosts),
                                    hosts,
                                )
                elif p.name in ("calls.json", "sms.json", "safari_history.json"):
                    for n, r in enumerate(json.load(f), 1):
                        ts = r.get("isodate")
                        if ts and not utc(ts):
                            ts += "Z"
                        if p.name == "calls.json":
                            add(
                                p,
                                n,
                                ts,
                                "Call record",
                                f"{r.get('provider') or 'Unknown provider'} • {r.get('number') or 'Unknown handle'} • recorded duration {r.get('duration')} s",
                            )
                        elif p.name == "sms.json":
                            links = [
                                domain(u)
                                for u in (r.get("links") or [])
                                if isinstance(u, str)
                            ]
                            add(
                                p,
                                n,
                                ts,
                                "Message record",
                                f"{r.get('service')} • {r.get('direction')} • handle {r.get('phone_number') or 'unavailable'} • domains {', '.join(links) or 'none extracted'}",
                                links,
                            )
                        else:
                            host = domain(str(r.get("url", "")))
                            add(
                                p,
                                n,
                                ts,
                                "Safari history",
                                host or "No hostname",
                                [host],
                            )
                elif p.name == "events.json":
                    for n, r in enumerate(json.load(f), 1):
                        add(
                            p,
                            n,
                            r.get("utc"),
                            r.get("kind", "event"),
                            str(r.get("detail", "")) + " • " + str(r.get("source", "")),
                            r.get("domains", []),
                            app=r.get("app"),
                            first=r.get("first_raw"),
                            hits=r.get("hits"),
                            attributes=r.get("attributes"),
                        )
                elif p.name == "alerts.json":
                    alerts = json.load(f)
                    for n, r in enumerate(
                        alerts if isinstance(alerts, list) else [alerts], 1
                    ):
                        add(p, n, None, "MVT alert", str(r)[:500])
                elif p.name in ("eve.json", "fast.log") or p.suffix in (
                    ".ndjson",
                    ".jsonl",
                ):
                    for n, line in enumerate(f, 1):
                        if p.name == "fast.log":
                            add(p, n, None, "IDS alert", line.strip())
                            continue
                        if not line.strip():
                            continue
                        r = json.loads(line)
                        if r.get("type") == "networkActivity" or (
                            "bundleID" in r and "domain" in r
                        ):
                            add(
                                p,
                                n,
                                r.get("timeStamp"),
                                "App contact",
                                f"{r.get('bundleID')} • {r.get('domain')} • {r.get('initiatedType', 'initiator unavailable')} • reported hits {r.get('hits', 'unknown')} • context {r.get('context') or 'unspecified'}",
                                [r.get("domain", "")],
                                app=r.get("bundleID"),
                                first=r.get("firstTimeStamp"),
                                hits=r.get("hits"),
                                attributes=r,
                            )
                            continue
                        if r.get("type") == "access":
                            add(
                                p,
                                n,
                                r.get("timeStamp"),
                                "Permission access",
                                f"{r.get('accessor')} • {r.get('category')} • {r.get('kind')}",
                                attributes=r,
                            )
                            continue
                        if r.get("event_type") == "stats":
                            continue
                        dns = r.get("dns") or {}
                        host = (
                            r.get("domain")
                            or dns.get("rrname")
                            or (r.get("tls") or {}).get("sni", "")
                        )
                        extra = [x.get("rrname", "") for x in dns.get("queries", [])]
                        a = r.get("alert") or {}
                        kind = (
                            "Suricata alert"
                            if a
                            else r.get("event_type")
                            or r.get("type", "App Privacy Report")
                        )
                        add(
                            p,
                            n,
                            r.get("timestamp")
                            or r.get("timeStamp")
                            or r.get("firstTimeStamp"),
                            kind,
                            f"{r.get('bundleID', '')} {host} {r.get('src_ip', '')} → {r.get('dest_ip', '')} {a.get('signature', '')} {a.get('signature_id', '')}",
                            [host, *extra],
                        )
                elif p.name in ("output.txt", "snort.log", "alert_fast.txt"):
                    for n, line in enumerate(f, 1):
                        if "[**]" in line:
                            add(p, n, None, "IDS alert", line.strip())
                else:
                    warnings.append("Unsupported report: " + str(p))
        except (ValueError, TypeError, AttributeError, csv.Error, OSError) as e:
            warnings.append(f"{p}: {e}")
    events.sort(key=lambda r: r["utc"] or "~")
    save(output / "events.json", events)
    with (output / "timeline.txt").open("w") as out:
        for e in events:
            print(
                e["utc"] or "Time unresolved",
                e["kind"],
                e["detail"],
                e["source"],
                sep=" | ",
                file=out,
            )
    hits, sources = indicators(feeds, names, check)
    save(output / "feeds.json", sources)
    save(
        output / "domains.json",
        [
            dict(domain=k, first_source=v, exact_stix_terms=hits.get(k, []))
            for k, v in sorted(names.items())
        ],
    )
    if not sources:
        warnings.append("No local STIX feeds available. Domain comparison unavailable.")
    if not events and not manual:
        warnings.append("No supported events found. Review the original reports.")
    for e in events:
        if "alert" in str(e["kind"]).lower():
            notes.append(f"{e['kind']} • {e['detail']} • {e['source']}")
    for k, records in hits.items():
        notes.append(
            f"Domain term {k} appears in {records[0]['feed']} ({records[0]['id']}). Observed at {names[k]}. Check dates, full pattern and context in domains.json."
        )
    summary = ["Review these observations", *warnings, *notes[:40]]
    if any(e["kind"] == "App contact" for e in events):
        summary.append(
            "App Privacy Report records show first and most recent contact. Hits are reported by iOS, not individual timestamps. An app may load content indirectly. See Explore timeline and https://developer.apple.com/documentation/network/inspecting-app-activity-data"
        )
    if any(e["kind"] == "Usage record" for e in events):
        summary.append(
            "Usage counters describe a process, not a specific server. Do not assign a domain to an app based on overlapping times."
        )
    if not notes:
        summary.append(
            "No recognized alert rows or exact domain terms found in the parsed inputs. This cannot exclude compromise."
        )
    summary.extend(
        [
            "Open timeline.txt for chronological observations and domains.json for source references. Additional alerts remain in events.json.",
            "An IDS rule match asks for review. Compare its signature, address, direction and time against the original capture. Separate tools may describe the same packet.",
            "DNS shows a lookup. TLS names can indicate a service. Neither establishes a recipient or message content. Background activity is common.",
            "Matching a domain term is not evaluation of a full STIX pattern. Check expiry and whether other conditions apply. No domains were sent to external lookup services.",
            "Epoch seconds and timestamps with offsets are normalized to UTC. MVT UTC columns use their stated zone. Unresolved times sort last. Adjacent records do not establish causation.",
        ]
    )
    (output / "explanation.txt").write_text("\n\n".join(summary))
    return "\n\n".join(summary), bool(warnings)
