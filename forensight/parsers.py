"""Parsers: turn raw artefacts into unified Event records.

Each parser records the physical line number of the source so that every
finding can be traced back to the exact line of the original evidence file.
"""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .schema import Event, make_event_id

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _iso(s: str) -> datetime:
    d = datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def _mk(case_id, st, art, line, ts, actor, host, action, obj, attrs, src_hash) -> Event:
    attrs = dict(attrs)
    attrs["line"] = line
    return Event(make_event_id(case_id, art, line), case_id, st, art, ts, actor, host, action, obj, attrs, src_hash)


# ---------------------------------------------------------------- Linux auth log
_SYSLOG = re.compile(r"^(\w{3})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([\w\-/.]+)(?:\[\d+\])?: (.*)$")


def parse_auth(path: Path, case_id: str, src_hash: str, year: int = 2026) -> list[Event]:
    out = []
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        m = _SYSLOG.match(line)
        if not m:
            continue
        mon, day, hms, host, prog, msg = m.groups()
        ts = datetime.strptime(f"{year} {MONTHS[mon]} {day} {hms}", "%Y %m %d %H:%M:%S").replace(tzinfo=timezone.utc)
        actor, action, obj, attrs = "-", "syslog", msg, {}
        if (mm := re.match(r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)", msg)):
            actor, action, attrs = mm.group(1), "ssh_failed", {"ip": mm.group(2)}
            obj = f"ssh login to {host}"
        elif (mm := re.match(r"Accepted (\w+) for (\S+) from (\S+) port (\d+)", msg)):
            actor, action, attrs = mm.group(2), "ssh_login", {"ip": mm.group(3)}
            obj = f"ssh login to {host}"
        elif prog == "sudo" and (mm := re.match(r"(\S+) : .*COMMAND=(.*)$", msg)):
            actor, action, obj, attrs = mm.group(1), "sudo_command", mm.group(2), {"cmd": mm.group(2)}
        elif (mm := re.search(r"new user: name=([^,\s]+)", msg)):
            actor, action, obj = "root", "user_created", mm.group(1)
        out.append(_mk(case_id, "auth", path.name, n, ts, actor, host, action, obj, attrs, src_hash))
    return out


# ---------------------------------------------------------------- Windows event export (CSV)
WIN_ACTIONS = {
    "4624": "logon", "4625": "logon_failed", "4688": "process_created", "4698": "scheduled_task_created",
    "7045": "service_installed", "1102": "audit_log_cleared", "4720": "user_created",
}


def parse_winevent(path: Path, case_id: str, src_hash: str) -> list[Event]:
    out = []
    with path.open(newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        for row in rd:
            eid = (row.get("event_id") or "").strip()
            cmd = row.get("command_line", "") or ""
            target = row.get("target", "") or ""
            attrs = {
                "event_id": eid,
                "process": (row.get("process") or "").lower(),
                "parent": (row.get("parent_process") or "").lower(),
                "cmd": cmd,
                "ip": row.get("source_ip") or "",
            }
            if re.match(r"^[A-Za-z]:\\", target):
                attrs["path"] = target
            out.append(_mk(case_id, "winevent", path.name, rd.line_num, _iso(row["timestamp"]), row.get("user", "-"),
                           row.get("host", "-"), WIN_ACTIONS.get(eid, f"event_{eid}"), cmd or target, attrs, src_hash))
    return out


# ---------------------------------------------------------------- Web server access log (combined format)
_WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"')


def parse_web(path: Path, case_id: str, src_hash: str, host: str = "web01") -> list[Event]:
    out = []
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        m = _WEB.match(line)
        if not m:
            continue
        ip, ts, method, url, status, size, _ref, ua = m.groups()
        t = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        attrs = {"src_ip": ip, "method": method, "status": int(status), "bytes_out": int(size) if size != "-" else 0, "ua": ua}
        out.append(_mk(case_id, "web", path.name, n, t, ip, host, "http_request", url, attrs, src_hash))
    return out


# ---------------------------------------------------------------- Network flow records (CSV)
def parse_network(path: Path, case_id: str, src_hash: str) -> list[Event]:
    out = []
    with path.open(newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        for row in rd:
            attrs = {
                "src_ip": row["src_ip"], "dst_ip": row["dst_ip"], "dst_port": int(row["dst_port"]),
                "proto": row.get("proto", ""), "bytes_out": int(row["bytes_out"]), "bytes_in": int(row["bytes_in"]),
                "duration": float(row.get("duration") or 0),
            }
            out.append(_mk(case_id, "network", path.name, rd.line_num, _iso(row["timestamp"]), row["src_ip"], row["src_ip"],
                           "network_flow", f"{row['dst_ip']}:{row['dst_port']}", attrs, src_hash))
    return out


# ---------------------------------------------------------------- Email export (JSON lines)
_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)


def parse_email(path: Path, case_id: str, src_hash: str) -> list[Event]:
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        d = json.loads(line)
        body = d.get("body", "")
        urls = _URL.findall(body)
        sender = d.get("from", "")
        attrs = {
            "to": d.get("to", []), "body": body, "subject": d.get("subject", ""), "attachments": d.get("attachments", []),
            "sender_ip": d.get("sender_ip", ""), "from_domain": sender.split("@")[-1].lower() if "@" in sender else "",
            "urls": urls, "url_domains": sorted({urlparse(u).hostname or "" for u in urls} - {""}),
        }
        out.append(_mk(case_id, "email", path.name, n, _iso(d["timestamp"]), sender, "mailgw", "email_received",
                       d.get("subject", ""), attrs, src_hash))
    return out


# ---------------------------------------------------------------- File-system timeline (CSV, bodyfile-like)
def parse_filesystem(path: Path, case_id: str, src_hash: str) -> list[Event]:
    out = []
    with path.open(newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        for row in rd:
            attrs = {"path": row["path"], "size": int(row.get("size") or 0), "sha256": (row.get("sha256") or "").lower()}
            out.append(_mk(case_id, "filesystem", path.name, rd.line_num, _iso(row["timestamp"]), row.get("user", "-"),
                           row["host"], row["action"], row["path"], attrs, src_hash))
    return out


PARSERS = {
    "auth": parse_auth, "winevent": parse_winevent, "web": parse_web,
    "network": parse_network, "email": parse_email, "filesystem": parse_filesystem,
}


def parse_all(items: list[dict], case_id: str) -> list[Event]:
    events: list[Event] = []
    for it in items:
        events.extend(PARSERS[it["type"]](Path(it["path"]), case_id, it["sha256"]))
    events.sort(key=lambda e: (e.timestamp, e.source_artifact, e.attributes.get("line", 0)))
    # Resolve host names for network flows from Windows events (source_ip <-> host).
    ip_host = {e.attributes["ip"]: e.host for e in events if e.source_type == "winevent" and e.attributes.get("ip")}
    for e in events:
        if e.source_type == "network":
            e.host = ip_host.get(e.attributes["src_ip"], e.host)
    return events
