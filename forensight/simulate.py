"""Generate a synthetic multi-source attack scenario with ground truth.

Scenario (2026-12-03, all times UTC): web probing -> phishing e-mail with macro attachment ->
encoded PowerShell and persistence on WS-ALICE -> C2 beaconing -> SSH brute force and lateral
movement to srv-db01 -> new backdoor account -> data staging and exfiltration -> shadow-copy
deletion, log clearing and ransomware on WS-ALICE. Hundreds of benign events (including a few
deliberate look-alikes such as a nightly backup) are mixed in so false positives are possible.
No real malware or personal data is involved.
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
from urllib.parse import quote
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .iocs import MALWARE_SAMPLE_SHA256

DAY = datetime(2026, 12, 3, tzinfo=timezone.utc)
ATTACKER = "198.51.100.23"
PHISH_DOMAIN = "vit-helpdesk-secure.com"
HOSTS = {"WS-ALICE": ("10.0.0.15", "alice"), "WS-BOB": ("10.0.0.16", "bob"), "WS-CAROL": ("10.0.0.17", "carol")}
SAFE = "/?=&':;,*()"  # characters left unescaped, like a typical web server log
EXT = ["142.250.80.46", "52.96.0.10", "151.101.1.69", "104.18.20.1", "13.107.42.14"]
ENC_PS = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"


def _t(h, m=0, s=0):
    return DAY + timedelta(hours=h, minutes=m, seconds=s)


def generate(out_dir: str | Path, seed: int = 7) -> dict:
    rng = random.Random(seed)
    out = Path(out_dir)
    ev_dir = out / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    gt: dict[str, dict] = {}

    def noise_time():
        return DAY + timedelta(seconds=rng.randint(8 * 3600 + 1800, 17 * 3600))

    # rows are (timestamp, payload, stage-or-None); stage != None means malicious
    win, fs, net, web, auth, mail = [], [], [], [], [], []

    # ---------------- benign background
    for host, (ip, user) in HOSTS.items():
        for _ in range(35):
            win.append((noise_time(), [host, "4624", user, "", "", "", "", ip], None))
        for _ in range(45):
            proc, parent = rng.choice([("chrome.exe", "explorer.exe"), ("outlook.exe", "explorer.exe"), ("excel.exe", "explorer.exe"),
                                       ("teams.exe", "explorer.exe"), ("winword.exe", "explorer.exe"), ("notepad.exe", "explorer.exe")])
            win.append((noise_time(), [host, "4688", user, proc, parent, f"C:\\Program Files\\App\\{proc}", "", ip], None))
        for _ in range(65):
            name = rng.choice(["report", "notes", "budget", "slides", "draft", "attendance", "syllabus"])
            ext = rng.choice([".docx", ".xlsx", ".pptx", ".pdf"])
            fs.append((noise_time(), [host, user, rng.choice(["modified", "modified", "created"]),
                                      f"C:\\Users\\{user}\\Documents\\{name}_{rng.randint(1, 40)}{ext}", rng.randint(20_000, 4_000_000),
                                      hashlib.sha256(str(rng.random()).encode()).hexdigest()], None))
        for _ in range(90):
            net.append((noise_time(), [ip, rng.choice(EXT), 443, "tcp", rng.randint(800, 600_000), rng.randint(2_000, 4_000_000), round(rng.uniform(0.2, 40), 1)], None))
        for k in range(25):
            net.append((_t(8, 30) + timedelta(minutes=20 * k), [ip, "10.0.0.2", 53, "udp", 90, 220, 0.1], None))
    win.append((_t(8, 40), ["WS-BOB", "4698", "SYSTEM", "", "", "", "C:\\Program Files\\Google\\Update\\GoogleUpdate.exe", "10.0.0.16"], None))
    win.append((_t(8, 41), ["WS-CAROL", "4698", "SYSTEM", "", "", "", "C:\\Program Files\\Google\\Update\\GoogleUpdate.exe", "10.0.0.17"], None))
    win.append((_t(11, 0), ["WS-CAROL", "4688", "itadmin", "powershell.exe", "cmd.exe",
                            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\scripts\\inventory.ps1", "", "10.0.0.17"], None))
    for k in range(144):  # NTP every 5 minutes
        net.append((_t(0) + timedelta(minutes=5 * k), ["10.0.0.2", "203.0.113.123", 123, "udp", 76, 76, 0.05], None))
    net.append((_t(3, 10), ["10.0.0.30", "52.217.0.9", 443, "tcp", 130_000_000, 4_000, 610.0], None))  # nightly backup (benign look-alike)
    fs.append((_t(3, 10), ["srv-db01", "backup", "created", "/var/backups/nightly.tar.gz", 130_000_000, hashlib.sha256(b"nightly").hexdigest()], None))

    for _ in range(14):
        t = noise_time()
        auth.append((t, ("srv-db01", "sshd", f"Accepted password for dbadmin from 10.0.0.50 port {rng.randint(40000, 60000)} ssh2"), None))
        auth.append((t + timedelta(minutes=rng.randint(2, 30)), ("srv-db01", "sudo", "dbadmin : TTY=pts/0 ; PWD=/home/dbadmin ; USER=root ; COMMAND=/bin/systemctl restart postgresql"), None))
    for _ in range(4):
        auth.append((noise_time(), ("srv-db01", "sshd", f"Failed password for dbadmin from 10.0.0.50 port {rng.randint(40000, 60000)} ssh2"), None))

    paths = ["/", "/index.html", "/about", "/courses", "/api/items", "/static/app.js", "/static/site.css", "/search?q=algorithms",
             "/search?q=o'neil", "/login", "/contact", "/api/items?page=2", "/favicon.ico", "/missing-page"]
    for _ in range(420):
        ip = rng.choice([f"10.0.0.{rng.randint(10, 60)}", f"203.0.113.{rng.randint(1, 200)}"])
        p = rng.choice(paths)
        web.append((noise_time(), (ip, "GET", p, 404 if p == "/missing-page" else 200, rng.randint(300, 90_000), "Mozilla/5.0"), None))

    mail_benign = [
        ("Meeting notes for tomorrow", "Hi, please find the notes attached. Let me know if the time works for you."),
        ("Lunch on Friday?", "Are we still on for lunch? I booked the canteen table."),
        ("Quarterly newsletter", "The department newsletter is on the shared drive. Highlights include the seminar series."),
        ("Lab schedule updated", "The lab timetable changed for Monday. Rooms are marked in the attachment."),
        ("Invoice 2231 from stationery vendor", "Dear team, invoice for the October stationery order is attached for approval."),
        ("Password policy reminder", "As per the HR policy, change your password every 90 days using the intranet page at http://intranet.local/password."),
        ("Planned maintenance on Sunday", "The mail server will be restarted on Sunday at 2 am. No action is needed from you."),
    ]
    for _ in range(36):
        subj, body = rng.choice(mail_benign)
        mail.append((noise_time(), {"from": rng.choice(["hod@vit.local", "registrar@vit.local", "accounts@stationery-vendor.in"]),
                                     "to": [rng.choice(["alice@vit.local", "bob@vit.local", "carol@vit.local"])], "subject": subj,
                                     "body": body, "attachments": rng.choice([[], [], ["notes.pdf"]]), "sender_ip": rng.choice(["10.0.0.5", "203.0.113.77"])}, None))

    # ---------------- attack
    for k, (p, status) in enumerate([("/search?q=1' OR 1=1--", 500), ("/search?q=' UNION SELECT username,password FROM users--", 500),
                                     ("/download?file=../../../../etc/passwd", 200), ("/search?q=1' OR '1'='1", 500),
                                     ("/admin/../../etc/passwd", 404), ("/search?q=x';SELECT sleep(5)--", 500)]):
        web.append((_t(9, 0, 10 + 5 * k), (ATTACKER, "GET", p, status, 512, "sqlmap/1.7"), "Initial Access"))
    mail.append((_t(9, 2, 11), {"from": f"it-support@{PHISH_DOMAIN}", "to": ["alice@vit.local"],
                                "subject": "Urgent: your password expires today - verify now",
                                "body": f"Your account will be suspended within 24 hours. Click the link below to confirm your credentials: http://{PHISH_DOMAIN}/login . Open the attached invoice and enable macros to view it.",
                                "attachments": ["Invoice_Q4.xlsm"], "sender_ip": ATTACKER}, "Initial Access"))
    mail.append((_t(9, 3, 5), {"from": f"it-support@{PHISH_DOMAIN}", "to": ["bob@vit.local"],
                               "subject": "Final notice: verify your account immediately",
                               "body": f"Security alert on your account. Log in here to avoid permanent suspension: http://{PHISH_DOMAIN}/verify",
                               "attachments": [], "sender_ip": ATTACKER}, "Initial Access"))
    win.append((_t(9, 4, 40), ["WS-ALICE", "4688", "alice", "excel.exe", "explorer.exe", "C:\\Program Files\\Office\\excel.exe Invoice_Q4.xlsm", "", "10.0.0.15"], None))
    win.append((_t(9, 5, 2), ["WS-ALICE", "4688", "alice", "powershell.exe", "excel.exe", ENC_PS, "", "10.0.0.15"], "Execution"))
    fs.append((_t(9, 5, 10), ["WS-ALICE", "alice", "created", "C:\\Users\\alice\\AppData\\Roaming\\svchosts.exe", 412_672, MALWARE_SAMPLE_SHA256], "Execution"))
    win.append((_t(9, 5, 30), ["WS-ALICE", "4698", "alice", "", "", "", "C:\\Users\\alice\\AppData\\Roaming\\svchosts.exe", "10.0.0.15"], "Persistence"))
    win.append((_t(9, 8, 5), ["WS-ALICE", "4688", "alice", "cmd.exe", "powershell.exe", "cmd.exe /c whoami /all", "", "10.0.0.15"], "Discovery"))
    win.append((_t(9, 8, 40), ["WS-ALICE", "4688", "alice", "cmd.exe", "powershell.exe", 'cmd.exe /c net group "Domain Admins" /domain', "", "10.0.0.15"], "Discovery"))
    for k in range(25):
        net.append((_t(9, 5, 20) + timedelta(seconds=60 * k + rng.randint(-2, 2)), ["10.0.0.15", ATTACKER, 443, "tcp", rng.randint(400, 700), rng.randint(300, 900), 0.4], "Command and Control"))
    for k, user in enumerate(["root", "admin", "dbadmin", "root", "postgres", "admin", "dbadmin", "root", "oracle", "dbadmin"]):
        auth.append((_t(9, 20, 5 * k), ("srv-db01", "sshd", f"Failed password for {'invalid user ' if user in ('admin', 'oracle') else ''}{user} from 10.0.0.15 port {51000 + k} ssh2"), "Credential Access"))
    auth.append((_t(9, 21, 30), ("srv-db01", "sshd", "Accepted password for dbadmin from 10.0.0.15 port 51044 ssh2"), "Lateral Movement"))
    auth.append((_t(9, 24, 0), ("srv-db01", "sudo", "dbadmin : TTY=pts/1 ; PWD=/home/dbadmin ; USER=root ; COMMAND=/usr/sbin/useradd -m svc_backup"), "Persistence"))
    auth.append((_t(9, 24, 1), ("srv-db01", "useradd", "new user: name=svc_backup, UID=1007, GID=1007, home=/home/svc_backup, shell=/bin/bash"), "Persistence"))
    auth.append((_t(9, 25, 0), ("srv-db01", "sudo", "dbadmin : TTY=pts/1 ; PWD=/home/dbadmin ; USER=root ; COMMAND=/bin/tar czf /tmp/.db_dump.tar.gz /var/lib/postgresql"), "Collection"))
    fs.append((_t(9, 27, 0), ["srv-db01", "root", "created", "/tmp/.db_dump.tar.gz", 2_400_000_000, hashlib.sha256(b"dump").hexdigest()], "Collection"))
    net.append((_t(9, 32, 0), ["10.0.0.30", ATTACKER, 443, "tcp", 2_400_000_000, 5_000, 900.0], "Exfiltration"))
    win.append((_t(10, 15, 0), ["WS-ALICE", "4688", "alice", "vssadmin.exe", "cmd.exe", "vssadmin.exe delete shadows /all /quiet", "", "10.0.0.15"], "Impact"))
    for k in range(30):
        fs.append((_t(10, 15, 10 + 2 * k), ["WS-ALICE", "alice", "created", f"C:\\Users\\alice\\Documents\\report_{k + 1}.docx.locked", 52_000 + k, hashlib.sha256(f"enc{k}".encode()).hexdigest()], "Impact"))
    fs.append((_t(10, 16, 20), ["WS-ALICE", "alice", "created", "C:\\Users\\alice\\Desktop\\README_RESTORE.txt", 1_200, hashlib.sha256(b"note").hexdigest()], "Impact"))
    win.append((_t(10, 16, 40), ["WS-ALICE", "1102", "alice", "", "", "", "Security", "10.0.0.15"], "Defense Evasion"))

    # ---------------- write files (sorted by time) and record ground-truth line numbers
    def mark(name, line, stage):
        if stage:
            gt[f"{name}:{line}"] = {"stage": stage}

    def write_csv(name, header, rows, fmt):
        rows = sorted(rows, key=lambda r: r[0])
        with (ev_dir / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            for k, (ts, payload, stage) in enumerate(rows):
                w.writerow(fmt(ts, payload))
                mark(name, k + 2, stage)

    write_csv("winevents.csv", ["timestamp", "host", "event_id", "user", "process", "parent_process", "command_line", "target", "source_ip"], win,
              lambda ts, p: [ts.isoformat(), p[0], p[1], p[2], p[3], p[4], p[5] if p[1] == "4688" else "", p[6], p[7]])
    write_csv("fs_timeline.csv", ["timestamp", "host", "user", "action", "path", "size", "sha256"], fs, lambda ts, p: [ts.isoformat()] + p[:])
    write_csv("flows.csv", ["timestamp", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in", "duration"], net, lambda ts, p: [ts.isoformat()] + p)

    rows = sorted(auth, key=lambda r: r[0])
    with (ev_dir / "auth.log").open("w", encoding="utf-8") as fh:
        for k, (ts, (host, prog, msg), stage) in enumerate(rows, 1):
            fh.write(f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {prog}[{rng.randint(1000, 9999)}]: {msg}\n")
            mark("auth.log", k, stage)
    rows = sorted(web, key=lambda r: r[0])
    with (ev_dir / "access.log").open("w", encoding="utf-8") as fh:
        for k, (ts, (ip, m, p, st, size, ua), stage) in enumerate(rows, 1):
            fh.write(f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{m} {quote(p, safe=SAFE)} HTTP/1.1" {st} {size} "-" "{ua}"\n')
            mark("access.log", k, stage)
    rows = sorted(mail, key=lambda r: r[0])
    with (ev_dir / "mail.jsonl").open("w", encoding="utf-8") as fh:
        for k, (ts, d, stage) in enumerate(rows, 1):
            fh.write(json.dumps(dict(d, timestamp=ts.isoformat())) + "\n")
            mark("mail.jsonl", k, stage)

    truth = {"scenario": "web probing, phishing, PowerShell, C2, lateral movement, exfiltration, ransomware", "events": gt}
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=2))
    return {"evidence_dir": str(ev_dir), "ground_truth": str(out / "ground_truth.json"), "malicious_events": len(gt)}
