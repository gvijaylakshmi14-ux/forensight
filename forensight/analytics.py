"""Analytics layer: detection rules, IOC matching, ML anomaly detection, NLP.

Each event receives:
  R  rule score      (1 - prod(1 - weight) over matched rules)
  A  anomaly score   (IsolationForest, robust-z mapped to 0..1)
  N  phishing score  (e-mails only)
  S0 = min(1, R + 0.35*A + 0.30*N)   (correlation adds a corroboration bonus later)
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

import numpy as np
from sklearn.ensemble import IsolationForest

from .config import AnalysisConfig
from .iocs import IocFeed
from .nlp import phishing_score
from .schema import Event, ip_entities, is_private_ip


@dataclass
class RuleHit:
    rule: str
    name: str
    tactic: str
    technique: str
    weight: float
    detail: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class Analysis:
    rules: list[RuleHit] = field(default_factory=list)
    R: float = 0.0
    A: float = 0.0
    N: float = 0.0
    C: float = 0.0
    S0: float = 0.0
    S: float = 0.0
    tactic: str | None = None
    anomaly_factors: list = field(default_factory=list)
    nlp_prob: float | None = None
    nlp_terms: list = field(default_factory=list)


# ------------------------------------------------------------------ per-event rules
RULES: list = []


def rule(rid, name, tactic, technique, weight, ioc=False):
    def deco(fn):
        RULES.append((rid, name, tactic, technique, weight, ioc, fn))
        return fn
    return deco


OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
WEB_ATTACK = re.compile(r"union\s+select|\bor\s+1\s*=\s*1|'\s*or\s*'|sleep\(\d|\.\./\.\./|/etc/passwd|<script", re.I)


@rule("R01", "Encoded or hidden-window PowerShell", "Execution", "T1059.001", 0.80)
def _ps(e, f):
    c = e.attributes.get("cmd", "")
    if e.action == "process_created" and re.search(r"powershell", c, re.I) and re.search(r"-(enc|encodedcommand)\s|-w(indowstyle)?\s+hidden", c + " ", re.I):
        return "PowerShell started with encoded or hidden-window arguments"


@rule("R02", "Office application spawned a shell", "Execution", "T1204.002", 0.85)
def _office(e, f):
    a = e.attributes
    if e.action == "process_created" and a.get("parent") in OFFICE and a.get("process") in SHELLS:
        return f"{a['parent']} started {a['process']}"


@rule("R03", "Scheduled task created", "Persistence", "T1053.005", 0.45)
def _task(e, f):
    if e.action == "scheduled_task_created":
        return f"Scheduled task pointing to {e.attributes.get('path', e.object)}"


@rule("R04", "New service installed", "Persistence", "T1543.003", 0.45)
def _svc(e, f):
    if e.action == "service_installed":
        return "New service installed"


@rule("R05", "Audit log cleared", "Defense Evasion", "T1070.001", 0.70)
def _clear(e, f):
    if e.action == "audit_log_cleared":
        return "Security audit log was cleared"


@rule("R06", "Shadow copies deleted", "Impact", "T1490", 0.95)
def _vss(e, f):
    if re.search(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|recoveryenabled\s+no", e.attributes.get("cmd", ""), re.I):
        return "Backup shadow copies deleted (typical ransomware step)"


@rule("R07", "Ransomware file artefact", "Impact", "T1486", 0.80)
def _ransom(e, f):
    if e.source_type == "filesystem" and e.action == "created":
        p = e.attributes.get("path", "").lower()
        if p.endswith((".locked", ".encrypted", ".crypt")) or p.rsplit("\\", 1)[-1] in {"readme_restore.txt", "how_to_decrypt.txt"}:
            return "File with ransomware extension or ransom note created"


@rule("R08", "New account created", "Persistence", "T1136.001", 0.55)
def _user(e, f):
    if e.action == "user_created":
        return f"Account '{e.object}' created"
    if e.action == "sudo_command" and re.search(r"\b(useradd|adduser)\b|usermod\s+-a?G\s+(sudo|wheel)", e.object):
        return "Privileged command creates or elevates an account"


@rule("R09", "Web attack pattern (SQLi / traversal)", "Initial Access", "T1190", 0.70)
def _web(e, f):
    if e.source_type == "web" and WEB_ATTACK.search(unquote_plus(e.object)):
        return "Request matches SQL-injection or path-traversal pattern"


@rule("R10", "Data staged in hidden /tmp archive", "Collection", "T1560", 0.60)
def _stage(e, f):
    if e.action == "sudo_command" and re.search(r"\btar\b.*\s/tmp/\.", e.object):
        return "Archive written to a hidden file in /tmp"


@rule("R11", "Large hidden file in /tmp", "Collection", "T1074", 0.50)
def _hidden(e, f):
    p = e.attributes.get("path", "")
    if e.source_type == "filesystem" and e.action == "created" and re.match(r"^/tmp/\.[^/]+", p) and e.attributes.get("size", 0) >= 50_000_000:
        return "Large hidden file created in /tmp"


@rule("R12", "Discovery commands", "Discovery", "T1087", 0.55)
def _disc(e, f):
    if e.action == "process_created" and re.search(r"whoami\s+/(all|priv)|net\s+group\s+\"?domain admins|nltest\s+/dclist|net\s+user\s+/domain", e.attributes.get("cmd", ""), re.I):
        return "Account and domain discovery commands"


@rule("R13", "Suspicious attachment type", "Initial Access", "T1566.001", 0.40)
def _att(e, f):
    bad = [a for a in e.attributes.get("attachments", []) if a.lower().endswith((".xlsm", ".docm", ".js", ".hta", ".iso", ".scr", ".vbs"))]
    if bad:
        return f"Macro-enabled or script attachment: {', '.join(bad)}"


@rule("R20", "Known-bad file hash (IOC)", "Execution", "T1204", 0.90, ioc=True)
def _ioc_hash(e, f: IocFeed):
    h = e.attributes.get("sha256", "")
    if h and h in f.hashes:
        return f"SHA-256 {h[:16]}... is in the threat-intelligence feed"


@rule("R21", "Known-bad IP address (IOC)", "Command and Control", "T1071", 0.60, ioc=True)
def _ioc_ip(e, f: IocFeed):
    hit = sorted(ip_entities(e) & f.ips)
    if hit:
        return f"Contact with known-bad IP {hit[0]}"


@rule("R22", "Known-bad domain (IOC)", "Initial Access", "T1566", 0.70, ioc=True)
def _ioc_dom(e, f: IocFeed):
    doms = set(e.attributes.get("url_domains", [])) | {e.attributes.get("from_domain", "")}
    hit = sorted(d for d in doms if d and d in f.domains)
    if hit:
        return f"Link or sender domain {hit[0]} is in the threat-intelligence feed"


# ------------------------------------------------------------------ aggregate detectors
def aggregate_hits(events: list[Event]) -> dict[int, list[RuleHit]]:
    hits: dict[int, list[RuleHit]] = defaultdict(list)

    # SSH brute force (>=5 failures from one IP to one host within 5 min) and login right after it.
    fails = defaultdict(list)
    for i, e in enumerate(events):
        if e.action == "ssh_failed":
            fails[(e.attributes["ip"], e.host)].append(i)
    burst_end: dict[tuple, object] = {}
    for key, idx in fails.items():
        flagged = set()
        for a in range(len(idx)):
            b = a
            while b + 1 < len(idx) and (events[idx[b + 1]].timestamp - events[idx[a]].timestamp).total_seconds() <= 300:
                b += 1
            if b - a + 1 >= 5:
                flagged.update(idx[a:b + 1])
        for i in flagged:
            hits[i].append(RuleHit("A01", "SSH brute-force burst", "Credential Access", "T1110", 0.75,
                                   f"{len(flagged)} failed logins from {key[0]} to {key[1]}"))
        if flagged:
            burst_end[key] = max(events[i].timestamp for i in flagged)
    for i, e in enumerate(events):
        if e.action == "ssh_login":
            end = burst_end.get((e.attributes["ip"], e.host))
            if end and 0 <= (e.timestamp - end).total_seconds() <= 600:
                hits[i].append(RuleHit("A02", "Successful login after brute force", "Lateral Movement", "T1021.004", 0.80,
                                       f"Login for '{e.actor}' from {e.attributes['ip']} right after a failure burst"))

    # Beaconing: regular intervals to one external endpoint.
    flows = defaultdict(list)
    for i, e in enumerate(events):
        if e.source_type == "network" and not is_private_ip(e.attributes["dst_ip"]) and e.attributes["dst_port"] not in (53, 123):
            flows[(e.attributes["src_ip"], e.attributes["dst_ip"], e.attributes["dst_port"])].append(i)
    for key, idx in flows.items():
        if len(idx) < 6:
            continue
        ts = [events[i].timestamp.timestamp() for i in idx]
        gaps = np.diff(ts)
        mean = float(gaps.mean())
        if mean >= 10 and float(gaps.std()) / mean < 0.25:
            for i in idx:
                hits[i].append(RuleHit("A03", "Periodic beaconing to external host", "Command and Control", "T1071.001", 0.70,
                                       f"{len(idx)} connections to {key[1]}:{key[2]} about every {mean:.0f}s"))

    # Large outbound transfer.
    for i, e in enumerate(events):
        if e.source_type == "network" and e.attributes["bytes_out"] >= 100_000_000 and not is_private_ip(e.attributes["dst_ip"]):
            hits[i].append(RuleHit("A04", "Large outbound transfer", "Exfiltration", "T1041", 0.85,
                                   f"{e.attributes['bytes_out'] / 1e6:,.0f} MB sent to {e.attributes['dst_ip']}"))
    return hits


# ------------------------------------------------------------------ anomaly detection
FEATURES = ["hour", "off_hours", "log_bytes_out", "rarity_action", "rarity_actor_action", "obj_len",
            "obj_entropy", "external", "cmd_len", "path_depth"]
FEATURE_LABELS = {
    "hour": "time of day", "off_hours": "outside working hours", "log_bytes_out": "bytes sent",
    "rarity_action": "rare action type", "rarity_actor_action": "rare for this actor", "obj_len": "object length",
    "obj_entropy": "object randomness", "external": "external endpoint", "cmd_len": "command length", "path_depth": "path depth",
}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def _feature_matrix(events: list[Event]) -> np.ndarray:
    c_src = Counter(e.source_type for e in events)
    c_act = Counter((e.source_type, e.action) for e in events)
    c_pair = Counter((e.source_type, e.actor, e.action) for e in events)
    rows = []
    for e in events:
        h = e.timestamp.hour + e.timestamp.minute / 60
        a = e.attributes
        obj = e.object or ""
        rows.append([
            h, 1.0 if (h < 6 or h >= 20) else 0.0,
            math.log1p(float(a.get("bytes_out", 0) or 0)),
            -math.log(c_act[(e.source_type, e.action)] / c_src[e.source_type]),
            -math.log(c_pair[(e.source_type, e.actor, e.action)] / c_src[e.source_type]),
            math.log1p(len(obj)), _entropy(obj),
            1.0 if any(not is_private_ip(ip) for ip in ip_entities(e)) else 0.0,
            math.log1p(len(a.get("cmd", "") or "")),
            obj.count("/") + obj.count("\\"),
        ])
    return np.array(rows, dtype=float)


def anomaly_scores(events: list[Event], min_baseline: int = 40) -> tuple[np.ndarray, dict[int, list]]:
    """One IsolationForest per source type (separate baselines). Returns scores in 0..1 and per-event factors."""
    X = _feature_matrix(events)
    A = np.zeros(len(events))
    factors: dict[int, list] = {}
    by_src = defaultdict(list)
    for i, e in enumerate(events):
        by_src[e.source_type].append(i)
    for idx in by_src.values():
        if len(idx) < min_baseline:
            continue
        sub = X[idx]
        model = IsolationForest(n_estimators=150, random_state=7).fit(sub)
        raw = -model.score_samples(sub)
        med = np.median(raw)
        mad = np.median(np.abs(raw - med)) * 1.4826 + 1e-9
        z = (raw - med) / mad
        scores = 1 / (1 + np.exp(-(z - 3)))
        fmed = np.median(sub, axis=0)
        fscale = np.maximum.reduce([np.median(np.abs(sub - fmed), axis=0) * 1.4826, sub.std(axis=0) * 0.5, np.full(sub.shape[1], 1e-6)])
        for k, i in enumerate(idx):
            A[i] = scores[k]
            if scores[k] >= 0.3:
                fz = (sub[k] - fmed) / fscale
                top = np.argsort(-np.abs(fz))[:3]
                factors[i] = [
                    {"feature": FEATURE_LABELS[FEATURES[j]], "value": round(float(sub[k][j]), 2),
                     "typical": round(float(fmed[j]), 2), "z": round(float(fz[j]), 1)}
                    for j in top if abs(fz[j]) >= 3
                ]
    return A, factors


# ------------------------------------------------------------------ orchestration
def score_events(events: list[Event], cfg: AnalysisConfig) -> list[Analysis]:
    an = [Analysis() for _ in events]
    if cfg.use_rules:
        extra = aggregate_hits(events)
        for i, e in enumerate(events):
            for rid, name, tactic, tech, w, is_ioc, fn in RULES:
                if is_ioc and not cfg.use_iocs:
                    continue
                detail = fn(e, cfg.iocs)
                if detail:
                    an[i].rules.append(RuleHit(rid, name, tactic, tech, w, detail))
            an[i].rules.extend(extra.get(i, []))
    if cfg.use_anomaly:
        A, factors = anomaly_scores(events)
        for i in range(len(events)):
            an[i].A = float(A[i])
            an[i].anomaly_factors = factors.get(i, [])
    if cfg.use_nlp:
        for i, e in enumerate(events):
            if e.source_type == "email":
                text = f"{e.attributes.get('subject', '')}. {e.attributes.get('body', '')} {' '.join(e.attributes.get('attachments', []))}"
                prob, terms = phishing_score(text)
                an[i].nlp_prob = prob
                if prob >= 0.5:
                    an[i].N, an[i].nlp_terms = prob, terms
    for a in an:
        prod = 1.0
        for h in a.rules:
            prod *= 1 - h.weight
        a.R = 1 - prod
        a.S0 = min(1.0, a.R + 0.35 * a.A + 0.30 * a.N)
        a.S = a.S0
        if a.rules:
            a.tactic = max(a.rules, key=lambda h: h.weight).tactic
    return an
