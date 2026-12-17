"""Evaluation harness: metrics against ground truth, ablations, keyword baseline, ledger overhead."""
from __future__ import annotations

import copy
import json
import shutil
import tempfile
import time
from pathlib import Path

from .config import AnalysisConfig
from .custody import Ledger, verify_file
from .engine import analyze
from .schema import Event

KEYWORDS = ["powershell", "failed password", "vssadmin", "useradd", "/etc/passwd", "union select", ".locked",
            "mimikatz", "net group", "whoami", "schtasks", "cmd.exe", "invoice", "password"]


def prf(pred: set, truth: set) -> dict:
    tp, fp, fn = len(pred & truth), len(pred - truth), len(truth - pred)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3), "f1": round(f, 3), "flagged": len(pred)}


def load_truth(path: str | Path) -> dict:
    return json.loads(Path(path).read_text())["events"]


def _variants(cfg: AnalysisConfig) -> list[tuple[str, AnalysisConfig]]:
    def v(**kw):
        c = copy.copy(cfg)
        for k, val in kw.items():
            setattr(c, k, val)
        return c
    return [
        ("Full ForenSight", cfg),
        ("Without correlation", v(use_correlation=False)),
        ("Without anomaly model", v(use_anomaly=False)),
        ("Without NLP", v(use_nlp=False)),
        ("Without IOC feeds", v(use_iocs=False)),
        ("Rules only (no IOC feeds, no ML)", v(use_iocs=False, use_anomaly=False, use_nlp=False, use_correlation=False)),
    ]


def keyword_baseline(events: list[Event]) -> set:
    out = set()
    for e in events:
        text = f"{e.action} {e.object} {e.attributes.get('cmd', '')} {e.attributes.get('subject', '')}".lower()
        if any(k in text for k in KEYWORDS):
            out.add(e.ref)
    return out


def review_effort(events, an, truth: set, target: float = 0.9) -> dict:
    order = sorted(range(len(events)), key=lambda i: -an[i].S)
    need, seen = max(1, int(target * len(truth) + 0.9999)), 0
    for k, i in enumerate(order, 1):
        seen += events[i].ref in truth
        if seen >= need:
            return {"target_recall": target, "events_to_review": k, "share_of_all_events": round(k / len(events), 3)}
    return {"target_recall": target, "events_to_review": len(events), "share_of_all_events": 1.0}


def ledger_test(n: int = 300) -> dict:
    tmp = Path(tempfile.mkdtemp())
    try:
        led = Ledger(tmp)
        t0 = time.perf_counter()
        for k in range(n):
            led.append("tester", "benchmark", {"k": k})
        t_append = time.perf_counter() - t0
        t0 = time.perf_counter()
        ok = led.verify()["ok"]
        t_verify = time.perf_counter() - t0
        lines = led.path.read_text().splitlines()
        results = {}
        d = json.loads(lines[n // 2])
        d["details"]["k"] = -1
        lines[n // 2] = json.dumps(d, sort_keys=True)
        led.path.write_text("\n".join(lines) + "\n")
        results["edit_detected"] = not verify_file(led.path, led.pub_path)["ok"]
        lines.pop(n // 3)
        led.path.write_text("\n".join(lines) + "\n")
        results["delete_detected"] = not verify_file(led.path, led.pub_path)["ok"]
        return {"entries": n, "clean_ledger_verifies": ok, **results,
                "append_ms_per_entry": round(1000 * t_append / n, 2), "verify_ms_total": round(1000 * t_verify, 1),
                "bytes_per_entry": round(Path(led.path).stat().st_size / max(1, len(lines)), 0)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def evaluate(events: list[Event], cfg: AnalysisConfig, truth_events: dict, full=None) -> dict:
    truth = set(truth_events)
    rows = []
    full_an = full_corr = None
    for name, c in _variants(cfg):
        if name == "Full ForenSight" and full is not None:
            an, corr = full
        else:
            an, corr = analyze(events, c)
        pred = {events[i].ref for i in range(len(events)) if an[i].S >= c.threshold}
        rows.append({"name": name, **prf(pred, truth)})
        if name == "Full ForenSight":
            full_an, full_corr = an, corr
    rows.append({"name": "Keyword search baseline", **prf(keyword_baseline(events), truth)})
    gt_stages = {v["stage"] for v in truth_events.values()}
    found = {t for inc in full_corr["incidents"] for t in inc["tactics"]}
    return {
        "total_events": len(events), "malicious_events": len(truth), "variants": rows,
        "triage": review_effort(events, full_an, truth),
        "stage_coverage": {"expected": sorted(gt_stages), "found": sorted(found & gt_stages),
                           "missed": sorted(gt_stages - found), "ratio": round(len(found & gt_stages) / len(gt_stages), 3)},
        "ledger": ledger_test(),
    }
