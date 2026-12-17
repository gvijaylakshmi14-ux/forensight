"""End-to-end case pipeline: acquire -> parse -> analyse -> correlate -> explain -> report -> seal."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import AnalysisConfig
from .custody import Ledger
from .engine import analyze
from .evaluate import evaluate, load_truth
from .explain import build_findings, event_summary
from .ingest import ingest_directory
from .parsers import parse_all
from .report import render_report


def run_case(evidence_dir, case_dir, case_id="CASE-2026-001", cfg: AnalysisConfig | None = None,
             ground_truth=None, examiner="examiner", run_eval=True) -> dict:
    cfg = cfg or AnalysisConfig()
    case_dir = Path(case_dir)
    ledger = Ledger(case_dir)
    ledger.append(examiner, "case_opened", {"case_id": case_id, "tool": f"ForenSight {__version__}"})

    items = ingest_directory(evidence_dir, case_dir, ledger, examiner)
    if not items:
        raise ValueError(f"no recognised evidence files in {evidence_dir}")
    events = parse_all(items, case_id)
    ledger.append("forensight", "evidence_parsed", {"events": len(events), "files": [i["file"] for i in items]})

    an, corr = analyze(events, cfg)
    ledger.append("forensight", "analysis_completed",
                  {"config": cfg.public(), "flagged": len(corr["flagged"]), "incidents": len(corr["incidents"])})
    findings = build_findings(events, an, corr, cfg)

    flagged = set(corr["flagged"])
    event_rows = []
    for i, e in enumerate(events):
        row = event_summary(e, an[i])
        row["flagged"] = i in flagged
        event_rows.append(row)

    metrics = None
    if ground_truth and run_eval:
        metrics = evaluate(events, cfg, load_truth(ground_truth), full=(an, corr))

    by_source: dict[str, int] = {}
    for e in events:
        by_source[e.source_type] = by_source.get(e.source_type, 0) + 1
    custody = ledger.verify()
    results = {
        "case_id": case_id, "version": __version__, "examiner": examiner,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "config": cfg.public(), "evidence": [{k: v for k, v in i.items() if k != "path"} for i in items],
        "counts": {"events": len(events), "flagged": len(flagged), "incidents": len(corr["incidents"]), "by_source": by_source},
        "incidents": corr["incidents"], "findings": findings, "graph": corr["graph"], "metrics": metrics,
        "custody": {"ok": custody["ok"], "entries": custody["entries"], "head": custody["head"]},
    }
    (case_dir / "events.json").write_text(json.dumps(event_rows))
    (case_dir / "results.json").write_text(json.dumps(results, indent=1))
    html = render_report(results)
    (case_dir / "report.html").write_text(html, encoding="utf-8")
    ledger.append("forensight", "report_sealed", {
        "report_sha256": hashlib.sha256(html.encode()).hexdigest(),
        "results_sha256": hashlib.sha256((case_dir / "results.json").read_bytes()).hexdigest(),
    })
    results["custody"] = {k: ledger.verify()[k] for k in ("ok", "entries", "head")}
    return results
