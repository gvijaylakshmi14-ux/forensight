from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from .config import AnalysisConfig
from .custody import verify_file
from .iocs import IocFeed
from .pipeline import run_case
from .simulate import generate

WORKSPACE = Path("workspace")


def _print_summary(r: dict) -> None:
    c = r["counts"]
    print(f"Case {r['case_id']}: {c['events']} events, {c['flagged']} flagged, {c['incidents']} incident(s)")
    for inc in r["incidents"]:
        print(f"  {inc['id']}  {inc['size']:>3} events  peak {inc['max_score']}  hosts: {', '.join(inc['hosts'])}")
    if r.get("metrics"):
        m = r["metrics"]["variants"][0]
        print(f"Against ground truth: precision {m['precision']}  recall {m['recall']}  F1 {m['f1']}  (FP {m['fp']}, FN {m['fn']})")
    print(f"Custody ledger: {'verified' if r['custody']['ok'] else 'FAILED'} ({r['custody']['entries']} entries)")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="forensight", description="ForenSight digital forensics framework (prototype)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate a simulated attack, analyse it and print results")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--workspace", default=str(WORKSPACE))

    a = sub.add_parser("analyze", help="analyse a folder of evidence files")
    a.add_argument("evidence_dir")
    a.add_argument("--case-id", default="CASE-001")
    a.add_argument("--workspace", default=str(WORKSPACE))
    a.add_argument("--iocs", help="JSON file with hashes/ips/domains")
    a.add_argument("--threshold", type=float, default=0.5)

    v = sub.add_parser("verify", help="verify a case's chain-of-custody ledger")
    v.add_argument("case_dir")

    s = sub.add_parser("serve", help="start the web dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--workspace", default=str(WORKSPACE))

    args = ap.parse_args(argv)
    if args.cmd == "demo":
        ws = Path(args.workspace)
        sim = ws / "sim"
        shutil.rmtree(sim, ignore_errors=True)
        info = generate(sim, args.seed)
        case = ws / "cases" / "DEMO-001"
        shutil.rmtree(case, ignore_errors=True)
        r = run_case(info["evidence_dir"], case, "DEMO-001", ground_truth=info["ground_truth"])
        _print_summary(r)
        print(f"Report: {case / 'report.html'}")
    elif args.cmd == "analyze":
        cfg = AnalysisConfig(threshold=args.threshold)
        if args.iocs:
            cfg.iocs = IocFeed.from_json(args.iocs)
        case = Path(args.workspace) / "cases" / args.case_id
        r = run_case(args.evidence_dir, case, args.case_id, cfg)
        _print_summary(r)
        print(f"Report: {case / 'report.html'}")
    elif args.cmd == "verify":
        c = Path(args.case_dir)
        res = verify_file(c / "custody.jsonl", c / "ledger.pub")
        print(json.dumps(res, indent=2))
        raise SystemExit(0 if res["ok"] else 1)
    elif args.cmd == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(Path(args.workspace)), host=args.host, port=args.port)
