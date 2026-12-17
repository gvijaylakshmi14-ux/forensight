"""FastAPI backend + dashboard."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from .config import AnalysisConfig
from .custody import verify_file
from .pipeline import run_case
from .simulate import generate

WEB = Path(__file__).parent / "web"


class AnalyzeRequest(BaseModel):
    path: str
    case_id: str = "CASE-001"
    threshold: float = 0.5


def create_app(workspace: Path) -> FastAPI:
    app = FastAPI(title="ForenSight", version="0.1.0")
    cases = workspace / "cases"
    state = {"case": None}

    def current() -> Path:
        c = state["case"]
        if c is None:
            existing = sorted(cases.glob("*/results.json"), key=lambda p: p.stat().st_mtime) if cases.exists() else []
            if not existing:
                raise HTTPException(404, "No case loaded. Run the demo case or analyse a folder of evidence.")
            c = existing[-1].parent
            state["case"] = c
        return c

    @app.get("/", response_class=HTMLResponse)
    def index():
        return (WEB / "index.html").read_text(encoding="utf-8")

    @app.get("/api/status")
    def status():
        try:
            c = current()
            return {"has_case": True, "case_id": c.name}
        except HTTPException:
            return {"has_case": False, "case_id": None}

    @app.post("/api/demo")
    def demo(seed: int = 7):
        sim = workspace / "sim"
        shutil.rmtree(sim, ignore_errors=True)
        info = generate(sim, seed)
        case = cases / "DEMO-001"
        shutil.rmtree(case, ignore_errors=True)
        run_case(info["evidence_dir"], case, "DEMO-001", ground_truth=info["ground_truth"])
        state["case"] = case
        return {"case_id": "DEMO-001"}

    @app.post("/api/analyze")
    def analyze_path(req: AnalyzeRequest):
        src = Path(req.path).expanduser()
        if not src.is_dir():
            raise HTTPException(400, f"{src} is not a folder")
        case = cases / req.case_id
        shutil.rmtree(case, ignore_errors=True)
        try:
            run_case(src, case, req.case_id, AnalysisConfig(threshold=req.threshold))
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        state["case"] = case
        return {"case_id": req.case_id}

    @app.get("/api/results")
    def results():
        return json.loads((current() / "results.json").read_text())

    @app.get("/api/events")
    def events(source: str | None = None, min_score: float = 0.0, flagged: bool = False,
               q: str | None = None, limit: int = Query(300, le=2000)):
        rows = json.loads((current() / "events.json").read_text())
        out = []
        for r in rows:
            if source and r["source_type"] != source:
                continue
            if r["score"] < min_score or (flagged and not r["flagged"]):
                continue
            if q and q.lower() not in f"{r['action']} {r['object']} {r['actor']} {r['host']}".lower():
                continue
            out.append(r)
        out.sort(key=lambda r: r["timestamp"])
        return {"total": len(out), "events": out[:limit]}

    @app.get("/api/finding/{event_id}")
    def finding(event_id: str):
        res = json.loads((current() / "results.json").read_text())
        if event_id not in res["findings"]:
            raise HTTPException(404, "event was not flagged")
        return res["findings"][event_id]

    @app.get("/api/custody")
    def custody():
        c = current()
        entries = [json.loads(x) for x in (c / "custody.jsonl").read_text().splitlines() if x.strip()]
        return {"verification": verify_file(c / "custody.jsonl", c / "ledger.pub"), "entries": entries}

    @app.get("/api/report", response_class=HTMLResponse)
    def report():
        return (current() / "report.html").read_text(encoding="utf-8")

    @app.get("/api/results.json")
    def download():
        return FileResponse(current() / "results.json", filename="forensight-results.json")

    return app
