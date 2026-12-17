import json
import shutil
from pathlib import Path

import pytest

from forensight.config import AnalysisConfig
from forensight.custody import Ledger, verify_file
from forensight.ingest import ingest_directory
from forensight.parsers import parse_all
from forensight.pipeline import run_case
from forensight.schema import is_private_ip
from forensight.simulate import generate


@pytest.fixture(scope="module")
def sim(tmp_path_factory):
    d = tmp_path_factory.mktemp("sim")
    info = generate(d, seed=7)
    return d, info


@pytest.fixture(scope="module")
def result(sim, tmp_path_factory):
    d, info = sim
    case = tmp_path_factory.mktemp("case")
    return run_case(info["evidence_dir"], case, "T-001", ground_truth=info["ground_truth"]), case


def test_internal_vs_external_ips():
    assert is_private_ip("10.0.0.5") and is_private_ip("192.168.1.1")
    assert not is_private_ip("198.51.100.23") and not is_private_ip("8.8.8.8")


def test_ledger_detects_edit_and_delete(tmp_path):
    led = Ledger(tmp_path)
    for k in range(10):
        led.append("t", "step", {"k": k})
    assert led.verify()["ok"]
    lines = led.path.read_text().splitlines()
    d = json.loads(lines[4]); d["details"]["k"] = 99
    edited = lines[:4] + [json.dumps(d, sort_keys=True)] + lines[5:]
    led.path.write_text("\n".join(edited) + "\n")
    assert not verify_file(led.path, led.pub_path)["ok"]
    led.path.write_text("\n".join(lines[:3] + lines[4:]) + "\n")
    assert not verify_file(led.path, led.pub_path)["ok"]


def test_ingest_hashes_and_makes_readonly_copy(sim, tmp_path):
    _, info = sim
    led = Ledger(tmp_path)
    items = ingest_directory(info["evidence_dir"], tmp_path, led)
    assert {i["type"] for i in items} == {"auth", "web", "winevent", "network", "email", "filesystem"}
    assert all(len(i["sha256"]) == 64 for i in items)
    assert not (Path(items[0]["path"]).stat().st_mode & 0o222)
    assert led.verify()["ok"]


def test_parsers_record_line_numbers(sim, tmp_path):
    _, info = sim
    items = ingest_directory(info["evidence_dir"], tmp_path, Ledger(tmp_path))
    events = parse_all(items, "T")
    assert len(events) > 1000
    assert all(e.timestamp.tzinfo is not None for e in events)
    assert all(isinstance(e.attributes.get("line"), int) for e in events)
    # network events resolved to host names through Windows events
    assert any(e.source_type == "network" and e.host == "WS-ALICE" for e in events)


def test_detects_attack_with_high_recall(result):
    r, _ = result
    m = r["metrics"]["variants"][0]
    assert m["recall"] >= 0.95
    assert m["precision"] >= 0.85
    assert r["metrics"]["stage_coverage"]["ratio"] >= 0.9


def test_beats_keyword_baseline(result):
    v = {x["name"]: x for x in result[0]["metrics"]["variants"]}
    assert v["Full ForenSight"]["f1"] > v["Keyword search baseline"]["f1"] + 0.2


def test_main_incident_spans_sources_and_hosts(result):
    inc = result[0]["incidents"][0]
    assert inc["size"] >= 60
    assert {"WS-ALICE", "srv-db01"} <= set(inc["hosts"])
    assert len(inc["sources"]) >= 5


def test_findings_cite_evidence(result):
    f = next(iter(result[0]["findings"].values()))
    assert f["evidence"]["artifact"] and f["evidence"]["line"] and len(f["evidence"]["sha256"]) == 64


def test_report_and_sealed_ledger(result):
    r, case = result
    assert (case / "report.html").exists()
    assert r["custody"]["ok"]
    actions = [json.loads(x)["action"] for x in (case / "custody.jsonl").read_text().splitlines()]
    assert actions[0] == "case_opened" and actions[-1] == "report_sealed"


def test_api_endpoints(sim, tmp_path):
    from fastapi.testclient import TestClient
    from forensight.api import create_app
    c = TestClient(create_app(tmp_path))
    assert c.get("/api/status").json()["has_case"] is False
    assert c.get("/api/results").status_code == 404
    assert c.post("/api/demo").status_code == 200
    res = c.get("/api/results").json()
    assert res["counts"]["flagged"] > 50
    ev = c.get("/api/events?flagged=true&limit=5").json()
    assert ev["events"] and c.get(f"/api/finding/{next(iter(res['findings']))}").status_code == 200
    assert c.get("/api/custody").json()["verification"]["ok"]
    assert "Digital forensic analysis report" in c.get("/api/report").text
    assert "ForenSight" in c.get("/").text
