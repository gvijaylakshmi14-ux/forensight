"""Explainability: every flagged event gets reasons, score components and evidence references."""
from __future__ import annotations

from .analytics import Analysis
from .config import AnalysisConfig
from .schema import Event


def band(score: float) -> str:
    return "High" if score >= 0.8 else "Medium" if score >= 0.6 else "Low"


def event_summary(e: Event, a: Analysis) -> dict:
    return {
        "event_id": e.event_id, "ref": e.ref, "source_type": e.source_type, "host": e.host, "actor": e.actor,
        "timestamp": e.timestamp.isoformat(), "action": e.action, "object": e.object[:160],
        "score": round(a.S, 3), "band": band(a.S), "tactic": a.tactic,
        "components": {"rules": round(a.R, 3), "anomaly": round(a.A, 3), "nlp": round(a.N, 3), "corroboration": round(a.C, 3)},
        "rules": [h.rule for h in a.rules],
    }


def build_findings(events: list[Event], an: list[Analysis], corr: dict, cfg: AnalysisConfig) -> dict[str, dict]:
    findings = {}
    for i in corr["flagged"]:
        e, a = events[i], an[i]
        links = sorted(corr["adj"][i].items(), key=lambda kv: -an[kv[0]].S0)[:5]
        linked = [{
            "event_id": events[j].event_id, "ref": events[j].ref, "source_type": events[j].source_type,
            "action": events[j].action, "timestamp": events[j].timestamp.isoformat(), "via": ent, "score": round(an[j].S, 3),
        } for j, ent in links if an[j].S0 >= cfg.corroboration_min]
        reasons = [h.to_dict() for h in sorted(a.rules, key=lambda h: -h.weight)]
        parts = []
        if a.rules:
            parts.append("matched " + "; ".join(h.name for h in sorted(a.rules, key=lambda h: -h.weight)[:3]))
        if a.A >= 0.3 and a.anomaly_factors:
            parts.append("statistically unusual (" + ", ".join(f["feature"] for f in a.anomaly_factors) + ")")
        if a.N:
            parts.append(f"phishing-language probability {a.nlp_prob:.0%}")
        if linked:
            kinds = sorted({x["source_type"] for x in linked})
            parts.append(f"corroborated by linked events in {', '.join(kinds)}")
        finding = event_summary(e, a)
        finding.update({
            "summary": f"{e.action.replace('_', ' ')} by {e.actor} on {e.host}: " + "; ".join(parts) + ".",
            "reasons": reasons, "anomaly_factors": a.anomaly_factors, "nlp_terms": a.nlp_terms, "linked": linked,
            "evidence": {"artifact": e.source_artifact, "line": e.attributes.get("line"), "sha256": e.source_hash},
            "attributes": {k: v for k, v in e.attributes.items() if k not in ("body", "line") and v not in ("", [], None)},
        })
        findings[e.event_id] = finding
    return findings
