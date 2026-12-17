"""Cross-source correlation, incident clustering and entity graph."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .analytics import Analysis
from .config import AnalysisConfig
from .schema import Event

KILL_CHAIN = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
              "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
STRONG = {"ip", "user", "hash", "domain", "file"}
SKIP_ENTITIES = {"user:system", "user:-"}


def _headline(e: Event, a: Analysis) -> str:
    if a.rules:
        top = max(a.rules, key=lambda h: h.weight)
        return f"{top.name}: {top.detail}"
    return f"Unusual {e.action.replace('_', ' ')} on {e.host}"


def correlate(events: list[Event], an: list[Analysis], cfg: AnalysisConfig) -> dict:
    n = len(events)
    adj: list[dict[int, str]] = [dict() for _ in range(n)]
    if cfg.use_correlation:
        window = timedelta(minutes=cfg.window_minutes)
        groups = defaultdict(list)
        for i, e in enumerate(events):
            for ent in e.entities():
                if ent.split(":", 1)[0] in STRONG and ent not in SKIP_ENTITIES:
                    groups[ent].append(i)
        for ent, idx in groups.items():
            if len(idx) < 2:
                continue
            ts = [events[i].timestamp for i in idx]
            hi = 0
            for a in range(len(idx)):
                hi = max(hi, a)
                while hi + 1 < len(idx) and ts[hi + 1] - ts[a] <= window:
                    hi += 1
                if hi - a > cfg.max_local_degree:
                    continue  # entity is too common in this window to be informative
                for b in range(a + 1, hi + 1):
                    adj[idx[a]].setdefault(idx[b], ent)
                    adj[idx[b]].setdefault(idx[a], ent)
    for i in range(n):
        srcs = {events[j].source_type for j in adj[i] if an[j].S0 >= cfg.corroboration_min}
        srcs.discard(events[i].source_type)
        an[i].C = min(1.0, len(srcs) / 2)
        an[i].S = min(1.0, an[i].S0 + 0.2 * an[i].C) if cfg.use_correlation else an[i].S0

    flagged = [i for i in range(n) if an[i].S >= cfg.threshold]
    parent = {i: i for i in flagged}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    gap = timedelta(minutes=cfg.incident_window_minutes)
    ents = defaultdict(list)
    for i in flagged:
        for ent in events[i].entities():
            if ent not in SKIP_ENTITIES:
                ents[ent].append(i)
    for idx in ents.values():
        if len(idx) > 300:
            continue
        for a, b in zip(idx, idx[1:]):
            if events[b].timestamp - events[a].timestamp <= gap:
                parent[find(a)] = find(b)
    comps = defaultdict(list)
    for i in flagged:
        comps[find(i)].append(i)
    incidents = [_summarise(sorted(c), events, an) for c in comps.values()]
    incidents.sort(key=lambda inc: (inc["isolated"], -inc["size"], -inc["max_score"]))
    for k, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{k:02d}"
    return {"adj": adj, "flagged": flagged, "incidents": incidents, "graph": _graph(flagged, events, an)}


def _summarise(idx: list[int], events: list[Event], an: list[Analysis]) -> dict:
    ev = [events[i] for i in idx]
    stages = {}
    for i in idx:
        t = an[i].tactic or "Unclassified"
        s = stages.setdefault(t, {"tactic": t, "first": events[i].timestamp, "last": events[i].timestamp, "count": 0,
                                  "hosts": set(), "best": i})
        s["first"], s["last"] = min(s["first"], events[i].timestamp), max(s["last"], events[i].timestamp)
        s["count"] += 1
        s["hosts"].add(events[i].host)
        if an[i].S > an[s["best"]].S:
            s["best"] = i
    stage_list = []
    for s in stages.values():
        stage_list.append({
            "tactic": s["tactic"], "first": s["first"].isoformat(), "last": s["last"].isoformat(), "count": s["count"],
            "hosts": sorted(s["hosts"]), "headline": _headline(events[s["best"]], an[s["best"]]),
            "event_id": events[s["best"]].event_id,
        })
    stage_list.sort(key=lambda s: s["first"])
    entry = events[idx[0]]
    start, end = ev[0].timestamp, ev[-1].timestamp
    sources = sorted({e.source_type for e in ev})
    hosts = sorted({e.host for e in ev})
    covered = [s["tactic"] for s in sorted(stage_list, key=lambda s: KILL_CHAIN.index(s["tactic"]) if s["tactic"] in KILL_CHAIN else 99)]
    narrative = [
        f"Between {start:%H:%M} and {end:%H:%M} UTC on {start:%Y-%m-%d}, {len(idx)} events across {len(sources)} evidence sources "
        f"and {len(hosts)} hosts were linked into one incident. Earliest activity: {_headline(entry, an[idx[0]])} (on {entry.host}, {entry.ref})."
    ]
    for s in stage_list:
        t = s["first"][11:19]
        narrative.append(f"{t} UTC, {s['tactic']}: {s['headline']} ({s['count']} event{'s' if s['count'] != 1 else ''}).")
    return {
        "event_ids": [e.event_id for e in ev], "size": len(idx), "start": start.isoformat(), "end": end.isoformat(),
        "max_score": round(max(an[i].S for i in idx), 3), "hosts": hosts, "sources": sources,
        "users": sorted({e.actor for e in ev if e.source_type in ("winevent", "auth", "filesystem")} - {"-", "SYSTEM"}),
        "ips": sorted({x.split(":", 1)[1] for e in ev for x in e.entities() if x.startswith("ip:")}),
        "tactics": covered, "stages": stage_list, "narrative": narrative, "isolated": len(idx) == 1,
    }


def _graph(flagged: list[int], events: list[Event], an: list[Analysis]) -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "label": ""})
    # A file hash is only worth drawing if it is a known-bad hash or shared by several flagged events.
    hash_use = defaultdict(int)
    ioc_hashes = set()
    for i in flagged:
        for x in events[i].entities():
            if x.startswith("hash:"):
                hash_use[x] += 1
                if any(h.rule == "R20" for h in an[i].rules):
                    ioc_hashes.add(x)

    def drawable(x: str) -> bool:
        kind = x.split(":", 1)[0]
        if kind not in {"user", "host", "ip", "hash", "domain"} or x in SKIP_ENTITIES:
            return False
        return kind != "hash" or x in ioc_hashes or hash_use[x] >= 2

    for i in flagged:
        ent = sorted(x for x in events[i].entities() if drawable(x))
        for x in ent:
            nd = nodes.setdefault(x, {"id": x, "type": x.split(":", 1)[0], "label": x.split(":", 1)[1], "score": 0.0, "count": 0})
            nd["score"] = max(nd["score"], round(an[i].S, 3))
            nd["count"] += 1
        for p in range(len(ent)):
            for q in range(p + 1, len(ent)):
                ed = edges[(ent[p], ent[q])]
                ed["count"] += 1
                ed["label"] = events[i].action
    keep = {k for k, _ in sorted(nodes.items(), key=lambda kv: (-kv[1]["score"], -kv[1]["count"]))[:45]}
    return {
        "nodes": [nodes[k] for k in keep],
        "edges": [{"source": a, "target": b, **v} for (a, b), v in edges.items() if a in keep and b in keep],
    }
