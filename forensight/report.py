"""Court-oriented HTML report generator (self-contained, printable)."""
from __future__ import annotations

from jinja2 import Environment, select_autoescape

TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ForenSight report {{ r.case_id }}</title>
<style>
 body{font:15px/1.55 Georgia,'Times New Roman',serif;color:#17212b;max-width:960px;margin:32px auto;padding:0 20px}
 h1{font-size:26px;margin:0 0 4px} h2{font-size:19px;margin:30px 0 8px;border-bottom:1px solid #c9d1d6;padding-bottom:4px}
 h3{font-size:16px;margin:18px 0 4px} .meta{color:#4d5b66;font-size:13px}
 table{border-collapse:collapse;width:100%;font:13px/1.4 'Segoe UI',Arial,sans-serif;margin:8px 0}
 th,td{border:1px solid #d5dbdd;padding:5px 7px;text-align:left;vertical-align:top} th{background:#eef1f2}
 code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
 .High{color:#b42318;font-weight:600}.Medium{color:#a15c07;font-weight:600}.Low{color:#4d5b66}
 .note{background:#f2f5f6;border-left:3px solid #0e6b73;padding:8px 12px;margin:10px 0;font-size:13px}
 @media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body>
<h1>Digital forensic analysis report</h1>
<div class="meta">Case {{ r.case_id }} · generated {{ r.generated_at }} · ForenSight {{ r.version }} · examiner: {{ r.examiner }}</div>

<h2>1. Summary</h2>
<p>{{ r.counts.events }} events were parsed from {{ r.evidence|length }} evidence files. {{ r.counts.flagged }} events were flagged
({{ '%.1f'|format(100*r.counts.flagged/r.counts.events) }}% of the evidence) and grouped into {{ r.incidents|length }} incident{{ '' if r.incidents|length==1 else 's' }}.
Chain of custody: <b>{{ 'verified' if r.custody.ok else 'FAILED' }}</b> ({{ r.custody.entries }} entries at report time).</p>
<div class="note">Automated findings are investigative leads, not conclusions. Each one cites its source file, line number and file hash so an examiner can check it against the original evidence.</div>

{% for inc in r.incidents %}
<h2>{{ loop.index + 1 }}. Incident {{ inc.id }}{{ ' (isolated finding)' if inc.isolated else '' }}</h2>
<p class="meta">{{ inc.start[:19] }} to {{ inc.end[:19] }} UTC · {{ inc.size }} events · hosts: {{ inc.hosts|join(', ') }} · sources: {{ inc.sources|join(', ') }} · peak score {{ inc.max_score }}</p>
{% for line in inc.narrative %}<p>{{ line }}</p>{% endfor %}
<h3>Attack stages observed</h3>
<table><tr><th>Stage</th><th>First seen (UTC)</th><th>Events</th><th>Hosts</th><th>Key finding</th></tr>
{% for s in inc.stages %}<tr><td>{{ s.tactic }}</td><td>{{ s.first[11:19] }}</td><td>{{ s.count }}</td><td>{{ s.hosts|join(', ') }}</td><td>{{ s.headline }}</td></tr>{% endfor %}</table>
<h3>Highest-scoring evidence</h3>
<table><tr><th>Time</th><th>Score</th><th>Event</th><th>Why it was flagged</th><th>Source</th></tr>
{% for f in inc.top %}<tr><td>{{ f.timestamp[11:19] }}</td><td class="{{ f.band }}">{{ f.score }}<br>{{ f.band }}</td>
<td>{{ f.action }} · {{ f.actor }} · {{ f.host }}<br><span class="mono">{{ f.object }}</span></td>
<td>{{ f.summary }}</td><td class="mono">{{ f.evidence.artifact }}:{{ f.evidence.line }}</td></tr>{% endfor %}</table>
{% endfor %}

<h2>{{ r.incidents|length + 2 }}. Evidence inventory</h2>
<table><tr><th>File</th><th>Type</th><th>Bytes</th><th>SHA-256</th></tr>
{% for e in r.evidence %}<tr><td>{{ e.file }}</td><td>{{ e.type }}</td><td>{{ e.bytes }}</td><td class="mono">{{ e.sha256 }}</td></tr>{% endfor %}</table>

<h2>{{ r.incidents|length + 3 }}. Method and limitations</h2>
<p>Evidence was hashed and copied read-only before analysis. Events were normalised into one schema, scored by detection rules, threat-intelligence matches,
an IsolationForest anomaly model per source and a phishing-language classifier, then linked across sources by shared users, hosts, IPs, files and hashes.
The score is S = min(1, R + 0.35·A + 0.30·N + 0.20·C) with R = rules, A = anomaly, N = phishing language, C = cross-source corroboration; events at or above {{ r.config.threshold }} are flagged.</p>
{% if r.metrics %}
<p>Measured on this case (simulated, ground truth known): precision {{ r.metrics.variants[0].precision }}, recall {{ r.metrics.variants[0].recall }}, F1 {{ r.metrics.variants[0].f1 }};
{{ r.metrics.variants[0].fp }} false positive{{ '' if r.metrics.variants[0].fp==1 else 's' }} and {{ r.metrics.variants[0].fn }} missed event{{ '' if r.metrics.variants[0].fn==1 else 's' }}.
Error rates on real cases will differ; report them with the findings.</p>{% endif %}
<ul>
<li>The anomaly and language models are trained on small, synthetic or per-case data and need validation on real corpora before casework use.</li>
<li>Clock skew between systems is not corrected; timestamps are shown as recorded, in UTC.</li>
<li>Scores rank leads for human review; they do not establish guilt or intent.</li>
</ul>
</body></html>"""

_env = Environment(autoescape=select_autoescape(default=True))


def render_report(results: dict) -> str:
    r = dict(results)
    findings = r["findings"]
    incs = []
    for inc in r["incidents"]:
        top = sorted((findings[i] for i in inc["event_ids"] if i in findings), key=lambda f: -f["score"])[:8]
        incs.append(dict(inc, top=top))
    r["incidents"] = incs
    return _env.from_string(TEMPLATE).render(r=_Obj(r))


class _Obj(dict):
    """Dict with attribute access so the template stays readable."""
    def __getattr__(self, k):
        v = self[k]
        if isinstance(v, dict) and not isinstance(v, _Obj):
            v = _Obj(v)
        return v
