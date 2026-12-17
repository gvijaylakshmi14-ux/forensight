# ForenSight (prototype)

Intelligent digital forensics and cybercrime investigation framework: Dissertation Part-II starting point.

It ingests mixed evidence (Linux auth log, Windows event export, web access log, network flows, e-mail, file-system timeline), normalises it into one schema, scores every event, links events across sources into incidents, explains each finding with a source file and line, writes a printable report, and records every step in a signed, hash-chained custody ledger.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m forensight demo            # simulate an attack, analyse it, print metrics
python -m forensight serve           # dashboard at http://127.0.0.1:8000  (click "Run demo case")
python -m pytest -q                  # 10 tests
python -m forensight analyze ./my_evidence --case-id CASE-42 --iocs feed.json
python -m forensight verify workspace/cases/DEMO-001
```

Outputs per case are in `workspace/cases/<case>/`: `report.html`, `results.json`, `events.json`, `custody.jsonl`, `evidence/` (read-only copies).

## Evidence file names (matched by pattern)

| Pattern | Type | Format |
|---|---|---|
| `*auth*.log` | auth | syslog lines (sshd, sudo, useradd) |
| `*winevent*.csv` | winevent | timestamp,host,event_id,user,process,parent_process,command_line,target,source_ip |
| `*access*.log` | web | Apache/nginx combined format |
| `*flows*.csv` | network | timestamp,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in,duration |
| `*mail*.jsonl` | email | one JSON per line: timestamp,from,to,subject,body,attachments,sender_ip |
| `*fs_timeline*.csv` | filesystem | timestamp,host,user,action,path,size,sha256 |

To use real artefacts, export them to these shapes first (for example `EvtxECmd`/`python-evtx` for Windows logs, Zeek or `tshark` for flows, Plaso/`fls` for file-system timelines). Adding a new source means one parser function in `parsers.py`.

## How it works

| Layer | File | What it does |
|---|---|---|
| Acquisition and integrity | `ingest.py`, `custody.py` | SHA-256, read-only copy, Ed25519-signed hash-chained ledger |
| Parsing | `parsers.py`, `schema.py` | Unified `Event` with line-level source reference |
| Analytics | `analytics.py`, `nlp.py`, `iocs.py` | 20 rules and aggregate detectors mapped to MITRE ATT&CK, IOC matching, IsolationForest per source, TF-IDF phishing classifier |
| Correlation | `correlate.py` | Links events sharing users, IPs, files, hashes or domains inside a time window, adds a corroboration bonus, clusters incidents, builds entity graph |
| Explanation and report | `explain.py`, `report.py` | Per-finding reasons, score components, linked events, evidence hash; printable HTML report |
| Evaluation | `evaluate.py` | Precision/recall/F1, ablations, keyword baseline, triage effort, ledger tamper tests |
| UI | `api.py`, `web/index.html` | FastAPI plus single-page dashboard |

Score: `S = min(1, R + 0.35·A + 0.30·N + 0.20·C)` (rules, anomaly, phishing language, cross-source corroboration). Events with `S >= 0.5` are flagged.

## Read this before quoting results

* The demo data is simulated by `simulate.py`, written by the same author as the rules. Near-perfect recall on it proves the pipeline works end to end, not that it will perform that way on real cases.
* The demo includes deliberate look-alikes (a nightly 130 MB backup, two Google Update tasks, a user opening the malicious attachment). They show up as false positives, which is the honest outcome.
* The phishing model is trained on a tiny synthetic corpus. Replace it with real phishing and benign e-mail corpora and report held-out results.
* The custody key is stored next to the ledger for convenience. In real use keep it on a separate device and publish the ledger head hash elsewhere.
* The IsolationForest baseline is fitted on the case itself, so a long-running attack can look normal. Fit baselines on clean reference data for real casework.
* Not covered yet: raw disk and memory image parsing (Sleuth Kit, Volatility), mobile and cloud sources, clock-skew correction, SHAP/LIME. Part-II work: add parsers that wrap those tools and emit the same `Event` schema.

Tested with Python 3.12.
