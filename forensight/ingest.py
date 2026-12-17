"""Evidence ingestion: classify, hash, copy read-only, and log custody."""
from __future__ import annotations

import fnmatch
import hashlib
import shutil
from pathlib import Path

from .custody import Ledger

PATTERNS = [
    ("auth", "*auth*.log"),
    ("web", "*access*.log"),
    ("winevent", "*winevent*.csv"),
    ("network", "*flows*.csv"),
    ("email", "*mail*.jsonl"),
    ("filesystem", "*fs_timeline*.csv"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def classify(path: Path) -> str | None:
    name = path.name.lower()
    for kind, pat in PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return kind
    return None


def ingest_directory(src_dir: str | Path, case_dir: str | Path, ledger: Ledger, examiner: str = "examiner") -> list[dict]:
    src_dir, case_dir = Path(src_dir), Path(case_dir)
    dest = case_dir / "evidence"
    dest.mkdir(parents=True, exist_ok=True)
    items = []
    for f in sorted(p for p in src_dir.iterdir() if p.is_file()):
        kind = classify(f)
        if kind is None:
            ledger.append(examiner, "evidence_skipped", {"file": f.name, "reason": "unrecognised evidence type"})
            continue
        digest = sha256_file(f)
        target = dest / f.name
        if target.exists():
            target.chmod(0o644)
        shutil.copy2(f, target)
        target.chmod(0o444)  # read-only working copy
        if sha256_file(target) != digest:
            raise RuntimeError(f"copy of {f.name} does not match source hash")
        ledger.append(
            examiner,
            "evidence_acquired",
            {"file": f.name, "type": kind, "sha256": digest, "bytes": f.stat().st_size, "source": str(f)},
        )
        items.append({"file": f.name, "type": kind, "sha256": digest, "bytes": f.stat().st_size, "path": str(target)})
    return items
