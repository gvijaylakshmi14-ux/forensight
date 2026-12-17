"""Tamper-evident chain-of-custody ledger.

Every entry stores the hash of the previous entry (a hash chain) and an Ed25519
signature over its own hash. Editing, deleting or re-ordering any entry breaks
verification. In a real deployment keep the private key off the analysis
machine (HSM/USB token) and publish the head hash to a second system.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class Ledger:
    def __init__(self, case_dir: str | Path):
        self.dir = Path(case_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "custody.jsonl"
        self.key_path = self.dir / "ledger.key"
        self.pub_path = self.dir / "ledger.pub"
        if self.key_path.exists():
            self._priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.key_path.read_text().strip()))
        else:
            self._priv = Ed25519PrivateKey.generate()
            raw = self._priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            self.key_path.write_text(raw.hex())
            self.key_path.chmod(0o600)
        pub = self._priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pub_path.write_text(pub.hex())
        self._head = GENESIS
        self._seq = 0
        for e in self.entries():
            self._head, self._seq = e["entry_hash"], e["seq"]

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    @staticmethod
    def _body(e: dict) -> dict:
        return {k: e[k] for k in ("seq", "timestamp", "actor", "action", "details", "prev_hash")}

    def append(self, actor: str, action: str, details: dict | None = None) -> dict:
        self._seq += 1
        body = {
            "seq": self._seq,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "actor": actor,
            "action": action,
            "details": details or {},
            "prev_hash": self._head,
        }
        h = hashlib.sha256(_canon(body)).hexdigest()
        entry = dict(body, entry_hash=h, signature=self._priv.sign(h.encode()).hex())
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        self._head = h
        return entry

    def verify(self) -> dict:
        return verify_file(self.path, self.pub_path)


def verify_file(ledger_path: str | Path, pub_path: str | Path) -> dict:
    ledger_path, pub_path = Path(ledger_path), Path(pub_path)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_path.read_text().strip()))
    entries = [json.loads(x) for x in ledger_path.read_text().splitlines() if x.strip()] if ledger_path.exists() else []
    prev = GENESIS
    for i, e in enumerate(entries):
        try:
            if e["seq"] != i + 1:
                return _bad(entries, i, "sequence number out of order (entry removed or reordered)")
            if e["prev_hash"] != prev:
                return _bad(entries, i, "previous-hash link broken")
            if hashlib.sha256(_canon(Ledger._body(e))).hexdigest() != e["entry_hash"]:
                return _bad(entries, i, "entry content does not match its hash (entry was edited)")
            pub.verify(bytes.fromhex(e["signature"]), e["entry_hash"].encode())
        except InvalidSignature:
            return _bad(entries, i, "signature invalid")
        except (KeyError, ValueError):
            return _bad(entries, i, "entry malformed")
        prev = e["entry_hash"]
    return {"ok": True, "entries": len(entries), "head": prev, "first_bad": None, "reason": None}


def _bad(entries, i, reason):
    return {"ok": False, "entries": len(entries), "head": None, "first_bad": i + 1, "reason": reason}
