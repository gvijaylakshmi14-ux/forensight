"""Unified evidence schema: every parser emits Event objects."""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

PARSER_VERSION = "0.1.0"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def is_private_ip(value: str) -> bool:
    """True only for internal ranges (RFC 1918, loopback, link-local).

    Documentation ranges such as 198.51.100.0/24 are treated as external on purpose:
    Python's ipaddress marks them "private", which would hide traffic in lab data.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL if net.version == ip.version)


def make_event_id(case_id: str, artifact: str, line: int) -> str:
    h = hashlib.sha1(f"{artifact}:{line}".encode()).hexdigest()[:8]
    return f"{case_id}-{h}"


@dataclass
class Event:
    event_id: str
    case_id: str
    source_type: str  # auth | winevent | web | network | email | filesystem
    source_artifact: str
    timestamp: datetime  # always timezone-aware UTC
    actor: str
    host: str
    action: str
    object: str
    attributes: dict = field(default_factory=dict)
    source_hash: str = ""
    parser_version: str = PARSER_VERSION
    confidence: float = 1.0

    @property
    def ref(self) -> str:
        return f"{self.source_artifact}:{self.attributes.get('line', '?')}"

    def entities(self) -> set[str]:
        out: set[str] = set()

        def add(kind: str, value) -> None:
            if value not in (None, "", "-"):
                out.add(f"{kind}:{str(value).lower()}")

        a = self.attributes
        if self.source_type == "email":
            for rcpt in a.get("to", []):
                add("user", rcpt.split("@")[0])
            add("domain", a.get("from_domain"))
            for d in a.get("url_domains", []):
                add("domain", d)
            for att in a.get("attachments", []):
                add("file", att)
        elif is_ip(self.actor):
            add("ip", self.actor)
        else:
            add("user", self.actor)
        add("host", self.host)
        for key in ("src_ip", "dst_ip", "ip", "sender_ip"):
            add("ip", a.get(key))
        add("hash", a.get("sha256"))
        add("file", a.get("path"))
        add("domain", a.get("domain"))
        return out

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "source_type": self.source_type,
            "source_artifact": self.source_artifact,
            "line": self.attributes.get("line"),
            "timestamp": self.timestamp.isoformat(),
            "actor": self.actor,
            "host": self.host,
            "action": self.action,
            "object": self.object,
            "attributes": {k: v for k, v in self.attributes.items() if k not in ("body",)},
            "source_hash": self.source_hash,
            "parser_version": self.parser_version,
            "confidence": self.confidence,
            "entities": sorted(self.entities()),
        }


def ip_entities(e: Event) -> set[str]:
    return {x.split(":", 1)[1] for x in e.entities() if x.startswith("ip:")}
