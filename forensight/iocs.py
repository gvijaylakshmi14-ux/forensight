"""Indicator-of-compromise (IOC) feeds.

The defaults below match the simulated scenario in simulate.py. In real use,
load your own threat-intelligence feed with IocFeed.from_json("feed.json").
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

# Harmless stand-in for a malware sample: just the hash of a text string.
MALWARE_SAMPLE_SHA256 = hashlib.sha256(b"simulated-malware-sample-svchosts").hexdigest()


@dataclass
class IocFeed:
    hashes: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)

    @classmethod
    def from_json(cls, path: str) -> "IocFeed":
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(
            {h.lower() for h in d.get("hashes", [])},
            set(d.get("ips", [])),
            {x.lower() for x in d.get("domains", [])},
        )


def default_feed() -> IocFeed:
    return IocFeed({MALWARE_SAMPLE_SHA256}, {"198.51.100.23"}, {"vit-helpdesk-secure.com"})
