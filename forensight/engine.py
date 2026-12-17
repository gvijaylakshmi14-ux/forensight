from __future__ import annotations

from .analytics import score_events
from .config import AnalysisConfig
from .correlate import correlate
from .schema import Event


def analyze(events: list[Event], cfg: AnalysisConfig):
    an = score_events(events, cfg)
    corr = correlate(events, an, cfg)
    return an, corr
