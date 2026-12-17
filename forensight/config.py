from __future__ import annotations

from dataclasses import dataclass, field

from .iocs import IocFeed, default_feed


@dataclass
class AnalysisConfig:
    use_rules: bool = True
    use_iocs: bool = True
    use_anomaly: bool = True
    use_nlp: bool = True
    use_correlation: bool = True
    threshold: float = 0.5            # final score needed to flag an event
    window_minutes: int = 20          # linking window for corroboration
    incident_window_minutes: int = 90 # gap allowed between flagged events of one incident
    max_local_degree: int = 60        # entity seen in more events than this inside a window is "generic"
    corroboration_min: float = 0.4    # neighbour must score this to count as corroboration
    iocs: IocFeed = field(default_factory=default_feed)

    def public(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k != "iocs"}
