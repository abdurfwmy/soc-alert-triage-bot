"""Core data structures passed through the triage pipeline."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Alert:
    """A single normalised alert, parsed from a Wazuh-style event."""
    alert_id: str
    timestamp: str
    rule_id: str
    rule_level: int
    description: str
    mitre_ids: list = field(default_factory=list)
    mitre_techniques: list = field(default_factory=list)
    mitre_tactics: list = field(default_factory=list)
    agent_name: str = ""
    agent_ip: str = ""
    src_ip: Optional[str] = None
    src_user: Optional[str] = None


@dataclass
class Enrichment:
    """Context added to an alert before it is scored."""
    src_scope: str = "unknown"            # internal | external | unknown
    geo_country: Optional[str] = None
    geo_asn: Optional[str] = None
    geo_org: Optional[str] = None
    ti_match: bool = False
    ti_category: Optional[str] = None
    ti_source: Optional[str] = None
    asset_criticality: Optional[str] = None
    account_criticality: Optional[str] = None
    notes: list = field(default_factory=list)


@dataclass
class Triage:
    """The bot's decision about an alert."""
    score: int = 0
    priority: str = "P4"                  # P1 (highest) .. P4
    decision: str = "MONITOR"             # ESCALATE | INVESTIGATE | MONITOR | AUTO_CLOSE
    reasons: list = field(default_factory=list)
    correlation_id: Optional[str] = None
    correlated_count: int = 1
    status: str = "OPEN"                  # OPEN | PENDING_APPROVAL | CLOSED_APPROVED


@dataclass
class TriagedAlert:
    """An alert bundled with its enrichment and triage verdict (the pipeline output)."""
    alert: Alert
    enrichment: Enrichment
    triage: Triage
    brief: Optional[dict] = None          # analyst brief (explanation only, never a verdict)

    def to_dict(self) -> dict:
        return {
            "alert": asdict(self.alert),
            "enrichment": asdict(self.enrichment),
            "triage": asdict(self.triage),
            "brief": self.brief,
        }
