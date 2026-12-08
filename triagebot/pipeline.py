"""Tie the stages together: ingest -> enrich -> correlate -> score -> decide."""
from __future__ import annotations

from .ingest import load_alerts
from .enrich import Enricher
from .score import score_alert
from .correlate import correlate
from .triage import decide
from .models import TriagedAlert
from .analyst import attach_briefs
from .approval import apply_policy


def run(alerts_path: str, data_dir: str, window_seconds: int = 300,
        brief_mode: str = "off", approved_ids: set | None = None,
        llm_transport=None) -> list[TriagedAlert]:
    alerts = load_alerts(alerts_path)
    enricher = Enricher(data_dir)
    corr = correlate(alerts, window_seconds=window_seconds)

    results: list[TriagedAlert] = []
    for alert in alerts:
        enr = enricher.enrich(alert)
        triage = score_alert(alert, enr)
        c = corr.get(alert.alert_id)
        if c:
            triage.correlation_id = c["correlation_id"]
            triage.correlated_count = c["count"]
        triage = decide(alert, enr, triage)
        results.append(TriagedAlert(alert=alert, enrichment=enr, triage=triage))
    apply_policy(results, approved_ids)            # closures need a human approval
    attach_briefs(results, brief_mode, llm_transport)   # explanation only, never changes the verdict
    return results
