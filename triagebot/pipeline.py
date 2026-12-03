"""Tie the stages together: ingest -> enrich -> correlate -> score -> decide."""
from __future__ import annotations

from .ingest import load_alerts
from .enrich import Enricher
from .score import score_alert
from .correlate import correlate
from .triage import decide
from .models import TriagedAlert


def run(alerts_path: str, data_dir: str, window_seconds: int = 300) -> list[TriagedAlert]:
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
    return results
