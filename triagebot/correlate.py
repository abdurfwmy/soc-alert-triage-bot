"""Group related alerts so analysts triage incidents, not raw events.

Alerts that share a source IP and rule within a short window are almost always one
activity (e.g. a password-spray burst). Collapsing them cuts alert fatigue — the
single biggest problem in a real SOC.
"""
from __future__ import annotations
from collections import defaultdict
from datetime import datetime

from .models import Alert


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    ts = ts.replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def correlate(alerts: list[Alert], window_seconds: int = 300) -> dict[str, dict]:
    """Return {alert_id: {"correlation_id": str, "count": int}}."""
    buckets: dict[tuple, list[Alert]] = defaultdict(list)
    for a in alerts:
        buckets[(a.src_ip, a.rule_id)].append(a)

    result: dict[str, dict] = {}
    cid = 0
    for (src_ip, rule_id), group in buckets.items():
        group.sort(key=lambda a: _parse_ts(a.timestamp) or datetime.min)
        clusters: list[list[Alert]] = []
        for a in group:
            placed = False
            ts = _parse_ts(a.timestamp)
            for cluster in clusters:
                last = _parse_ts(cluster[-1].timestamp)
                if ts and last and abs((ts - last).total_seconds()) <= window_seconds:
                    cluster.append(a)
                    placed = True
                    break
            if not placed:
                clusters.append([a])
        for cluster in clusters:
            cid += 1
            corr = f"C{cid:04d}"
            for a in cluster:
                result[a.alert_id] = {"correlation_id": corr, "count": len(cluster)}
    return result
