"""Human-approval step for automated closures.

The bot may *propose* to auto-close low-signal alerts, but nothing is closed until a
named analyst has approved that alert. This keeps a person accountable for the one
action that is hard to undo (dismissing an alert), while still removing the noise from
the queue.
"""
from __future__ import annotations

from .models import TriagedAlert


def apply_policy(results: list[TriagedAlert], approved_ids: set[str] | None = None) -> None:
    approved_ids = approved_ids or set()
    for r in results:
        if r.triage.decision == "AUTO_CLOSE":
            r.triage.status = "CLOSED_APPROVED" if r.alert.alert_id in approved_ids \
                              else "PENDING_APPROVAL"
        else:
            r.triage.status = "OPEN"
