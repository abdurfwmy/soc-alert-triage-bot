"""Decision engine: turn a score + context into a Tier-1 action with a reason.

Decisions mirror a real playbook:
  ESCALATE     -> hand to Tier 2 now (confirmed-bad or high-value target)
  INVESTIGATE  -> a human should look today
  MONITOR      -> keep an eye on it / likely part of a known pattern
  AUTO_CLOSE   -> low-signal noise that can be closed with an audit trail
"""
from __future__ import annotations

from .models import Alert, Enrichment, Triage
from .score import TI_NOISE_CATEGORIES


def decide(alert: Alert, enr: Enrichment, triage: Triage) -> Triage:
    reasons = list(triage.reasons)
    decision = "MONITOR"

    if enr.ti_match and (enr.ti_category or "").lower() not in TI_NOISE_CATEGORIES:
        decision = "ESCALATE"
        reasons.append("Source on threat-intel list — escalate to Tier 2")
    elif triage.priority == "P1":
        decision = "ESCALATE"
        reasons.append("P1 priority — escalate to Tier 2")
    elif triage.priority == "P2":
        decision = "INVESTIGATE"
        reasons.append("P2 priority — assign for investigation")
    elif triage.priority == "P3":
        decision = "MONITOR"
        reasons.append("P3 priority — monitor / correlate")
    else:  # P4
        if alert.rule_level <= 5 and enr.src_scope != "external" and not enr.ti_match:
            decision = "AUTO_CLOSE"
            reasons.append("Low-level internal noise — auto-closed with audit trail")
        else:
            decision = "MONITOR"

    # A critical asset never auto-closes, regardless of score.
    if decision == "AUTO_CLOSE" and (enr.asset_criticality or "").lower() == "critical":
        decision = "INVESTIGATE"
        reasons.append("Overridden: alert touches a critical asset — do not auto-close")

    # A tight correlation cluster is a burst — worth a human even at P3.
    if triage.correlated_count >= 5 and decision == "MONITOR":
        decision = "INVESTIGATE"
        reasons.append(f"Correlated burst of {triage.correlated_count} alerts — investigate")

    triage.decision = decision
    triage.reasons = reasons
    return triage
