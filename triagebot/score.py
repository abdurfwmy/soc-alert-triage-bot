"""Transparent, rule-based risk scoring.

The score is additive and fully explainable — every point added is recorded as a
reason, so an analyst can see *why* an alert was prioritised. This is deliberate:
a Tier-1 bot must be auditable, not a black box.
"""
from __future__ import annotations

from .models import Alert, Enrichment, Triage

_CRIT_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 2}

# Weight by the most severe ATT&CK tactic seen on the alert.
_TACTIC_WEIGHT = {
    "Credential Access": 15,
    "Privilege Escalation": 20,
    "Persistence": 18,
    "Lateral Movement": 18,
    "Defense Evasion": 12,
    "Execution": 10,
    "Discovery": 6,
}


def score_alert(alert: Alert, enr: Enrichment) -> Triage:
    score = 0
    reasons: list[str] = []

    # 1. Base signal strength from the detection rule (Wazuh level 0-15).
    base = alert.rule_level * 3
    score += base
    reasons.append(f"Rule level {alert.rule_level} (+{base})")

    # 2. Asset criticality — an alert on the domain controller matters more.
    if enr.asset_criticality:
        w = _CRIT_WEIGHT.get(enr.asset_criticality.lower(), 0)
        if w:
            score += w
            reasons.append(f"{enr.asset_criticality.title()} asset {alert.agent_name} (+{w})")

    # 3. Account criticality — admin / service accounts raise the stakes.
    if enr.account_criticality:
        w = _CRIT_WEIGHT.get(enr.account_criticality.lower(), 0)
        if w:
            score += w
            reasons.append(f"{enr.account_criticality.title()} account {alert.src_user} (+{w})")

    # 4. Threat-intel hit on the source IP.
    if enr.ti_match:
        score += 30
        reasons.append(f"Threat-intel hit ({enr.ti_category}) (+30)")

    # 5. External source is riskier than an internal one.
    if enr.src_scope == "external":
        score += 10
        reasons.append("External source IP (+10)")

    # 6. ATT&CK tactic weighting (take the heaviest tactic present).
    tactic_points = [(_TACTIC_WEIGHT.get(t, 0), t) for t in alert.mitre_tactics]
    if tactic_points:
        pts, tactic = max(tactic_points)
        if pts:
            score += pts
            reasons.append(f"ATT&CK tactic {tactic} (+{pts})")

    priority = priority_for(score)
    return Triage(score=score, priority=priority, reasons=reasons)


def priority_for(score: int) -> str:
    if score >= 80:
        return "P1"
    if score >= 55:
        return "P2"
    if score >= 30:
        return "P3"
    return "P4"
