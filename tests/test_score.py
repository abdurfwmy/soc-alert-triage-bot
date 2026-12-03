from triagebot.models import Alert, Enrichment
from triagebot.score import score_alert, priority_for


def _alert(level=10, tactics=("Credential Access",)):
    return Alert(alert_id="A1", timestamp="", rule_id="100101", rule_level=level,
                 description="test", mitre_tactics=list(tactics),
                 agent_name="DC01", src_user="svc_sql")


def test_priority_bands():
    assert priority_for(85) == "P1"
    assert priority_for(60) == "P2"
    assert priority_for(35) == "P3"
    assert priority_for(10) == "P4"


def test_threat_intel_and_criticality_raise_score():
    base = score_alert(_alert(), Enrichment())
    enriched = score_alert(_alert(), Enrichment(
        ti_match=True, ti_category="tor", src_scope="external",
        asset_criticality="critical", account_criticality="high"))
    assert enriched.score > base.score
    assert enriched.priority == "P1"
    assert any("Threat-intel" in r for r in enriched.reasons)


def test_reasons_are_explainable():
    t = score_alert(_alert(), Enrichment(asset_criticality="critical"))
    # every scored component leaves an audit reason
    assert any("Rule level" in r for r in t.reasons)
    assert any("Critical asset" in r for r in t.reasons)
