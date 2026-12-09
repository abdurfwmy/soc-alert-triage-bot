"""A low-weight 'scanning' threat-intel hit must never hide an alert on an important asset."""
import pytest

from triagebot.models import Alert, Enrichment
from triagebot.score import score_alert
from triagebot.triage import decide


def run(level, asset, account=None):
    alert = Alert("x", "t", "r", level, "d", agent_name="H", src_ip="1.2.3.4")
    enr = Enrichment(src_scope="external", ti_match=True, ti_category="scanning",
                     asset_criticality=asset, account_criticality=account)
    return decide(alert, enr, score_alert(alert, enr)).decision


@pytest.mark.parametrize("asset", ["high", "critical"])
def test_scanner_hit_on_important_asset_is_not_just_monitored(asset):
    assert run(7, asset) in ("INVESTIGATE", "ESCALATE")


def test_scanner_hit_on_critical_asset_with_critical_context_escalates():
    assert run(7, "critical", "high") == "ESCALATE"


def test_scanner_hit_on_unimportant_asset_stays_monitor():
    assert run(7, "low") == "MONITOR"
