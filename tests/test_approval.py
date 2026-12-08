import os
from triagebot.pipeline import run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
ALERTS = os.path.join(DATA, "sample_wazuh_alerts.json")


def test_auto_close_waits_for_approval_by_default():
    rs = run(ALERTS, DATA)
    closing = [r for r in rs if r.triage.decision == "AUTO_CLOSE"]
    assert closing and all(r.triage.status == "PENDING_APPROVAL" for r in closing)


def test_approved_alert_is_closed_others_stay_pending():
    rs = run(ALERTS, DATA, approved_ids={"1670000013"})
    by_id = {r.alert.alert_id: r for r in rs}
    assert by_id["1670000013"].triage.status == "CLOSED_APPROVED"
    others = [r for r in rs if r.triage.decision == "AUTO_CLOSE" and r.alert.alert_id != "1670000013"]
    assert others and all(r.triage.status == "PENDING_APPROVAL" for r in others)


def test_non_closing_alerts_are_open():
    rs = run(ALERTS, DATA)
    assert all(r.triage.status == "OPEN" for r in rs if r.triage.decision != "AUTO_CLOSE")
