import os
from triagebot.pipeline import run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
ALERTS = os.path.join(DATA, "sample_wazuh_alerts.json")


def _by_id(results):
    return {r.alert.alert_id: r for r in results}


def test_pipeline_runs_on_sample():
    results = run(ALERTS, DATA)
    assert len(results) == 36


def test_threat_intel_alert_escalates():
    results = _by_id(run(ALERTS, DATA))
    # external brute force from a known-bad (tor) IP
    r = results["1670000010"]
    assert r.enrichment.ti_match is True
    assert r.triage.decision == "ESCALATE"


def test_new_domain_admin_is_high_priority():
    results = _by_id(run(ALERTS, DATA))
    r = results["1670000007"]   # new account in Domain Admins on DC01
    assert r.triage.priority in ("P1", "P2")
    assert r.triage.decision in ("ESCALATE", "INVESTIGATE")


def test_low_level_internal_noise_auto_closes():
    results = _by_id(run(ALERTS, DATA))
    r = results["1670000013"]   # successful interactive logon, level 3, internal
    assert r.triage.decision == "AUTO_CLOSE"


def test_password_spray_is_correlated():
    results = _by_id(run(ALERTS, DATA))
    r = results["1670000001"]
    assert r.triage.correlated_count == 4   # four spray alerts, one source, one rule
