import os
from triagebot.pipeline import run
from triagebot.evaluate import evaluate, load_labels

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")


def _metrics():
    return evaluate(run(os.path.join(DATA, "sample_wazuh_alerts.json"), DATA),
                    load_labels(os.path.join(DATA, "labeled_alerts.csv")))


def test_every_sample_alert_has_a_label():
    m = _metrics()
    assert m["n"] == 36


def test_no_alert_that_needs_a_human_is_auto_closed():
    assert _metrics()["unsafe"] == []


def test_needs_human_recall_stays_high():
    assert _metrics()["recall"] >= 0.9


def test_mass_scanner_does_not_force_escalation():
    by_id = {r.alert.alert_id: r for r in run(os.path.join(DATA, "sample_wazuh_alerts.json"), DATA)}
    assert by_id["1670000012"].triage.decision != "ESCALATE"   # greynoise scanner
    assert by_id["1670000010"].triage.decision == "ESCALATE"   # tor exit brute force
