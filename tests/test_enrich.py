import os
from triagebot.models import Alert
from triagebot.enrich import Enricher, _is_internal

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def test_internal_detection():
    assert _is_internal("10.10.10.132")
    assert _is_internal("192.168.1.5")
    assert not _is_internal("185.220.101.47")
    assert not _is_internal("not-an-ip")


def test_threat_intel_and_geo_lookup():
    e = Enricher(DATA)
    a = Alert(alert_id="A1", timestamp="", rule_id="100102", rule_level=10,
              description="brute", agent_name="DC01", src_ip="185.220.101.47",
              src_user="administrator")
    enr = e.enrich(a)
    assert enr.src_scope == "external"
    assert enr.ti_match is True
    assert enr.geo_country == "Germany"
    assert enr.account_criticality == "critical"   # administrator


def test_internal_source_gets_lab_scope():
    e = Enricher(DATA)
    a = Alert(alert_id="A2", timestamp="", rule_id="100110", rule_level=12,
              description="kerb", agent_name="DC01", src_ip="10.10.10.132",
              src_user="svc_sql")
    enr = e.enrich(a)
    assert enr.src_scope == "internal"
    assert enr.ti_match is False
    assert enr.account_criticality == "high"       # svc_sql
