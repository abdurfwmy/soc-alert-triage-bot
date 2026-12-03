"""Enrich alerts with context an analyst would otherwise gather by hand.

All lookups are offline (local CSV files) so the bot runs with no network access,
which makes it safe to demo in a lab. In production the same functions would call
a GeoIP service and a threat-intel feed (e.g. MISP, AbuseIPDB).
"""
from __future__ import annotations
import csv
import ipaddress
import os

from .models import Alert, Enrichment

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_NETS)


class Enricher:
    def __init__(self, data_dir: str):
        self.threat_intel = self._load_ti(os.path.join(data_dir, "threat_intel.csv"))
        self.geoip = self._load_csv(os.path.join(data_dir, "geoip_lite.csv"), key="ip")
        self.context = self._load_csv(os.path.join(data_dir, "context.csv"), key="entity")

    @staticmethod
    def _load_csv(path: str, key: str) -> dict:
        out = {}
        if not os.path.exists(path):
            return out
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                out[row[key].strip().lower()] = row
        return out

    @staticmethod
    def _load_ti(path: str) -> dict:
        out = {}
        if not os.path.exists(path):
            return out
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                out[row["ip"].strip()] = row
        return out

    def _context_for(self, name: str | None) -> dict | None:
        if not name:
            return None
        return self.context.get(name.strip().lower())

    def enrich(self, alert: Alert) -> Enrichment:
        e = Enrichment()
        ip = alert.src_ip

        if ip:
            if _is_internal(ip):
                e.src_scope = "internal"
                e.geo_country = "Internal (RFC1918)"
                e.notes.append(f"Source {ip} is on an internal/lab subnet")
            else:
                e.src_scope = "external"
                geo = self.geoip.get(ip)
                if geo:
                    e.geo_country = geo.get("country")
                    e.geo_asn = geo.get("asn")
                    e.geo_org = geo.get("org")
                else:
                    e.geo_country = "Unknown"

            ti = self.threat_intel.get(ip)
            if ti:
                e.ti_match = True
                e.ti_category = ti.get("category")
                e.ti_source = ti.get("source")
                e.notes.append(f"Source {ip} on threat-intel list ({e.ti_category})")

        # asset (the host the alert fired on) and account context
        asset = self._context_for(alert.agent_name)
        if asset:
            e.asset_criticality = asset.get("criticality")
        account = self._context_for(alert.src_user)
        if account:
            e.account_criticality = account.get("criticality")
            if account.get("notes"):
                e.notes.append(account["notes"])

        return e
