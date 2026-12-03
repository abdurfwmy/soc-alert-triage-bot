"""Load and normalise Wazuh-style alerts into Alert objects.

Accepts either a JSON array of alert objects or newline-delimited JSON (JSONL),
which is how Wazuh writes alerts.json. Missing fields are tolerated so a malformed
alert never crashes the pipeline.
"""
from __future__ import annotations
import json
from typing import Iterable

from .models import Alert


def _load_raw(path: str) -> list:
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        return []
    # JSON array?
    if text.lstrip().startswith("["):
        return json.loads(text)
    # otherwise treat as JSONL (one alert per line)
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _dig(d: dict, *keys, default=None):
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def normalise(raw: dict, index: int) -> Alert:
    rule = raw.get("rule", {}) or {}
    agent = raw.get("agent", {}) or {}
    data = raw.get("data", {}) or {}
    mitre = rule.get("mitre", {}) or {}

    src_ip = data.get("srcip") or _dig(data, "win", "eventdata", "ipAddress")
    src_user = (
        data.get("srcuser")
        or _dig(data, "win", "eventdata", "targetUserName")
        or _dig(data, "win", "eventdata", "subjectUserName")
    )

    return Alert(
        alert_id=str(raw.get("id") or raw.get("alert_id") or f"A{index:04d}"),
        timestamp=str(raw.get("timestamp", "")),
        rule_id=str(rule.get("id", "")),
        rule_level=int(rule.get("level", 0) or 0),
        description=str(rule.get("description", "")),
        mitre_ids=list(mitre.get("id", []) or []),
        mitre_techniques=list(mitre.get("technique", []) or []),
        mitre_tactics=list(mitre.get("tactic", []) or []),
        agent_name=str(agent.get("name", "")),
        agent_ip=str(agent.get("ip", "")),
        src_ip=src_ip,
        src_user=src_user,
    )


def load_alerts(path: str) -> list[Alert]:
    return [normalise(raw, i) for i, raw in enumerate(_load_raw(path))]
