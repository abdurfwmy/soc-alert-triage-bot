# SOC Alert Triage Bot

**Automated Tier-1 triage for SIEM alerts.** It ingests Wazuh-style alerts, enriches each one with the context an analyst would otherwise gather by hand (GeoIP, threat intelligence, asset and account criticality, MITRE ATT&CK mapping), scores the risk with a transparent rule engine, correlates bursts into single incidents, and decides a Tier-1 action — **escalate, investigate, monitor, or auto-close** — with a written reason for every call.

Built as the automation layer on top of my [Home SOC Lab](https://github.com/abdurfwmy/home-soc-lab): that project builds the Wazuh SIEM and detects the attacks; this one triages the alerts the SIEM produces.

![Triage report](docs/triage_report.png)

---

## Why

A real SOC drowns in alerts. The slow, repetitive part of a Tier-1 analyst's job is the same for every alert: *look up the source IP, check if the account or host matters, see if it's known-bad, map it to ATT&CK, decide what to do.* This bot does that mechanically and consistently, so humans spend their time on the alerts that actually need judgement. On the bundled sample it takes **15 raw alerts down to 9 that need a human**, auto-closing noise and collapsing a 4-alert password-spray burst into one incident.

## What it does

```
alerts.json ─► ingest ─► enrich ─► correlate ─► score ─► decide ─► report
                 │          │           │          │         │         │
             normalise   GeoIP +     group by   weighted   Tier-1   console +
             Wazuh      threat-intel  source/   risk score  action   HTML + JSONL
             events     + asset/acct  rule in    (+reasons) + reason
                        + ATT&CK      a window
```

- **Ingest** — parses a Wazuh `alerts.json` (JSON array *or* JSONL), tolerating missing fields.
- **Enrich** — offline lookups (so it runs with no network, safe for a lab):
  - source IP scope (internal/external), GeoIP country / ASN / org,
  - threat-intelligence match on the source IP,
  - asset and account criticality (a hit on the domain controller or a domain admin matters more),
  - MITRE ATT&CK technique and tactic.
- **Correlate** — groups alerts that share a source and rule within a time window, so a spray burst becomes one incident instead of twenty.
- **Score** — an additive, fully **explainable** risk score; every point added is recorded as a reason, so the decision is auditable rather than a black box.
- **Decide** — maps score + context to a Tier-1 action, with playbook-style overrides (a critical asset never auto-closes; a confirmed threat-intel hit always escalates).
- **Report** — a console summary, a machine-readable `triage_results.jsonl`, and a styled HTML report.

## Quick start

No third-party runtime dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/abdurfwmy/soc-alert-triage-bot.git
cd soc-alert-triage-bot

# run against the bundled sample alerts
python -m triagebot --alerts data/sample_wazuh_alerts.json --out-dir out
# or:
./run_demo.sh

# open out/triage_report.html for the full report
```

Point it at your own Wazuh alerts:

```bash
python -m triagebot --alerts /var/ossec/logs/alerts/alerts.json --min-priority P2
```

Options: `--alerts`, `--data-dir`, `--out-dir`, `--window` (correlation seconds), `--min-priority` (P1–P4).

## How the score works

The score is additive so it can be read off a report and defended in a handover:

| Factor | Points |
|---|---|
| Detection rule level (Wazuh 0–15) | `level × 3` |
| Asset criticality (critical / high / medium / low) | 25 / 15 / 7 / 2 |
| Account criticality (admin, service, user…) | 25 / 15 / 7 / 2 |
| Threat-intel hit on source IP | +30 |
| External source IP | +10 |
| Heaviest ATT&CK tactic (Priv-Esc, Persistence, Cred-Access…) | +6 … +20 |

Bands: **P1 ≥ 80, P2 ≥ 55, P3 ≥ 30, P4 < 30.**

## Triage decisions

| Decision | When | Meaning |
|---|---|---|
| **ESCALATE** | threat-intel hit, or P1 | hand to Tier 2 now |
| **INVESTIGATE** | P2, or a correlated burst (≥5) | a human should look today |
| **MONITOR** | P3 | keep an eye on it / correlate |
| **AUTO_CLOSE** | low-level internal noise | closed with an audit trail (never on a critical asset) |

## Sample output

```
============================================================
 SOC ALERT TRIAGE — 15 alerts processed
============================================================
 Priority : P1=9  P2=3  P3=2  P4=1
 Decision : ESCALATE=9  INVESTIGATE=3  MONITOR=2  AUTO_CLOSE=1
------------------------------------------------------------
 [P1] ESCALATE    score=135  DC01   100102  Brute-force from a Tor exit node (threat-intel)
 [P1] ESCALATE    score=106  DC01   100140  New account added to Domain Admins group
 [P1] ESCALATE    score= 91  DC01   100110  Kerberoasting: TGS-REQ with RC4 (svc_sql)
 [P2] INVESTIGATE score= 57  WS01   100120  Encoded PowerShell command executed
 [P4] AUTO_CLOSE  score= 18  WS01   100001  Successful interactive logon (internal noise)
============================================================
```

## Project structure

```
triagebot/
  ingest.py      normalise Wazuh alerts -> Alert objects
  enrich.py      GeoIP / threat-intel / asset / account / ATT&CK context (offline)
  correlate.py   group related alerts into incidents
  score.py       transparent additive risk scoring
  triage.py      decision engine (escalate / investigate / monitor / auto-close)
  report.py      console + HTML + JSONL output
  pipeline.py    wires the stages together
  cli.py         command-line entry point
data/            sample alerts + offline threat-intel / geoip / context
tests/           pytest suite
docs/            sample report + screenshot
```

## Tests

```bash
pip install pytest
pytest -q        # 11 passing
```

The suite covers the scoring bands, enrichment lookups, correlation, and the end-to-end triage decisions on the sample data.

## Roadmap

- Live enrichment connectors (AbuseIPDB / MISP, MaxMind GeoIP)
- Pull alerts straight from the Wazuh Indexer API
- Push escalations to a ticketing system (TheHive / Jira)
- Replace the sample threat-intel list with a scheduled feed

## Author

**Abdurrahman Fawmy** — BSc (Hons) Cyber Security & Digital Forensics
[Portfolio](https://abdurfwmy.github.io) · [LinkedIn](https://linkedin.com/in/abdurfwmy) · [GitHub](https://github.com/abdurfwmy)

## License

MIT — see [LICENSE](LICENSE).
