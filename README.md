# SOC Alert Triage Bot

**AI-assisted Tier-1 triage for SIEM alerts, measured against analyst labels.** It ingests Wazuh-style alerts, enriches each one with the context an analyst would otherwise gather by hand (GeoIP, threat intelligence, asset and account criticality, MITRE ATT&CK mapping), scores the risk with a transparent rule engine, correlates bursts into single incidents, and decides a Tier-1 action — **escalate, investigate, monitor, or auto-close** — with a written reason for every call. Each alert also gets a short **analyst brief** (what happened, why it matters, what to check next), and the engine's decisions are **evaluated against 36 analyst-labelled alerts**.

Built as the automation layer on top of my [Home SOC Lab](https://github.com/abdurfwmy/home-soc-lab): that project builds the Wazuh SIEM and detects the attacks; this one triages the alerts the SIEM produces.

![Triage report](docs/triage_report.png)

---

## Why

A real SOC drowns in alerts. The slow, repetitive part of a Tier-1 analyst's job is the same for every alert: *look up the source IP, check if the account or host matters, see if it's known-bad, map it to ATT&CK, decide what to do.* This bot does that mechanically and consistently, so humans spend their time on the alerts that actually need judgement. On the bundled sample it takes **36 raw alerts down to 22 that need a human**, proposes closing the routine noise, and collapses a 4-alert password-spray burst into one incident.

## What it does

```
alerts.json ─► ingest ─► enrich ─► correlate ─► score ─► decide ─► approve ─► brief ─► report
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
- **Brief** — a structured analyst brief per alert: summary, why it matters, next steps, questions to answer. Offline by default; an optional language-model backend is available (see below).
- **Approve** — the bot only *proposes* auto-closes. Nothing is closed until an analyst approves that alert.
- **Report** — a console summary, a machine-readable `triage_results.jsonl`, and a styled HTML report.

## AI-assisted analyst briefs, with guardrails

Each alert gets a brief. By default it is built offline from the enrichment and a small playbook table, so the tool runs with no network and no key. An optional language-model backend writes the same brief:

```bash
export GEMINI_API_KEY=...            # optional
python -m triagebot --brief llm
```

Alert text can be attacker-controlled, so the model is treated as an untrusted helper:

1. **The model never decides.** Priority and action come from the rule engine. The brief is explanation only and is never read back into the verdict (there is a test that proves a model reply trying to downgrade an alert changes nothing).
2. **Alert fields are data, not instructions.** They are sanitised, length-limited and placed in a delimited block, and the prompt tells the model to ignore instructions found there.
3. **Output is validated.** The reply must be JSON with the expected keys and types, and only allow-listed keys are kept. Bad JSON, wrong types or a network error fall back to the offline template.

The language-model path is covered by tests using a stand-in transport; a live call needs your own API key.

## Human approval for closures

The bot proposes to auto-close routine alerts, but each one waits as `PENDING_APPROVAL` until an analyst approves it:

```bash
python -m triagebot --approve 1670000013,1670000016
```

## Evaluation

`python -m triagebot.evaluate` runs the engine on `data/labeled_alerts.csv` (the decision an analyst would make for each of 36 alerts, written independently of the scoring rules) and writes [`docs/evaluation.md`](docs/evaluation.md).

| Metric | Result |
|---|---|
| Exact decision match | 23 / 36 (64%) |
| "Needs a human" precision / recall | 86% / 95% |
| Alerts needing a human that were auto-closed | 0 |

The report lists every disagreement with the analyst's reasoning. Most misses are the line between ESCALATE and INVESTIGATE, which a score alone cannot judge without change-ticket or time-of-day context. The dataset is small and single-author, so treat it as a check on the logic rather than a benchmark.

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

Options: `--alerts`, `--data-dir`, `--out-dir`, `--window` (correlation seconds), `--min-priority` (P1–P4), `--brief` (off / template / llm), `--approve`.

## How the score works

The score is additive so it can be read off a report and defended in a handover:

| Factor | Points |
|---|---|
| Detection rule level (Wazuh 0–15) | `level × 3` |
| Asset criticality (critical / high / medium / low) | 25 / 15 / 7 / 2 |
| Account criticality (admin, service, user…) | 25 / 15 / 7 / 2 |
| Threat-intel hit on source IP | +30 (+10 for mass scanners) |
| External source IP | +10 |
| Heaviest ATT&CK tactic (Priv-Esc, Persistence, Cred-Access…) | +6 … +20 |

Bands: **P1 ≥ 80, P2 ≥ 55, P3 ≥ 30, P4 < 30.**

## Triage decisions

| Decision | When | Meaning |
|---|---|---|
| **ESCALATE** | threat-intel hit (other than a mass scanner), or P1 | hand to Tier 2 now |
| **INVESTIGATE** | P2, or a correlated burst (≥5) | a human should look today |
| **MONITOR** | P3 | keep an eye on it / correlate |
| **AUTO_CLOSE** | low-level internal noise | proposed for closure, applied only after analyst approval (never on a critical asset) |

## Sample output

```
============================================================
 SOC ALERT TRIAGE — 36 alerts processed
============================================================
 Priority : P1=12  P2=10  P3=7  P4=7
 Decision : ESCALATE=13  INVESTIGATE=9  MONITOR=7  AUTO_CLOSE=7
 Awaiting analyst approval to close: 7
------------------------------------------------------------
 [P1] ESCALATE    score=135  DC01   100102  Brute-force: repeated failed logons against a 
 [P1] ESCALATE    score=106  DC01   100140  New account added to Domain Admins group
 [P1] ESCALATE    score= 98  DC01   100130  Scheduled task created for persistence
 [P4] AUTO_CLOSE  score= 28  WS01   100160  Port scan detected against host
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
  analyst.py     analyst briefs: offline template + guarded LLM backend
  approval.py    human-approval gate for auto-closes
  evaluate.py    accuracy / precision / recall against labelled alerts
  report.py      console + HTML + JSONL output
  pipeline.py    wires the stages together
  cli.py         command-line entry point
data/            sample alerts, analyst labels, offline threat-intel / geoip / context
tests/           pytest suite
docs/            sample report, screenshot, evaluation, code walkthrough
```

## Tests

```bash
pip install pytest
pytest -q        # 29 passing
```

The suite covers scoring, enrichment, correlation, end-to-end decisions, the analyst-brief guardrails (prompt-injection and bad-output cases), the approval gate, and the evaluation.

## Roadmap

- Live enrichment connectors (AbuseIPDB / MISP, MaxMind GeoIP)
- Time-of-day and change-ticket context to sharpen ESCALATE vs INVESTIGATE
- A fresh labelled set to validate the engine on unseen alerts
- Pull alerts straight from the Wazuh Indexer API
- Push escalations to a ticketing system (TheHive / Jira)
- Replace the sample threat-intel list with a scheduled feed

## How the code works

A guided tour of every module, with exercises, is in [`docs/CODE_WALKTHROUGH.md`](docs/CODE_WALKTHROUGH.md).

## Author

**Abdurrahman Fawmy** — BSc (Hons) Cyber Security & Digital Forensics
[Portfolio](https://abdurfwmy.github.io) · [LinkedIn](https://linkedin.com/in/abdurfwmy) · [GitHub](https://github.com/abdurfwmy)

## License

MIT — see [LICENSE](LICENSE).
