# Evaluation

The triage engine was run on **36 analyst-labelled alerts** (`data/labeled_alerts.csv`).

| Metric | Result |
|---|---|
| Exact decision match | **23/36 (64%)** |
| "Needs a human" precision | 86% |
| "Needs a human" recall | 95% |
| "Needs a human" F1 | 0.90 |
| Over-triaged (bot more severe than analyst) | 8 |
| Under-triaged (bot less severe than analyst) | 5 |
| Unsafe auto-closes (needed a human, closed anyway) | 0 |

## Confusion matrix

Rows are the analyst's decision, columns are the bot's.

| analyst \ bot | AUTO_CLOSE | MONITOR | INVESTIGATE | ESCALATE |
|---|---|---|---|---|
| **AUTO_CLOSE** | 6 | 1 | 0 | 0 |
| **MONITOR** | 1 | 5 | 2 | 1 |
| **INVESTIGATE** | 0 | 1 | 4 | 4 |
| **ESCALATE** | 0 | 0 | 3 | 8 |

## Where the bot disagrees

| Alert | Rule | Analyst | Bot | Why the analyst chose this |
|---|---|---|---|---|
| 1670000001 | 100101 Possible password spraying: single sou | ESCALATE | INVESTIGATE | Internal host spraying the domain controller |
| 1670000002 | 100101 Possible password spraying: single sou | ESCALATE | INVESTIGATE | Same spray incident |
| 1670000008 | 100130 Scheduled task created for persistence | INVESTIGATE | ESCALATE | Persistence task on the DC; may be an approved change |
| 1670000011 | 100150 Multiple failed RDP logons from extern | INVESTIGATE | ESCALATE | External RDP failures, known brute-force source |
| 1670000012 | 100160 Port scan detected against host | MONITOR | INVESTIGATE | Internet-wide scanner, background noise |
| 1670000018 | 100001 Successful interactive logon | MONITOR | INVESTIGATE | Privileged logon to the DC from the admin workstation; confirm it was expected |
| 1670000020 | 100170 Account lockout threshold reached | INVESTIGATE | ESCALATE | Lockout of the built-in administrator account needs a human |
| 1670000022 | 100160 Port scan detected against host | INVESTIGATE | MONITOR | Unknown internal host scanning the domain controller |
| 1670000024 | 100001 Successful interactive logon | AUTO_CLOSE | MONITOR | Expected service logon on the file server |
| 1670000025 | 100120 Encoded PowerShell command executed | ESCALATE | INVESTIGATE | A service account running encoded PowerShell is highly suspicious |
| 1670000027 | 100180 Failed VPN authentication from unrecog | INVESTIGATE | ESCALATE | Failed VPN logon from a known brute-force source |
| 1670000033 | 100160 Port scan detected against host | MONITOR | AUTO_CLOSE | Low-value internal scan against a workstation |
| 1670000035 | 100150 Multiple failed RDP logons from extern | MONITOR | ESCALATE | Admin mistyping from the admin workstation |

## Reading these numbers

- The dataset is small and was written by one person, so treat the percentages as a sanity check on the logic, not a production benchmark.
- Over-triage costs analyst time. Under-triage costs risk, so it is the one to reduce first.
- Several misses come from threat-intel hits that are internet-wide scanners: the engine treats any listed source as hostile. A source-category weight is the next improvement.
