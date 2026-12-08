# Code walkthrough

A guided tour of how the bot is built, written so you can read the code, change it, and explain it. Python 3.10+, standard library only.

## 1. The big idea: a pipeline

Every alert moves through the same stages, and each stage is one small function or class:

```
load_alerts -> Enricher.enrich -> correlate -> score_alert -> decide -> apply_policy -> attach_briefs
```

`pipeline.py` is the only file that knows the order. Each stage takes data in and returns data out, so you can test a stage on its own. That separation is the most useful habit in this project.

## 2. Data first: dataclasses (`models.py`)

```python
@dataclass
class Triage:
    score: int = 0
    priority: str = "P4"
    decision: str = "MONITOR"
    reasons: list = field(default_factory=list)
```

- A **dataclass** is a class that mainly holds data. Python writes `__init__` for you.
- `= 0` and `= "P4"` are **defaults**, so `Triage()` works with no arguments.
- Lists use `field(default_factory=list)`. A plain `= []` would be shared by every instance, which is a classic bug.
- `TriagedAlert` bundles an `Alert`, its `Enrichment` and its `Triage`. Passing one bundle is cleaner than passing three variables around.

## 3. Lookups instead of if-chains (`score.py`)

```python
_CRIT_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 2}
w = _CRIT_WEIGHT.get(enr.asset_criticality.lower(), 0)
```

A **dictionary** maps a name to a number. `.get(key, 0)` returns `0` when the key is missing instead of crashing. Adding a new criticality level is one line, not a new `elif`.

Each score step also appends to `reasons`. That is why every decision can be explained: the code records the *why* at the moment it adds the points.

## 4. Decisions are rules in order (`triage.py`)

`decide()` is an `if / elif` ladder where the order is the logic: threat-intel first, then P1, then P2, and so on. After the ladder come **overrides** (a critical asset never auto-closes). Overrides come last so they can correct the ladder's answer.

## 5. Grouping with a dictionary of lists (`correlate.py`)

```python
buckets = defaultdict(list)
for a in alerts:
    buckets[(a.src_ip, a.rule_id)].append(a)
```

A tuple `(src_ip, rule_id)` is the key, so all alerts with the same source and rule land in one bucket. Inside each bucket, alerts within `window_seconds` of each other form a cluster.

## 6. Passing a function in (`analyst.py`)

```python
class LLMBriefer:
    def __init__(self, transport=gemini_transport):
        self.transport = transport
```

`transport` is a **function passed as an argument**. In production it calls the real API. In tests it is `lambda prompt: GOOD`, so the tests never touch the network. This pattern is called dependency injection and it is how you test code that talks to the outside world.

## 7. Never trust input (`analyst.py`)

Alert text can be written by an attacker, so the code:

1. **sanitises** it (`sanitize()` removes control characters and code fences and limits length),
2. puts it in a delimited block and tells the model to treat it as data,
3. **validates** the model's reply (`validate_brief()` checks the shape and keeps only allowed keys),
4. wraps the call in `try / except` and **falls back** to the offline template on any failure.

The most important line of the design is what is *not* there: nothing in the brief is ever copied into `triage.decision`.

## 8. Measuring it (`evaluate.py`)

The labels in `data/labeled_alerts.csv` say what an analyst would decide. `evaluate()` compares them with the bot's decision and computes:

- **accuracy**: how often they match exactly,
- **precision**: of the alerts the bot sent to a human, how many needed one,
- **recall**: of the alerts that needed a human, how many the bot sent.

Recall matters most for security: a missed real alert costs more than an extra look at a harmless one.

## 9. Tests are the safety net (`tests/`)

Run `pytest -q`. A good test names the behaviour it protects, for example `test_model_output_can_never_change_the_verdict`. Before you change any rule, run the tests, change one thing, run them again.

## Exercises

Do these in order. Each one touches a different part of the design.

1. **Add a criticality level.** Add `"informational": 0` to `_CRIT_WEIGHT` and a host with that level in `data/context.csv`. Run the bot and find it in the report.
2. **Add a playbook.** Add an entry for a new rule ID to `_PLAYBOOK` in `analyst.py`, add one alert that uses it, and check the brief.
3. **Change a threshold.** Lower the P2 boundary in `priority_for()` from 55 to 50. Run `python -m triagebot.evaluate` and note which alerts move and whether recall changes.
4. **Write a test first.** Write a test that says a failed VPN logon from a threat-intel IP must be at least `INVESTIGATE`. Watch it pass or fail, then fix the code if needed.
5. **Add a data source.** Add a `known_admin_hosts.csv`, load it in `enrich.py`, and lower the score for logons from those hosts. Add labelled alerts and re-run the evaluation to see whether it helps or hurts.

If a change makes the evaluation worse, that is a result, not a failure. Write down what you tried and what you learned.
