"""Measure the triage engine against analyst-labelled alerts.

Usage:  python -m triagebot.evaluate

The labels in data/labeled_alerts.csv are the decision a Tier-1 analyst would make,
written down independently of the scoring rules. The report shows where the bot agrees,
where it over-triages (wastes analyst time) and where it under-triages (misses risk).
"""
from __future__ import annotations
import argparse
import csv
import os
from collections import Counter

from .pipeline import run

ORDER = {"AUTO_CLOSE": 0, "MONITOR": 1, "INVESTIGATE": 2, "ESCALATE": 3}
NEEDS_HUMAN = {"INVESTIGATE", "ESCALATE"}


def load_labels(path: str) -> dict[str, tuple[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["alert_id"]: (r["expected_decision"], r["rationale"]) for r in csv.DictReader(fh)}


def evaluate(results, labels) -> dict:
    rows = []
    for r in results:
        exp = labels.get(r.alert.alert_id)
        if exp:
            rows.append((r, exp[0], exp[1]))
    n = len(rows)
    exact = sum(1 for r, exp, _ in rows if r.triage.decision == exp)
    over = [(r, exp, why) for r, exp, why in rows if ORDER[r.triage.decision] > ORDER[exp]]
    under = [(r, exp, why) for r, exp, why in rows if ORDER[r.triage.decision] < ORDER[exp]]

    tp = sum(1 for r, exp, _ in rows if exp in NEEDS_HUMAN and r.triage.decision in NEEDS_HUMAN)
    fp = sum(1 for r, exp, _ in rows if exp not in NEEDS_HUMAN and r.triage.decision in NEEDS_HUMAN)
    fn = sum(1 for r, exp, _ in rows if exp in NEEDS_HUMAN and r.triage.decision not in NEEDS_HUMAN)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    # The costliest error: something an analyst should see was closed outright.
    unsafe = [(r, exp, why) for r, exp, why in rows
              if exp in NEEDS_HUMAN and r.triage.decision == "AUTO_CLOSE"]
    confusion = Counter((exp, r.triage.decision) for r, exp, _ in rows)
    return {"n": n, "exact": exact, "accuracy": exact / n if n else 0.0,
            "precision": precision, "recall": recall, "f1": f1,
            "over": over, "under": under, "unsafe": unsafe, "confusion": confusion, "rows": rows}


def to_markdown(m: dict) -> str:
    cls = ["AUTO_CLOSE", "MONITOR", "INVESTIGATE", "ESCALATE"]
    lines = [
        "# Evaluation",
        "",
        f"The triage engine was run on **{m['n']} analyst-labelled alerts** "
        "(`data/labeled_alerts.csv`).",
        "",
        "| Metric | Result |", "|---|---|",
        f"| Exact decision match | **{m['exact']}/{m['n']} ({m['accuracy']:.0%})** |",
        f"| \"Needs a human\" precision | {m['precision']:.0%} |",
        f"| \"Needs a human\" recall | {m['recall']:.0%} |",
        f"| \"Needs a human\" F1 | {m['f1']:.2f} |",
        f"| Over-triaged (bot more severe than analyst) | {len(m['over'])} |",
        f"| Under-triaged (bot less severe than analyst) | {len(m['under'])} |",
        f"| Unsafe auto-closes (needed a human, closed anyway) | {len(m['unsafe'])} |",
        "",
        "## Confusion matrix",
        "",
        "Rows are the analyst's decision, columns are the bot's.",
        "",
        "| analyst \\ bot | " + " | ".join(cls) + " |",
        "|---|" + "---|" * len(cls),
    ]
    for exp in cls:
        lines.append(f"| **{exp}** | " + " | ".join(str(m['confusion'].get((exp, c), 0)) for c in cls) + " |")
    lines += ["", "## Where the bot disagrees", "",
              "| Alert | Rule | Analyst | Bot | Why the analyst chose this |", "|---|---|---|---|---|"]
    for r, exp, why in sorted(m["over"] + m["under"], key=lambda x: x[0].alert.alert_id):
        lines.append(f"| {r.alert.alert_id} | {r.alert.rule_id} {r.alert.description[:38]} | "
                     f"{exp} | {r.triage.decision} | {why} |")
    lines += ["", "## Reading these numbers", "",
              "- The dataset is small and was written by one person, so treat the percentages as a "
              "sanity check on the logic, not a production benchmark.",
              "- Over-triage costs analyst time. Under-triage costs risk, so it is the one to reduce first.",
              "- The remaining misses are mostly ESCALATE-versus-INVESTIGATE boundaries and the lack of "
              "time-of-day or change-ticket context, which a score alone cannot know.",
              "",
              "## Change history", "",
              "| Version | Change | Exact match |", "|---|---|---|",
              "| v1 | Baseline scoring and decision rules | 22/36 (61%) |",
              "| v2 | Threat-intel category weighting: mass scanners no longer force an escalation | "
              f"{m['exact']}/{m['n']} ({m['accuracy']:.0%}) |",
              "",
              "v2 was measured on the same labelled set it was motivated by, so part of the gain is "
              "in-sample. A fresh labelled set is needed to confirm it.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data = os.path.join(here, "data")
    p = argparse.ArgumentParser(prog="triagebot.evaluate")
    p.add_argument("--alerts", default=os.path.join(data, "sample_wazuh_alerts.json"))
    p.add_argument("--labels", default=os.path.join(data, "labeled_alerts.csv"))
    p.add_argument("--data-dir", default=data)
    p.add_argument("--markdown", default=os.path.join(here, "docs", "evaluation.md"))
    args = p.parse_args(argv)
    m = evaluate(run(args.alerts, args.data_dir), load_labels(args.labels))
    os.makedirs(os.path.dirname(args.markdown), exist_ok=True)
    with open(args.markdown, "w", encoding="utf-8") as fh:
        fh.write(to_markdown(m))
    print(f"alerts={m['n']}  exact={m['exact']} ({m['accuracy']:.0%})  "
          f"precision={m['precision']:.0%}  recall={m['recall']:.0%}  "
          f"over={len(m['over'])}  under={len(m['under'])}  unsafe_autoclose={len(m['unsafe'])}")
    print(f"written: {args.markdown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
