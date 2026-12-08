"""Command-line entry point:  python -m triagebot --alerts data/sample_wazuh_alerts.json"""
from __future__ import annotations
import argparse
import os
import sys

from .pipeline import run
from .report import console_summary, write_html, write_jsonl


def main(argv=None) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_data = os.path.join(here, "data")

    p = argparse.ArgumentParser(prog="triagebot", description="Automated Tier-1 SOC alert triage.")
    p.add_argument("--alerts", default=os.path.join(default_data, "sample_wazuh_alerts.json"),
                   help="Path to Wazuh-style alerts (JSON array or JSONL).")
    p.add_argument("--data-dir", default=default_data,
                   help="Directory holding threat_intel.csv, geoip_lite.csv, context.csv.")
    p.add_argument("--out-dir", default=os.path.join(here, "out"),
                   help="Where to write the HTML report and JSONL results.")
    p.add_argument("--window", type=int, default=300,
                   help="Correlation window in seconds (default 300).")
    p.add_argument("--min-priority", choices=["P1", "P2", "P3", "P4"], default="P4",
                   help="Only report alerts at or above this priority.")
    p.add_argument("--brief", choices=["off", "template", "llm"], default="template",
                   help="Analyst brief per alert: offline template (default), llm (needs GEMINI_API_KEY), or off.")
    p.add_argument("--approve", default="",
                   help="Comma-separated alert IDs whose auto-close an analyst has approved.")
    args = p.parse_args(argv)

    if not os.path.exists(args.alerts):
        print(f"error: alerts file not found: {args.alerts}", file=sys.stderr)
        return 2

    approved = {x.strip() for x in args.approve.split(",") if x.strip()}
    results = run(args.alerts, args.data_dir, window_seconds=args.window,
                  brief_mode=args.brief, approved_ids=approved)

    order = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
    cutoff = order[args.min_priority]
    results = [r for r in results if order[r.triage.priority] <= cutoff]

    os.makedirs(args.out_dir, exist_ok=True)
    html_path = os.path.join(args.out_dir, "triage_report.html")
    jsonl_path = os.path.join(args.out_dir, "triage_results.jsonl")
    write_html(results, html_path)
    write_jsonl(results, jsonl_path)

    print(console_summary(results))
    print(f"\nHTML report : {html_path}")
    print(f"JSONL output: {jsonl_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
