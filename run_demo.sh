#!/usr/bin/env bash
# Run the triage bot against the bundled sample Wazuh alerts.
set -e
cd "$(dirname "$0")"
python -m triagebot --alerts data/sample_wazuh_alerts.json --out-dir out
echo
echo "Open out/triage_report.html to view the full report."
