"""Render triage results: console summary, machine-readable JSONL, and an HTML report."""
from __future__ import annotations
import html
import json
from collections import Counter

from .models import TriagedAlert

_PRIO_COLOR = {"P1": "#b00020", "P2": "#d9730d", "P3": "#b59a00", "P4": "#5f6b7a"}
_DECISION_COLOR = {
    "ESCALATE": "#b00020", "INVESTIGATE": "#d9730d",
    "MONITOR": "#2f6fb0", "AUTO_CLOSE": "#3f8f3f",
}


def console_summary(results: list[TriagedAlert]) -> str:
    prio = Counter(r.triage.priority for r in results)
    dec = Counter(r.triage.decision for r in results)
    lines = [
        "=" * 60,
        f" SOC ALERT TRIAGE — {len(results)} alerts processed",
        "=" * 60,
        " Priority : " + "  ".join(f"{p}={prio.get(p,0)}" for p in ("P1", "P2", "P3", "P4")),
        " Decision : " + "  ".join(f"{d}={dec.get(d,0)}"
                                    for d in ("ESCALATE", "INVESTIGATE", "MONITOR", "AUTO_CLOSE")),
        "-" * 60,
    ]
    pending = sum(1 for r in results if r.triage.status == "PENDING_APPROVAL")
    if pending:
        lines.insert(-1, f" Awaiting analyst approval to close: {pending}")
    for r in sorted(results, key=lambda x: -x.triage.score):
        a, t = r.alert, r.triage
        lines.append(f" [{t.priority}] {t.decision:<11} score={t.score:>3}  "
                     f"{a.agent_name:<6} {a.rule_id}  {a.description[:46]}")
    lines.append("=" * 60)
    return "\n".join(lines)


def write_jsonl(results: list[TriagedAlert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r.to_dict()) + "\n")


def write_html(results: list[TriagedAlert], path: str) -> None:
    prio = Counter(r.triage.priority for r in results)
    dec = Counter(r.triage.decision for r in results)
    cards = []
    for r in sorted(results, key=lambda x: -x.triage.score):
        a, e, t = r.alert, r.enrichment, r.triage
        reasons = "".join(f"<li>{html.escape(x)}</li>" for x in t.reasons)
        enr_bits = []
        if e.src_scope != "unknown":
            enr_bits.append(f"scope: {e.src_scope}")
        if e.geo_country:
            enr_bits.append(f"geo: {html.escape(str(e.geo_country))}")
        if e.geo_org:
            enr_bits.append(f"org: {html.escape(str(e.geo_org))}")
        if e.ti_match:
            enr_bits.append(f"<b style='color:#b00020'>TI: {html.escape(str(e.ti_category))}</b>")
        if e.asset_criticality:
            enr_bits.append(f"asset: {html.escape(str(e.asset_criticality))}")
        if e.account_criticality:
            enr_bits.append(f"account: {html.escape(str(e.account_criticality))}")
        brief_html = ""
        if r.brief:
            b = r.brief
            steps = "".join(f"<li>{html.escape(x)}</li>" for x in b.get("next_steps", []))
            brief_html = (f"<div class='brief'><b>Analyst brief</b> "
                          f"<span class='src'>({html.escape(b.get('source',''))})</span>"
                          f"<p>{html.escape(b.get('summary',''))}</p>"
                          f"<p>{html.escape(b.get('why_it_matters',''))}</p>"
                          f"<div class='nx'>Next steps</div><ul>{steps}</ul></div>")
        status_html = ""
        if t.status == "PENDING_APPROVAL":
            status_html = "<span class='status pend'>awaiting analyst approval to close</span>"
        elif t.status == "CLOSED_APPROVED":
            status_html = "<span class='status ok'>closed - approved</span>"
        mitre = ", ".join(html.escape(x) for x in (a.mitre_ids + a.mitre_techniques)) or "&mdash;"
        cards.append(f"""
        <div class="card">
          <div class="head">
            <span class="prio" style="background:{_PRIO_COLOR[t.priority]}">{t.priority}</span>
            <span class="dec" style="color:{_DECISION_COLOR[t.decision]}">{t.decision}</span>
            <span class="score">score {t.score}</span>
            {status_html}
            <span class="corr">{html.escape(t.correlation_id or '')} &times;{t.correlated_count}</span>
          </div>
          <div class="desc">{html.escape(a.description)}</div>
          <div class="meta">{a.agent_name or '&mdash;'} &middot; rule {a.rule_id} (lvl {a.rule_level})
             &middot; src {html.escape(str(a.src_ip))} &middot; user {html.escape(str(a.src_user))}
             &middot; ATT&amp;CK {mitre}</div>
          <div class="enr">{' &nbsp;|&nbsp; '.join(enr_bits)}</div>
          <ul class="reasons">{reasons}</ul>
          {brief_html}
        </div>""")

    summary = (" &nbsp; ".join(f"{p}: {prio.get(p,0)}" for p in ('P1','P2','P3','P4'))
               + " &nbsp;&nbsp;||&nbsp;&nbsp; "
               + " &nbsp; ".join(f"{d}: {dec.get(d,0)}"
                                 for d in ('ESCALATE','INVESTIGATE','MONITOR','AUTO_CLOSE')))
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>SOC Triage Report</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#0f1419;color:#e6e6e6;margin:0;padding:24px}}
 h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#8b98a5;font-size:13px;margin-bottom:16px}}
 .summary{{background:#161b22;border:1px solid #27313c;border-radius:8px;padding:12px 14px;font-size:14px;margin-bottom:18px}}
 .card{{background:#161b22;border:1px solid #27313c;border-radius:8px;padding:12px 14px;margin-bottom:10px}}
 .head{{display:flex;align-items:center;gap:12px;margin-bottom:6px}}
 .prio{{color:#fff;font-weight:700;border-radius:4px;padding:1px 8px;font-size:12px}}
 .dec{{font-weight:700;font-size:13px}} .score{{color:#8b98a5;font-size:12px}}
 .corr{{color:#5f6b7a;font-size:12px;margin-left:auto}}
 .desc{{font-size:14px;font-weight:600;margin:2px 0}}
 .meta{{color:#8b98a5;font-size:12px;margin-bottom:4px}}
 .enr{{font-size:12.5px;color:#c9d1d9;margin-bottom:6px}}
 .brief{{margin-top:8px;padding:8px 10px;background:#0f1419;border:1px solid #27313c;border-radius:6px;font-size:12.5px}}
 .brief p{{margin:4px 0;color:#c9d1d9}} .brief .src{{color:#5f6b7a;font-size:11px}}
 .brief .nx{{color:#8b98a5;font-size:11px;margin-top:4px;text-transform:uppercase}} .brief ul{{margin:2px 0 0;padding-left:18px}}
 .status{{font-size:11px;border-radius:4px;padding:1px 7px}} .status.pend{{background:#3a2e00;color:#e0b400}} .status.ok{{background:#12301a;color:#59c26e}}
 .reasons{{margin:0;padding-left:18px}} .reasons li{{font-size:12px;color:#aab4bf;margin-bottom:1px}}
</style></head><body>
 <h1>SOC Alert Triage Report</h1>
 <div class="sub">{len(results)} alerts processed &middot; sorted by risk score</div>
 <div class="summary">{summary}</div>
 {''.join(cards)}
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
