"""Vendor Price Audit — Interactive Web Dashboard (Member 4 Deliverable).

Faithfully styled after the dark-mode Vendor Price Audit design (#0b0b0b bg,
#141414/#1a1a1a surfaces, #f3eeea text, #c98a9b primary, Instrument Sans,
tabular numerals) with a built-in light-mode toggle matching the original
#f5f6f7 / #c2410c palette.

Zero mandatory third-party dependencies — runs on Python 3.9+ (including 3.15)
using stdlib ThreadingHTTPServer, wired directly to the live screening engine,
Hindsight memory layer, dispute email generator, and RBAC/audit security layer.

Run:
    python dashboard.py
    python dashboard.py --port 8500 --data data/full --output reports
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from amendment_review import analyze_amendments
from CYBERSECURITY.access_control import ROLE_PERMISSIONS, check_permission
from CYBERSECURITY.approval_workflow import generate_finding_id, load_approvals, review_finding
from CYBERSECURITY.audit_logger import LOG_FILE, log_event, verify_logs
from CYBERSECURITY.evidence_generator import generate_evidence
from CYBERSECURITY.integrity_check import baseline_path_for, verify_contract
from data_loader import load_datasets
from data_standardizer import StandardizationError, standardize_datasets
from data_validator import validate_datasets
from discrepancy_engine import analyze_discrepancies
from dispute_email import generate_dispute_email, load_disputes, save_disputes
from hindsight_memory import HindsightMemory, load_dotenv
from metrics import build_vendor_detail, build_vendor_evidence_packet, compute_enriched_data, load_workspace_snapshot
from report_generator import generate_reports
from state_store import (
    add_month_plan_session,
    get_notification_state,
    get_scan_state,
    load_month_plan_state,
    record_scan_state,
    update_month_plan_goal,
    update_month_plan_session,
    update_notification_state,
)

load_dotenv()
PROJECT_ROOT = Path(__file__).resolve().parent


def _read_audit_entries(limit: int = 60) -> list[dict[str, Any]]:
    if not LOG_FILE.is_file():
        return []
    entries = []
    try:
        lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
        for line in reversed(lines[-limit:]):
            if line.strip():
                entries.append(json.loads(line))
    except (OSError, json.JSONDecodeError):
        return []
    return entries


def _execute_trend_scan(data_dir: Path, output_dir: Path, trigger: str = "manual", nightly_enabled: bool | None = None) -> dict[str, Any]:
    """Run a full contract/invoice/cumulative-drift scan, regenerate evidence, and persist scan metadata."""
    t0 = time.time()
    datasets = load_datasets(data_dir)
    standardized = standardize_datasets(datasets)
    findings = analyze_discrepancies(standardized)
    findings.extend(analyze_amendments(datasets.get("amendments", []), standardized.get("contracts", [])))
    out = generate_reports(findings, output_dir)
    generate_evidence(out)
    mem = HindsightMemory()
    mem.sync_operational_data(
        standardized.get("contracts", []),
        standardized.get("invoices", []),
        findings,
        datasets.get("amendments", []),
    )
    snap = load_workspace_snapshot(data_dir, output_dir)
    enr = compute_enriched_data(snap)
    drifts = sum(1 for f in findings if f.get("category") == "cumulative_price_drift")
    scan = record_scan_state(
        output_dir,
        duration_ms=int((time.time() - t0) * 1000),
        findings_count=len(findings),
        drifts_count=drifts,
        fair_changes_count=len(enr["fair_changes"]),
        trigger=trigger,
        nightly_enabled=nightly_enabled,
    )
    log_event("scheduler" if trigger == "nightly" else "dashboard", "TREND_SCAN_COMPLETED", {
        "trigger": trigger,
        "findings": len(findings),
        "drifts": drifts,
        "fair_changes": len(enr["fair_changes"]),
    })
    return scan


def _build_default_month_plan(enriched: dict[str, Any]) -> dict[str, Any]:
    """Build a realistic actionable review plan seed from real open high-severity alerts."""
    top_vendors = [v for v in enriched["vendors"] if v["open_overcharge_usd"] > 0][:6]
    high_alerts = [a for a in enriched["alerts"] if a.get("severity") == "high" and a.get("status") == "open"]
    total_open = sum(v["open_overcharge_usd"] for v in top_vendors) or enriched["summary"]["open_overcharge_usd"]
    recovered = enriched["summary"]["recovered_usd"]

    session_groups = [
        ("Week 1", "Completed", True, [
            ("SES-W1-1", "Tue", "Verify SHA-256 contract baseline & sync Hindsight memory", "done"),
            ("SES-W1-2", "Thu", f"Screen {enriched['summary']['total_invoices']} historical invoices across {enriched['summary']['total_contracts']} contracts", "done"),
            ("SES-W1-3", "Fri", "Isolate legitimate CPI & unit-conversion shifts", "done"),
        ], round(recovered * 0.25, 2)),
        ("Week 2", "Completed", True, [
            ("SES-W2-1", "Tue", "Review amendment notice violations & unsigned proposals", "done"),
            ("SES-W2-2", "Thu", "Inspect cumulative price drift patterns", "done"),
            ("SES-W2-3", "Fri", "Prepare hashed evidence packets for disputes", "done"),
        ], round(recovered * 0.45, 2)),
        ("Week 3", "Current", False, [
            ("SES-W3-1", "Tue", f"Review top {min(4, len(high_alerts))} high-severity price-lock breaches", "today"),
            ("SES-W3-2", "Thu", f"Send dispute notices for {top_vendors[0]['name'] if top_vendors else 'top vendor'}", "planned"),
            ("SES-W3-3", "Fri", "Escalate unpermitted fees & shipping term shifts", "planned"),
        ], round(total_open * 0.42, 2)),
        ("Week 4", "Upcoming", False, [
            ("SES-W4-1", "Tue", "Follow up on pending vendor replies & credit notes", "planned"),
            ("SES-W4-2", "Thu", "Audit FX & incoterm mismatches", "planned"),
            ("SES-W4-3", "Fri", "Export monthly recovery & audit log report for CFO", "planned"),
        ], round(total_open * 0.33, 2)),
    ]
    weeks = [
        {
            "label": w[0],
            "status": w[1],
            "completed": w[2],
            "sessions": [{"session_id": sid, "day": d, "task": t, "state": st} for sid, d, t, st in w[3]],
            "amount_usd": w[4],
        }
        for w in session_groups
    ]
    return {
        "goal_usd": round(max(recovered + total_open * 0.6, 5000.0), 2),
        "recovered_usd": round(recovered, 2),
        "expected_remaining_usd": round(total_open * 0.75, 2),
        "next_session": {
            "when": "Today, 14:00 – 14:30",
            "summary": (
                f"Review {min(4, len(high_alerts))} high-severity alerts across "
                f"{', '.join(v['name'] for v in top_vendors[:3]) or 'flagged vendors'}."
            ),
            "amount_at_stake_usd": round(sum(float(a.get("overcharge_usd") or 0) for a in high_alerts[:4]), 2),
        },
        "weeks": weeks,
    }


def _build_notifications(
    enriched: dict[str, Any],
    disputes: list[dict[str, Any]],
    audit_entries: list[dict[str, Any]],
    output_dir: Path,
) -> dict[str, Any]:
    pref = get_notification_state(output_dir)
    read_ids = set(pref.get("read_ids") or [])
    dismissed_ids = set(pref.get("dismissed_ids") or [])
    high_only = bool(pref.get("high_only", False))

    raw_items = []
    for a in enriched["alerts"][:8]:
        if a.get("severity") == "high":
            nid = f"ALT-{a.get('finding_id')}"
            raw_items.append({
                "id": nid,
                "kind": "overcharge",
                "title": f"{a.get('vendor_name')} — {str(a.get('category', '')).replace('_', ' ')}",
                "detail": a.get("message"),
                "ref_id": a.get("invoice_id") or a.get("amendment_id") or a.get("contract_id"),
                "vendor_id": a.get("vendor_id"),
                "amount_usd": float(a.get("overcharge_usd") or 0),
                "severity": "high",
                "time": a.get("invoice_date") or "Recent",
            })
    for am in enriched["amendments"]:
        if am.get("document_status") == "PENDING_REVIEW":
            nid = f"AMD-{am.get('amendment_id')}"
            raw_items.append({
                "id": nid,
                "kind": "renewal",
                "title": f"Amendment {am.get('amendment_id')} pending review — {am.get('vendor_name')}",
                "detail": f"Proposed effective {am.get('proposed_effective_date')}. Kept separate from baseline contract {am.get('base_contract_id')}.",
                "ref_id": am.get("amendment_id"),
                "vendor_id": am.get("vendor_id"),
                "amount_usd": 0,
                "severity": "warn",
                "time": am.get("received_date") or "Pending",
            })
    for d in disputes[:6]:
        is_resolved = d.get("status") == "resolved"
        nid = f"DSP-{d.get('dispute_id')}-{'res' if is_resolved else 'drf'}"
        raw_items.append({
            "id": nid,
            "kind": "credit" if is_resolved and float(d.get("amount_recovered") or 0) > 0 else "reply",
            "title": f"{'Credit recorded' if is_resolved else 'Dispute drafted'} — {d.get('vendor_name')}",
            "detail": d.get("notes") or d.get("subject"),
            "ref_id": d.get("invoice_id"),
            "vendor_id": d.get("vendor_id"),
            "amount_usd": float(d.get("amount_recovered") or d.get("estimated_overcharge_usd") or 0),
            "severity": "ok" if is_resolved else "info",
            "time": str(d.get("created_at", ""))[:10],
        })
    for idx, e in enumerate(audit_entries[:5]):
        if "FAILURE" in str(e.get("action", "")) or "DENIED" in str(e.get("action", "")):
            nid = f"SEC-{str(e.get('entry_hash', idx))[:10]}"
            raw_items.append({
                "id": nid,
                "kind": "approval",
                "title": f"Security event: {e.get('action')}",
                "detail": json.dumps(e.get("details", {})),
                "ref_id": e.get("actor"),
                "vendor_id": None,
                "amount_usd": 0,
                "severity": "warn",
                "time": str(e.get("timestamp", ""))[:10],
            })

    items = []
    for it in raw_items:
        if it["id"] in dismissed_ids:
            continue
        if high_only and it["severity"] != "high":
            continue
        it["unread"] = it["id"] not in read_ids
        items.append(it)

    counts = {
        "overcharge": sum(1 for i in items if i["kind"] == "overcharge"),
        "approval": sum(1 for i in items if i["kind"] == "approval"),
        "reply": sum(1 for i in items if i["kind"] == "reply"),
        "credit": sum(1 for i in items if i["kind"] == "credit"),
        "renewal": sum(1 for i in items if i["kind"] == "renewal"),
    }
    return {
        "total": len(items),
        "unread": sum(1 for i in items if i["unread"]),
        "high_only": high_only,
        "read_count": sum(1 for i in items if not i["unread"]),
        "counts": counts,
        "items": items,
    }


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vendor Price Audit</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Instrument+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #0b0b0b;
  --surface: #141414;
  --surface-2: #1a1a1a;
  --surface-3: #222222;
  --fg: #f3eeea;
  --muted-fg: #9a9590;
  --primary: #c98a9b;
  --primary-fg: #0b0b0b;
  --primary-tint: rgba(201, 138, 155, 0.14);
  --border: rgba(243, 238, 234, 0.09);
  --border-strong: rgba(243, 238, 234, 0.17);
  --ok: #4ade80;
  --ok-tint: rgba(74, 222, 128, 0.14);
  --bad: #f87171;
  --bad-tint: rgba(248, 113, 113, 0.14);
  --warn: #fbbf24;
  --warn-tint: rgba(251, 191, 36, 0.14);
  --radius: 18px;
  --radius-sm: 12px;
  --font: 'Instrument Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
}
html[data-theme="light"] {
  --bg: #f5f6f7;
  --surface: #ffffff;
  --surface-2: #eeeeee;
  --surface-3: #e7e7e7;
  --fg: #14181f;
  --muted-fg: #5b6370;
  --primary: #c2410c;
  --primary-fg: #ffffff;
  --primary-tint: rgba(194, 65, 12, 0.10);
  --border: rgba(20, 24, 31, 0.09);
  --border-strong: rgba(20, 24, 31, 0.16);
  --ok: #15803d;
  --ok-tint: rgba(21, 128, 61, 0.10);
  --bad: #b42318;
  --bad-tint: rgba(180, 35, 24, 0.09);
  --warn: #a15c07;
  --warn-tint: rgba(161, 92, 7, 0.11);
  --shadow: 0 10px 28px rgba(0, 0, 0, 0.08);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { background: var(--bg); color: var(--fg); font-family: var(--font); font-size: 14px; font-variant-numeric: tabular-nums; -webkit-font-smoothing: antialiased; min-height: 100vh; }
button, input, select, textarea { font-family: inherit; color: inherit; }
a { color: inherit; text-decoration: none; }
svg.ico { width: 17px; height: 17px; flex-shrink: 0; stroke: currentColor; stroke-width: 1.8; fill: none; stroke-linecap: round; stroke-linejoin: round; }
svg.ico.sm { width: 14px; height: 14px; }
svg.ico.lg { width: 20px; height: 20px; }

.app-shell { display: grid; grid-template-columns: 248px minmax(0, 1fr); min-height: 100vh; }
.sidebar { position: sticky; top: 0; height: 100vh; border-right: 1px solid var(--border); background: var(--surface); display: flex; flex-direction: column; padding: 20px 12px; gap: 6px; overflow-y: auto; }
.wordmark { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15.5px; padding: 2px 10px 14px; letter-spacing: -0.01em; }
.wordmark-mark { width: 28px; height: 28px; border-radius: 9px; background: var(--fg); color: var(--bg); display: flex; align-items: center; justify-content: center; }
.ws-switch { display: flex; align-items: center; gap: 10px; padding: 10px; border: 1px solid var(--border); border-radius: var(--radius-sm); margin-bottom: 14px; background: var(--bg); }
.ws-init { width: 26px; height: 26px; border-radius: 7px; background: var(--primary-tint); color: var(--primary); font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; }
.ws-name { font-weight: 600; font-size: 13px; }
.ws-sub { font-size: 11.5px; color: var(--muted-fg); }
.nav-list { display: flex; flex-direction: column; gap: 3px; }
.nav-item { display: flex; align-items: center; gap: 11px; height: 38px; padding: 0 12px; border-radius: 11px; color: var(--muted-fg); font-weight: 500; font-size: 13.5px; cursor: pointer; border: 0; background: transparent; width: 100%; text-align: left; transition: background .15s, color .15s; }
.nav-item:hover { background: var(--surface-2); color: var(--fg); }
.nav-item.active { background: var(--surface-2); color: var(--fg); font-weight: 600; }
.nav-item .nav-count { margin-left: auto; font-size: 11.5px; color: var(--primary); font-weight: 700; }
.sidebar-plan { margin-top: auto; padding: 14px 10px; border-top: 1px solid var(--border); font-size: 12.5px; color: var(--muted-fg); line-height: 1.5; }
.sidebar-plan strong { color: var(--fg); }
.sidebar-user { display: flex; align-items: center; gap: 10px; padding: 10px 8px 0; }
.avatar { width: 34px; height: 34px; border-radius: 50%; background: var(--primary-tint); color: var(--primary); font-weight: 700; font-size: 12px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.user-name { font-weight: 600; font-size: 13px; }
.user-role { font-size: 11.5px; color: var(--muted-fg); }

.main { display: flex; flex-direction: column; min-width: 0; }
.topbar { position: sticky; top: 0; z-index: 20; height: 58px; border-bottom: 1px solid var(--border); background: var(--surface); display: flex; align-items: center; gap: 12px; padding: 0 32px; }
.breadcrumb { display: flex; align-items: center; gap: 8px; font-size: 13.5px; color: var(--muted-fg); font-weight: 500; white-space: nowrap; }
.breadcrumb .current { color: var(--fg); font-weight: 600; }
.search-box { margin-left: auto; width: 300px; max-width: 36vw; height: 36px; border: 1px solid var(--border); border-radius: 12px; display: flex; align-items: center; gap: 8px; padding: 0 12px; background: var(--bg); color: var(--muted-fg); }
.search-box input { border: 0; background: transparent; outline: none; width: 100%; font-size: 13px; color: var(--fg); }
.search-box kbd { font-size: 11px; border: 1px solid var(--border); border-radius: 5px; padding: 1px 5px; color: var(--muted-fg); }
.icon-btn { width: 36px; height: 36px; border-radius: 50%; border: 1px solid var(--border); background: var(--surface); color: var(--fg); display: flex; align-items: center; justify-content: center; cursor: pointer; position: relative; }
.icon-btn:hover { background: var(--surface-2); }
.icon-btn .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--primary); position: absolute; top: 7px; right: 7px; }
.role-select { height: 34px; border-radius: 999px; border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--fg); font-size: 12.5px; font-weight: 600; padding: 0 12px; cursor: pointer; }

.content { padding: 32px; max-width: 1260px; width: 100%; display: flex; flex-direction: column; gap: 36px; }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
.btn { height: 42px; padding: 0 20px; border-radius: 999px; display: inline-flex; align-items: center; justify-content: center; gap: 8px; font-size: 13.5px; font-weight: 600; border: 1px solid transparent; cursor: pointer; white-space: nowrap; transition: opacity .15s, background .15s; }
.btn:hover { opacity: 0.92; }
.btn-primary { background: var(--primary); color: var(--primary-fg); }
.btn-outline { background: var(--surface); color: var(--fg); border-color: var(--border-strong); }
.btn-outline:hover { background: var(--surface-2); }
.btn-danger { background: var(--bad-tint); color: var(--bad); border-color: rgba(248,113,113,.3); }
.btn-ok { background: var(--ok-tint); color: var(--ok); border-color: rgba(74,222,128,.3); }
.btn-sm { height: 34px; padding: 0 14px; font-size: 12.5px; }
.eyebrow { font-size: 12.5px; font-weight: 500; color: var(--muted-fg); display: flex; align-items: center; gap: 7px; }
.section-head { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; margin-bottom: 14px; flex-wrap: wrap; }
.section-title { font-size: 22px; font-weight: 600; letter-spacing: -0.02em; }
.section-sub { font-size: 13.5px; color: var(--muted-fg); margin-top: 3px; }
.page-title { font-size: 28px; font-weight: 600; letter-spacing: -0.025em; }

/* Hero */
.risk-hero { display: grid; grid-template-columns: minmax(0, 1fr) 340px; gap: 40px; align-items: end; padding-top: 6px; }
.risk-figure { font-size: 64px; font-weight: 600; letter-spacing: -0.04em; line-height: 1.02; display: flex; align-items: flex-start; margin: 10px 0 4px; }
.risk-figure .cur { font-size: 26px; font-weight: 400; color: var(--muted-fg); margin: 10px 4px 0 0; }
.risk-figure .cents { color: var(--muted-fg); font-weight: 500; }
.risk-label { font-size: 24px; font-weight: 500; letter-spacing: -0.02em; }
.risk-sentence { font-size: 15px; line-height: 1.6; color: var(--muted-fg); max-width: 610px; margin: 14px 0 22px; }
.risk-sentence strong { color: var(--fg); font-weight: 600; }
.hero-actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.mem-pill { font-size: 12.5px; color: var(--muted-fg); display: inline-flex; align-items: center; gap: 7px; padding: 6px 12px; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); }
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); animation: pulse 1.8s ease-in-out infinite; }
.live-dot.local { background: var(--primary); }
@keyframes pulse { 50% { opacity: .45; transform: scale(1.1); } }
.plan-measure { border-top: 1px solid var(--border-strong); padding-top: 16px; }
.measure-title { font-size: 12.5px; font-weight: 500; color: var(--muted-fg); }
.measure-value { font-size: 30px; font-weight: 600; letter-spacing: -0.025em; margin: 4px 0 14px; }
.measure-value small { font-size: 14px; font-weight: 400; color: var(--muted-fg); }
.measure-track { height: 7px; background: var(--surface-2); border-radius: 4px; overflow: hidden; }
.measure-fill { height: 100%; background: var(--ok); border-radius: 4px; }
.measure-ticks { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted-fg); margin-top: 8px; }
.measure-note { font-size: 13px; color: var(--fg); margin-top: 12px; line-height: 1.5; }

/* KPI strip */
.kpi-strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
.kpi-cell { padding: 20px 22px; border-left: 1px solid var(--border); }
.kpi-cell:first-child { border-left: 0; }
.kpi-label { font-size: 12.5px; font-weight: 500; color: var(--muted-fg); }
.kpi-num { font-size: 26px; font-weight: 600; letter-spacing: -0.025em; margin: 8px 0 4px; }
.kpi-num .cur { font-size: 15px; font-weight: 400; color: var(--muted-fg); margin-right: 3px; }
.kpi-delta { font-size: 12.5px; color: var(--muted-fg); display: flex; align-items: center; gap: 5px; }
.up-good { color: var(--ok); } .up-bad { color: var(--bad); } .up-warn { color: var(--warn); }

/* Hindsight Compare Card */
.compare-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.compare-card { padding: 20px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--bg); }
.compare-card.with-mem { border-color: rgba(201,138,155,.45); background: linear-gradient(180deg, var(--primary-tint) 0%, var(--bg) 70%); }
.compare-quote { font-size: 14px; line-height: 1.6; margin: 12px 0; }
.mem-item { padding: 9px 12px; border-radius: 10px; background: var(--surface); border: 1px solid var(--border); font-size: 12.5px; line-height: 1.45; margin-top: 7px; }
.mem-cat { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: var(--primary); margin-right: 6px; }

/* Filters & tags */
.filter-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
.chip { height: 32px; padding: 0 13px; border-radius: 999px; border: 1px solid var(--border-strong); background: var(--surface); font-size: 12.5px; font-weight: 500; display: inline-flex; align-items: center; gap: 6px; cursor: pointer; color: var(--fg); }
.chip.on { background: var(--fg); color: var(--bg); border-color: var(--fg); }
.tag { font-size: 11.5px; font-weight: 600; padding: 3px 9px; border-radius: 999px; background: var(--surface-2); color: var(--fg); display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
.tag-high { background: var(--bad-tint); color: var(--bad); }
.tag-medium, .tag-med { background: var(--warn-tint); color: var(--warn); }
.tag-review { background: var(--primary-tint); color: var(--primary); }
.tag-ok, .tag-approved, .tag-clean, .tag-resolved { background: var(--ok-tint); color: var(--ok); }
.tag-dispute_sent { background: var(--warn-tint); color: var(--warn); }
.tag-rejected { background: var(--surface-3); color: var(--muted-fg); }

/* Tables */
.variance { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
.v-head, .v-row { display: grid; grid-template-columns: minmax(0, 1fr) 115px 115px 128px 34px; align-items: center; column-gap: 14px; padding: 0 20px; }
.v-head { height: 42px; border-bottom: 1px solid var(--border); font-size: 11.5px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; color: var(--muted-fg); background: var(--surface-2); }
.v-head .num, .v-row .num { text-align: right; }
.v-row { padding-top: 15px; padding-bottom: 15px; border-bottom: 1px solid var(--border); cursor: pointer; transition: background .12s; }
.v-row:hover { background: var(--surface-2); }
.v-row:last-child { border-bottom: 0; }
.v-sentence { font-size: 14.5px; line-height: 1.5; color: var(--fg); }
.v-meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 7px; font-size: 12px; color: var(--muted-fg); }
.v-amt { font-size: 14px; text-align: right; color: var(--muted-fg); }
.v-amt.billed { color: var(--fg); font-weight: 500; }
.v-diff { font-size: 14px; font-weight: 600; text-align: right; color: var(--bad); }
.v-diff.ok { color: var(--ok); }
.v-diff.warn { color: var(--warn); }
.table-foot { display: flex; justify-content: space-between; align-items: center; padding: 12px 20px; border-top: 1px solid var(--border); font-size: 12.5px; color: var(--muted-fg); }
.pager { display: flex; gap: 6px; align-items: center; }
.pager button { width: 30px; height: 30px; border: 1px solid var(--border-strong); border-radius: 8px; background: var(--surface); color: var(--fg); cursor: pointer; display: flex; align-items: center; justify-content: center; }
.pager button:disabled { opacity: 0.35; cursor: not-allowed; }

/* Charts split */
.split { display: grid; grid-template-columns: minmax(0, 7fr) minmax(0, 5fr); gap: 22px; }
.card-pad { padding: 24px; }
.card-title { font-size: 17px; font-weight: 600; }
.card-sub { font-size: 12.5px; color: var(--muted-fg); margin-top: 3px; }
.bar-chart { display: flex; align-items: flex-end; gap: 14px; height: 210px; margin-top: 24px; border-bottom: 1px solid var(--border-strong); padding: 0 6px; }
.bar-col { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; height: 100%; gap: 6px; }
.bar-val { font-size: 11px; color: var(--muted-fg); white-space: nowrap; }
.bar { width: 100%; max-width: 44px; background: var(--surface-3); border-radius: 6px 6px 0 0; min-height: 4px; transition: height .3s; }
.bar.now { background: var(--primary); }
.bar-labels { display: flex; gap: 14px; padding: 8px 6px 0; font-size: 11.5px; color: var(--muted-fg); }
.bar-labels span { flex: 1; text-align: center; }
.tv-row { display: grid; grid-template-columns: 20px minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 12px 0; border-bottom: 1px solid var(--border); cursor: pointer; }
.tv-row:hover { opacity: 0.85; }
.tv-row:last-child { border-bottom: 0; }
.tv-rank { font-size: 12.5px; color: var(--muted-fg); }
.tv-name { font-weight: 500; font-size: 13.5px; }
.tv-bar { height: 5px; background: var(--surface-2); border-radius: 3px; margin-top: 7px; overflow: hidden; }
.tv-bar i { display: block; height: 100%; background: var(--primary); border-radius: 3px; }
.tv-amt { font-weight: 600; font-size: 13.5px; }

/* Vendor Detail */
.vendor-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; flex-wrap: wrap; }
.vendor-logo { width: 54px; height: 54px; border-radius: 14px; background: var(--fg); color: var(--bg); display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 19px; flex-shrink: 0; }
.scorecard { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
.trust-meter { height: 6px; border-radius: 3px; background: var(--surface-2); margin-top: 8px; overflow: hidden; }
.trust-meter i { display: block; height: 100%; border-radius: 3px; }
.vendor-split { display: grid; grid-template-columns: minmax(0, 7fr) minmax(0, 5fr); gap: 22px; align-items: start; }
.term { display: flex; justify-content: space-between; gap: 14px; padding: 10px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
.term dt { color: var(--muted-fg); } .term dd { font-weight: 500; text-align: right; }
.contract-text { margin-top: 16px; background: var(--bg); border: 1px solid var(--border); border-radius: 12px; padding: 14px; font-size: 12.5px; line-height: 1.65; color: var(--muted-fg); }
.clause-hl { background: var(--primary-tint); color: var(--fg); border-radius: 3px; padding: 1px 4px; }

/* Forms */
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.field { display: flex; flex-direction: column; gap: 6px; }
.field.full { grid-column: 1 / -1; }
.field label { font-size: 12px; font-weight: 600; color: var(--muted-fg); }
.field input, .field select, .field textarea { background: var(--bg); border: 1px solid var(--border-strong); border-radius: 10px; padding: 10px 12px; font-size: 13.5px; outline: none; }
.field input:focus, .field select:focus, .field textarea:focus { border-color: var(--primary); }
.email-pre { white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; line-height: 1.6; background: var(--bg); border: 1px solid var(--border); border-radius: 12px; padding: 16px; max-height: 380px; overflow-y: auto; }

/* Vendor grid */
.vendor-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.vendor-tile { padding: 18px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface); cursor: pointer; transition: border-color .15s, transform .15s; }
.vendor-tile:hover { border-color: var(--primary); transform: translateY(-1px); }

/* Month plan */
.mt-weeks { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin-top: 18px; }
.mt-dot { width: 12px; height: 12px; border-radius: 50%; border: 2px solid var(--border-strong); display: inline-block; margin-right: 6px; }
.mt-dot.done { background: var(--ok); border-color: var(--ok); }
.mt-dot.today { background: var(--primary); border-color: var(--primary); }
.mt-bar { height: 8px; border-radius: 4px; background: var(--surface-2); margin: 10px 0 6px; overflow: hidden; }
.mt-bar i { display: block; height: 100%; background: var(--ok); }
.mt-bar i.plan { background: var(--primary); opacity: 0.7; }

/* Modal & Toast */
.modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,.68); display: flex; align-items: center; justify-content: center; z-index: 100; padding: 20px; }
.modal { width: 760px; max-width: 100%; max-height: 90vh; overflow-y: auto; background: var(--surface); border: 1px solid var(--border-strong); border-radius: 20px; padding: 24px; box-shadow: var(--shadow); }
.toast { position: fixed; bottom: 22px; right: 22px; z-index: 120; background: var(--fg); color: var(--bg); padding: 12px 18px; border-radius: 12px; font-weight: 600; font-size: 13px; box-shadow: var(--shadow); }
.hidden { display: none !important; }
.data-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.data-table th { text-align: left; padding: 11px 16px; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted-fg); border-bottom: 1px solid var(--border); background: var(--surface-2); }
.data-table td { padding: 12px 16px; border-bottom: 1px solid var(--border); vertical-align: top; }
.data-table tr:hover td { background: var(--surface-2); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.mix-bar { display: flex; height: 10px; border-radius: 4px; overflow: hidden; gap: 3px; margin: 12px 0; }
.end-cta { display: flex; justify-content: space-between; align-items: center; gap: 16px; border-top: 1px solid var(--border-strong); padding-top: 20px; flex-wrap: wrap; }

@media (max-width: 1024px) {
  .app-shell { grid-template-columns: 1fr; }
  .sidebar { position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--border); }
  .risk-hero, .split, .vendor-split, .compare-grid { grid-template-columns: 1fr; }
  .kpi-strip, .scorecard, .vendor-grid, .mt-weeks { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .v-head, .v-row { grid-template-columns: minmax(0, 1fr) 90px 100px 26px; }
  .v-head .hide-sm, .v-row .hide-sm { display: none; }
}
</style>
</head>
<body>
<div class="app-shell">
  <aside class="sidebar">
    <div class="wordmark">
      <span class="wordmark-mark"><svg class="ico sm" viewBox="0 0 24 24"><path d="M12 3v18M5 8l7-3 7 3M5 8l-2 7a4 4 0 0 0 6 0L7 8M19 8l-2 7a4 4 0 0 0 6 0l-2-7"/></svg></span>
      Vendor Price Audit
    </div>
    <div class="ws-switch">
      <span class="ws-init">H</span>
      <div>
        <div class="ws-name">Halvorsen Foods</div>
        <div class="ws-sub">Accounts payable</div>
      </div>
    </div>
    <nav class="nav-list" id="nav-list"></nav>
    <div class="sidebar-plan">
      <strong>Plan: $50/month</strong><br>
      <span id="sidebar-plan-text">Loading invoices...</span>
    </div>
    <div class="sidebar-user">
      <span class="avatar" id="user-avatar">DW</span>
      <div>
        <div class="user-name" id="user-name">Dana Whitfield</div>
        <div class="user-role" id="user-role-label">Manager, AP</div>
      </div>
    </div>
  </aside>

  <div class="main">
    <header class="topbar">
      <div class="breadcrumb" id="breadcrumb"><span>Halvorsen Foods</span> › <span class="current">Dashboard</span></div>
      <div class="search-box">
        <svg class="ico sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
        <input id="global-search" placeholder="Search invoices, vendors, contracts" />
        <kbd>/</kbd>
      </div>
      <button class="icon-btn" id="theme-toggle" title="Switch light / dark theme">
        <svg class="ico sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
      </button>
      <button class="icon-btn" id="notif-bell" title="Notifications">
        <svg class="ico sm" viewBox="0 0 24 24"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>
        <span class="dot"></span>
      </button>
      <select class="role-select" id="role-select" title="Active RBAC Role">
        <option value="manager">Manager</option>
        <option value="employee">Clerk (Employee)</option>
        <option value="auditor">Auditor</option>
        <option value="admin">Admin</option>
      </select>
    </header>

    <main class="content" id="view-root">
      <div class="panel card-pad">Loading live audit data...</div>
    </main>
  </div>
</div>

<div id="modal-root" class="modal-backdrop hidden"></div>
<div id="toast-root" class="toast hidden"></div>

<script>
const STATE = {
  view: 'dashboard',
  selectedVendorId: null,
  role: 'manager',
  userMap: {
    manager: { id: 'dana.whitfield', name: 'Dana Whitfield', label: 'Manager, AP', initials: 'DW' },
    employee: { id: 'marco.ruiz', name: 'Marco Ruiz', label: 'Clerk, AP', initials: 'MR' },
    auditor: { id: 'priya.nair', name: 'Priya Nair', label: 'Internal Auditor', initials: 'PN' },
    admin: { id: 'erik.lund', name: 'Erik Lund', label: 'System Admin', initials: 'EL' },
  },
  dashboard: null,
  vendors: null,
  vendorDetail: null,
  disputes: [],
  contracts: null,
  notifications: null,
  security: null,
  monthPlan: null,
  compare: null,
  compareVendorId: 'V001',
  filters: { sev: 'all', status: 'all', search: '', page: 1, perPage: 10 },
};

const NAV = [
  { id: 'dashboard', label: 'Dashboard', icon: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>' },
  { id: 'month-plan', label: 'Month plan', icon: '<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>' },
  { id: 'upload', label: 'Upload / Inbox', icon: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>' },
  { id: 'vendors', label: 'Vendors', icon: '<path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"/><path d="M6 12H4a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"/><path d="M18 9h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-2"/>' },
  { id: 'contracts', label: 'Contract watch', icon: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><circle cx="12" cy="14" r="2"/>' },
  { id: 'disputes', label: 'Disputes', icon: '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/>' },
  { id: 'notifications', label: 'Notifications', icon: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>' },
  { id: 'reports', label: 'Reports & Audit', icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>' },
];

const esc = s => String(s ?? '').replace(/[&<>"']/g, m => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[m]));
const fmtMoney = n => {
  const v = Number(n || 0);
  return '$' + v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
};
const splitMoney = n => {
  const v = Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const [w, c] = v.split('.');
  return [w, c || '00'];
};
const initials = name => (name || 'V').split(/\s+/).slice(0,2).map(w => w[0]).join('').toUpperCase();

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail?.message || data.detail || data.error || `HTTP ${res.status}`);
  return data;
}

function toast(msg) {
  const el = document.getElementById('toast-root');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add('hidden'), 3400);
}

function renderNav() {
  const openAlerts = STATE.dashboard?.summary?.open_alerts ?? 0;
  const unread = STATE.notifications?.unread ?? 0;
  document.getElementById('nav-list').innerHTML = NAV.map(item => {
    const active = STATE.view === item.id || (STATE.view === 'vendor-detail' && item.id === 'vendors');
    let badge = '';
    if (item.id === 'dashboard' && openAlerts) badge = `<span class="nav-count">${openAlerts}</span>`;
    if (item.id === 'notifications' && unread) badge = `<span class="nav-count">${unread}</span>`;
    if (item.id === 'disputes' && STATE.disputes.length) badge = `<span class="nav-count">${STATE.disputes.length}</span>`;
    return `<button class="nav-item ${active ? 'active' : ''}" onclick="go('${item.id}')">
      <svg class="ico" viewBox="0 0 24 24">${item.icon}</svg>${esc(item.label)}${badge}
    </button>`;
  }).join('');
  if (STATE.dashboard) {
    document.getElementById('sidebar-plan-text').textContent =
      `${STATE.dashboard.summary.total_invoices.toLocaleString()} invoices checked across ${STATE.dashboard.summary.total_contracts} contracts.`;
  }
}

function setBreadcrumb(parts) {
  document.getElementById('breadcrumb').innerHTML = parts.map((p, i) =>
    i === parts.length - 1 ? `<span class="current">${esc(p)}</span>` : `<span>${esc(p)}</span> › `
  ).join('');
}

async function go(view, vendorId = null) {
  STATE.view = view;
  if (vendorId) STATE.selectedVendorId = vendorId;
  renderNav();
  const root = document.getElementById('view-root');
  if (view === 'dashboard') {
    setBreadcrumb(['Halvorsen Foods', 'Dashboard']);
    if (!STATE.compare) STATE.compare = await api(`/api/memory/compare/${STATE.compareVendorId}`);
    root.innerHTML = renderDashboard();
  } else if (view === 'vendors') {
    setBreadcrumb(['Halvorsen Foods', 'Vendors']);
    if (!STATE.vendors) STATE.vendors = (await api('/api/vendors')).vendors;
    root.innerHTML = renderVendors();
  } else if (view === 'vendor-detail') {
    const id = STATE.selectedVendorId || 'V001';
    root.innerHTML = '<div class="panel card-pad">Loading vendor history &amp; Hindsight memory...</div>';
    STATE.vendorDetail = await api(`/api/vendors/${id}`);
    setBreadcrumb(['Vendors', STATE.vendorDetail.vendor.name]);
    root.innerHTML = renderVendorDetail();
  } else if (view === 'upload') {
    setBreadcrumb(['Halvorsen Foods', 'Upload / Inbox']);
    if (!STATE.contracts) STATE.contracts = (await api('/api/contracts')).contracts;
    root.innerHTML = renderUpload();
  } else if (view === 'contracts') {
    setBreadcrumb(['Halvorsen Foods', 'Contract watch']);
    if (!STATE.contracts) STATE.contracts = (await api('/api/contracts')).contracts;
    if (!STATE.security) STATE.security = await api('/api/security');
    root.innerHTML = renderContracts();
  } else if (view === 'disputes') {
    setBreadcrumb(['Halvorsen Foods', 'Disputes']);
    STATE.disputes = (await api('/api/disputes')).disputes;
    root.innerHTML = renderDisputes();
  } else if (view === 'month-plan') {
    setBreadcrumb(['Halvorsen Foods', 'Month plan']);
    STATE.monthPlan = await api('/api/month-plan');
    root.innerHTML = renderMonthPlan();
  } else if (view === 'notifications') {
    setBreadcrumb(['Halvorsen Foods', 'Notifications']);
    STATE.notifications = await api('/api/notifications');
    root.innerHTML = renderNotifications();
  } else if (view === 'reports') {
    setBreadcrumb(['Halvorsen Foods', 'Reports & Audit']);
    STATE.security = await api('/api/security');
    root.innerHTML = renderReports();
  }
  window.scrollTo({ top: 0, behavior: 'instant' });
}

function renderDashboard() {
  const s = STATE.dashboard.summary;
  const mem = STATE.dashboard.memory;
  const scan = STATE.dashboard.scan || {};
  const [riskW, riskC] = splitMoney(s.open_overcharge_usd);
  const topV = STATE.dashboard.top_vendors || [];
  const top1 = topV[0];
  const roiPct = Math.min(100, Math.round((Math.max(s.recovered_usd, s.total_overcharge_usd) / 50) * 100));
  const scanLabel = scan.last_scan_at ? `Last scan ${String(scan.last_scan_at).slice(11,16)} UTC` : 'Not scanned yet';

  // Filter alerts (or switch to Changed, but fair!)
  const fairMode = STATE.filters.sev === 'fair';
  let filtered = fairMode ? (STATE.dashboard.fair_changes || []) : (STATE.dashboard.alerts || []);
  if (!fairMode) {
    if (STATE.filters.sev !== 'all') filtered = filtered.filter(a => a.severity === STATE.filters.sev);
    if (STATE.filters.status !== 'all') filtered = filtered.filter(a => a.status === STATE.filters.status);
  }
  const q = (STATE.filters.search || '').trim().toLowerCase();
  if (q) {
    filtered = filtered.filter(a =>
      `${a.vendor_name} ${a.vendor_id} ${a.invoice_id || ''} ${a.amendment_id || ''} ${a.contract_id} ${a.category || ''} ${a.message || a.reason || ''} ${a.macro_badge || ''}`
        .toLowerCase().includes(q)
    );
  }
  const totalPages = Math.max(1, Math.ceil(filtered.length / STATE.filters.perPage));
  STATE.filters.page = Math.min(STATE.filters.page, totalPages);
  const start = (STATE.filters.page - 1) * STATE.filters.perPage;
  const pageItems = filtered.slice(start, start + STATE.filters.perPage);

  // Bar chart
  const months = STATE.dashboard.monthly_overcharge || [];
  const maxM = Math.max(...months.map(m => m.amount_usd), 1);

  const comp = STATE.compare;
  const vendorOptions = (STATE.dashboard.all_vendor_options || topV).map(v =>
    `<option value="${esc(v.vendor_id)}" ${v.vendor_id === STATE.compareVendorId ? 'selected' : ''}>${esc(v.name)} (${esc(v.vendor_id)})</option>`
  ).join('');

  return `
  <div class="risk-hero">
    <div>
      <div class="eyebrow">
        <svg class="ico sm" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>
        Audited exposure across ${s.total_contracts} active vendor contracts
      </div>
      <div class="risk-figure"><span class="cur">$</span>${riskW}<span class="cents">.${riskC}</span></div>
      <div class="risk-label">billed above your contracts</div>
      <p class="risk-sentence">
        <strong>${s.open_alerts} open alerts</strong> across <strong>${s.flagged_vendors} vendors</strong>.
        ${top1 ? `<strong>${esc(top1.name)}</strong> accounts for ${fmtMoney(top1.total_overcharge_usd)} across ${top1.violations_count} flagged findings.` : ''}
      </p>
      <div class="hero-actions">
        <button class="btn btn-primary" onclick="document.getElementById('alert-inbox-section').scrollIntoView({behavior:'smooth'})">Review ${s.open_alerts} alerts →</button>
        <button class="btn btn-outline" onclick="go('upload')">Upload invoice</button>
        <button class="btn btn-outline btn-sm" onclick="runTrendScan()">Run trend scan</button>
        <span class="mem-pill">
          <span class="live-dot ${mem.configured_remote ? '' : 'local'}"></span>
          ${esc(mem.mode_label)} · ${mem.total_memories} memories · ${esc(scanLabel)}
        </span>
      </div>
    </div>
    <div class="plan-measure">
      <div class="measure-title">Audited savings vs. your $50/month plan</div>
      <div class="measure-value">${fmtMoney(s.total_overcharge_usd)} <small>flagged</small></div>
      <div class="measure-track"><div class="measure-fill" style="width:${roiPct}%"></div></div>
      <div class="measure-ticks"><span>$50 plan</span><span>${fmtMoney(s.recovered_usd)} recovered</span></div>
      <p class="measure-note">Total detected exposure covers your plan <strong>${s.roi_multiple.toLocaleString()}×</strong> over.</p>
    </div>
  </div>

  <div class="kpi-strip">
    <div class="kpi-cell">
      <div class="kpi-label">Recovered (approved / credited)</div>
      <div class="kpi-num"><span class="cur">$</span>${splitMoney(s.recovered_usd)[0]}.${splitMoney(s.recovered_usd)[1]}</div>
      <div class="kpi-delta up-good">${s.disputes_count} disputes drafted</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Open alerts</div>
      <div class="kpi-num">${s.open_alerts}</div>
      <div class="kpi-delta"><span class="up-bad">${s.high_severity} high</span> · ${s.medium_severity} medium · ${s.review_severity} review</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Invoices checked</div>
      <div class="kpi-num">${s.total_invoices.toLocaleString()}</div>
      <div class="kpi-delta">${s.clean_invoices.toLocaleString()} clean · ${s.fair_changes_count || 0} changed, fair</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Vendors flagged</div>
      <div class="kpi-num">${s.flagged_vendors} <span class="cur">of ${s.total_vendors}</span></div>
      <div class="kpi-delta up-warn">${s.amendments_pending} amendments pending review</div>
    </div>
  </div>

  ${comp ? `
  <section class="panel card-pad">
    <div class="section-head" style="margin-bottom:12px">
      <div>
        <h2 class="section-title">Why Hindsight memory matters</h2>
        <p class="section-sub">Live side-by-side comparison for any vendor in your contract bank.</p>
      </div>
      <select class="role-select" onchange="switchCompareVendor(this.value)">${vendorOptions}</select>
    </div>
    <div class="compare-grid">
      <div class="compare-card">
        <span class="tag tag-rejected">Without Memory · Stateless LLM</span>
        <p class="compare-quote">${esc(comp.without_memory.summary)}</p>
        <div class="eyebrow">Context used: 1 document (current invoice only)</div>
      </div>
      <div class="compare-card with-mem">
        <span class="tag tag-review">With ${esc(comp.memory_mode_label)}</span>
        <p class="compare-quote">${esc(comp.with_memory.summary)}</p>
        <div class="eyebrow" style="margin-bottom:6px">Context recalled: ${comp.with_memory.context_items_used} memories · Top recalls:</div>
        ${(comp.with_memory.recalled_memories || []).slice(0, 2).map(m =>
          `<div class="mem-item"><span class="mem-cat">${esc(m.category)}</span>${esc(m.content)}</div>`
        ).join('')}
      </div>
    </div>
  </section>` : ''}

  <section id="alert-inbox-section">
    <div class="section-head">
      <div>
        <h2 class="section-title">Alert inbox</h2>
        <p class="section-sub">Each invoice is checked against contract locks, POs, unit conversions, FX rates, CPI/Brent indexes, and cumulative history.</p>
      </div>
      <span class="eyebrow">Role: <strong>${esc(STATE.role)}</strong> · Clerks upload; Managers approve/dispute</span>
    </div>
    <div class="filter-row">
      ${['all','high','medium','review'].map(sv => `<button class="chip ${STATE.filters.sev===sv?'on':''}" onclick="setFilter('sev','${sv}')">${sv==='all'?'All severities':sv[0].toUpperCase()+sv.slice(1)}</button>`).join('')}
      <button class="chip ${fairMode?'on':''}" onclick="setFilter('sev','fair')">Changed, but fair ${s.fair_changes_count || 0}</button>
      ${!fairMode ? ['all','open','dispute_sent','approved'].map(st => `<button class="chip ${STATE.filters.status===st?'on':''}" onclick="setFilter('status','${st}')">${st==='all'?'All statuses':st.replace('_',' ')}</button>`).join('') : ''}
    </div>
    <div class="variance">
      <div class="v-head"><span>${fairMode?'Permitted change':'Alert'}</span><span class="num hide-sm">Agreed</span><span class="num hide-sm">Billed</span><span class="num">Difference</span><span></span></div>
      ${pageItems.length ? pageItems.map(a => {
        if (fairMode) {
          return `<div class="v-row" onclick="go('vendor-detail','${esc(a.vendor_id)}')">
            <div>
              <p class="v-sentence"><strong>${esc(a.vendor_name)}</strong> (${esc(a.sku)}) changed by ${a.change_pct >= 0 ? '+' : ''}${a.change_pct}% — ${esc(a.reason)}.</p>
              <div class="v-meta">
                <span class="tag tag-ok">Changed, but fair</span>
                <span class="tag">${esc(a.macro_badge)}</span>
                <span class="mono">${esc(a.invoice_id)}</span>
                <span>${esc(a.invoice_date)}</span>
              </div>
            </div>
            <div class="v-amt hide-sm">${fmtMoney(a.agreed_usd)}</div>
            <div class="v-amt billed hide-sm">${fmtMoney(a.billed_usd)}</div>
            <div class="v-diff ok">${esc(a.display_diff)}</div>
            <div style="text-align:right;color:var(--muted-fg)">›</div>
          </div>`;
        }
        const diffCls = a.overcharge_usd > 0 ? '' : (a.severity === 'review' ? 'ok' : 'warn');
        const ref = a.invoice_id || a.amendment_id || a.contract_id;
        return `<div class="v-row" onclick="openAlertModal('${esc(a.finding_id)}')">
          <div>
            <p class="v-sentence"><strong>${esc(a.vendor_name)}</strong> — ${esc(a.message)}</p>
            <div class="v-meta">
              <span class="tag tag-${esc(a.severity)}">${esc(a.severity)}</span>
              <span class="tag">${esc(String(a.category).replace(/_/g,' '))}</span>
              <span class="tag tag-${esc(a.status)}">${esc(String(a.status).replace(/_/g,' '))}</span>
              <span>Confidence ${a.confidence_pct || 94}%</span>
              ${a.macro_badge ? `<span class="tag">${esc(a.macro_badge)}</span>` : ''}
              <span class="mono">${esc(ref)}</span>
              ${a.evidence_id ? `<span class="mono">${esc(a.evidence_id)}</span>` : ''}
            </div>
          </div>
          <div class="v-amt hide-sm">${a.agreed_usd > 0 ? fmtMoney(a.agreed_usd) : '—'}</div>
          <div class="v-amt billed hide-sm">${a.billed_usd > 0 ? fmtMoney(a.billed_usd) : '—'}</div>
          <div class="v-diff ${diffCls}">${esc(a.display_diff)}</div>
          <div style="text-align:right;color:var(--muted-fg)">›</div>
        </div>`;
      }).join('') : `<div style="padding:28px;text-align:center;color:var(--muted-fg)">No ${fairMode?'permitted changes':'alerts'} match the current filters.</div>`}
      <div class="table-foot">
        <span>Showing ${pageItems.length} of ${filtered.length} ${fairMode?'fair changes':'alerts'} (page ${STATE.filters.page} of ${totalPages})</span>
        <div class="pager">
          <button ${STATE.filters.page<=1?'disabled':''} onclick="setFilter('page',${STATE.filters.page-1})">‹</button>
          <button ${STATE.filters.page>=totalPages?'disabled':''} onclick="setFilter('page',${STATE.filters.page+1})">›</button>
        </div>
      </div>
    </div>
  </section>

  <div class="split">
    <div class="panel card-pad">
      <div class="card-title">Overcharge per month</div>
      <div class="card-sub">Detected billing variance above contract (USD)</div>
      <div class="bar-chart">
        ${months.map((m, i) => {
          const pct = Math.max(6, Math.round((m.amount_usd / maxM) * 95));
          return `<div class="bar-col">
            <span class="bar-val">$${(m.amount_usd/1000).toFixed(1)}k</span>
            <div class="bar ${i===months.length-1?'now':''}" style="height:${pct}%"></div>
          </div>`;
        }).join('')}
      </div>
      <div class="bar-labels">${months.map(m => `<span>${esc(m.month)}</span>`).join('')}</div>
    </div>
    <div class="panel card-pad">
      <div class="card-title">Top 5 vendors by overcharge</div>
      <div class="card-sub">Click any vendor to inspect price drift &amp; Hindsight memory</div>
      <div style="margin-top:12px">
        ${topV.map((v, i) => {
          const pct = top1 && top1.total_overcharge_usd > 0 ? Math.max(6, Math.round((v.total_overcharge_usd / top1.total_overcharge_usd) * 100)) : 0;
          return `<div class="tv-row" onclick="go('vendor-detail','${esc(v.vendor_id)}')">
            <span class="tv-rank">${i+1}</span>
            <div><div class="tv-name">${esc(v.name)}</div><div class="tv-bar"><i style="width:${pct}%"></i></div></div>
            <span class="tv-amt">${fmtMoney(v.total_overcharge_usd)}</span>
          </div>`;
        }).join('')}
      </div>
    </div>
  </div>

  <div class="end-cta">
    <p><strong>${fmtMoney(s.open_overcharge_usd)}</strong> is still open. Generate evidence-backed dispute emails grounded in Hindsight memory.</p>
    <button class="btn btn-primary" onclick="go('disputes')">Open disputes →</button>
  </div>`;
}

function renderVendors() {
  const q = (STATE.filters.search || '').trim().toLowerCase();
  const list = (STATE.vendors || []).filter(v =>
    !q || `${v.name} ${v.vendor_id} ${v.category} ${v.contract_id} ${v.country}`.toLowerCase().includes(q)
  );
  return `
  <div class="section-head">
    <div><h1 class="page-title">Vendors</h1><p class="section-sub">${list.length} contracted suppliers ranked by detected overcharge exposure.</p></div>
  </div>
  <div class="vendor-grid">
    ${list.map(v => {
      const scoreColor = v.trust_score >= 80 ? 'var(--ok)' : (v.trust_score >= 55 ? 'var(--warn)' : 'var(--bad)');
      return `<div class="vendor-tile" onclick="go('vendor-detail','${esc(v.vendor_id)}')">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px">
          <div>
            <div style="font-weight:600;font-size:15px">${esc(v.name)}</div>
            <div class="eyebrow" style="margin-top:3px">${esc(v.vendor_id)} · ${esc(v.category)} · ${esc(v.contract_id)}</div>
          </div>
          <span class="tag ${v.high_count>0?'tag-high':(v.medium_count>0?'tag-medium':'tag-ok')}">${v.violations_count} flags</span>
        </div>
        <div style="display:flex;justify-content:space-between;margin-top:16px;font-size:13px">
          <span style="color:var(--muted-fg)">Overcharge</span>
          <strong style="color:${v.total_overcharge_usd>0?'var(--bad)':'var(--ok)'}">${fmtMoney(v.total_overcharge_usd)}</strong>
        </div>
        <div style="display:flex;justify-content:space-between;margin-top:6px;font-size:12.5px;color:var(--muted-fg)">
          <span>Trust score</span><span>${v.trust_score}/100</span>
        </div>
        <div class="trust-meter"><i style="width:${v.trust_score}%;background:${scoreColor}"></i></div>
      </div>`;
    }).join('')}
  </div>`;
}

function renderDriftSvg(series) {
  if (!series || series.length < 2) {
    return `<div style="padding:32px;color:var(--muted-fg);text-align:center">Not enough historical invoices for a drift curve yet.</div>`;
  }
  const W = 780, H = 240, padL = 48, padR = 20, padT = 24, padB = 34;
  const vals = series.map(p => p.pct_vs_contract);
  const minV = Math.min(0, ...vals) - 0.5;
  const maxV = Math.max(2, ...vals) + 1.0;
  const x = i => padL + (i / (series.length - 1)) * (W - padL - padR);
  const y = v => padT + ((maxV - v) / (maxV - minV)) * (H - padT - padB);
  const pts = series.map((p, i) => `${x(i).toFixed(1)},${y(p.pct_vs_contract).toFixed(1)}`).join(' ');
  const y0 = y(0).toFixed(1);
  const area = `${pts} ${x(series.length-1).toFixed(1)},${y0} ${x(0).toFixed(1)},${y0}`;
  const last = series[series.length - 1];
  const lx = x(series.length - 1), ly = y(last.pct_vs_contract);
  const ticks = [0, maxV * 0.5, maxV].map(t => `<line x1="${padL}" x2="${W-padR}" y1="${y(t).toFixed(1)}" y2="${y(t).toFixed(1)}" stroke="var(--border)"/><text x="4" y="${(y(t)+4).toFixed(1)}" fill="var(--muted-fg)" font-size="11">${t.toFixed(1)}%</text>`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto;margin-top:12px;display:block">
    ${ticks}
    <line x1="${padL}" x2="${W-padR}" y1="${y0}" y2="${y0}" stroke="var(--muted-fg)" stroke-dasharray="5 4"/>
    <polygon points="${area}" fill="var(--primary-tint)"/>
    <polyline points="${pts}" fill="none" stroke="var(--primary)" stroke-width="2.5"/>
    ${series.map((p, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(p.pct_vs_contract).toFixed(1)}" r="${i===series.length-1?5:3.2}" fill="var(--surface)" stroke="var(--primary)" stroke-width="2"><title>${esc(p.invoice_id)} (${esc(p.date)}): ${p.pct_vs_contract >= 0 ? '+' : ''}${p.pct_vs_contract}%</title></circle>`).join('')}
    <text x="${Math.max(padL, lx - 125).toFixed(1)}" y="${Math.max(16, ly - 10).toFixed(1)}" fill="var(--fg)" font-size="12" font-weight="600">${last.pct_vs_contract>=0?'+':''}${last.pct_vs_contract}% (${esc(last.invoice_id)})</text>
    <text x="${padL}" y="${H-8}" fill="var(--muted-fg)" font-size="11">${esc(series[0].date)}</text>
    <text x="${W-padR-64}" y="${H-8}" fill="var(--muted-fg)" font-size="11">${esc(last.date)}</text>
  </svg>`;
}

function renderVendorDetail() {
  const d = STATE.vendorDetail;
  const v = d.vendor, c = d.contract || {}, ms = d.memory_summary || {};
  const lock = c.price_lock || {};
  const topAlert = d.alerts[0];
  const scoreColor = v.trust_score >= 80 ? 'var(--ok)' : (v.trust_score >= 55 ? 'var(--warn)' : 'var(--bad)');
  const probRows = Object.entries(v.problem_types || {}).map(([k, ct]) =>
    `<div style="display:flex;justify-content:space-between;font-size:12.5px;margin-top:5px"><span>${esc(k.replace(/_/g,' '))}</span><span style="color:var(--muted-fg)">${ct}</span></div>`
  ).join('') || '<div class="eyebrow" style="margin-top:6px">None recorded</div>';

  return `
  <div class="vendor-head">
    <div style="display:flex;gap:16px;align-items:center">
      <div class="vendor-logo">${esc(initials(v.name))}</div>
      <div>
        <h1 class="page-title">${esc(v.name)}</h1>
        <div class="eyebrow" style="margin-top:4px">${esc(v.country)} · ${esc(v.category)} · ${esc(v.vendor_id)} · Contract ${esc(v.contract_id)}</div>
      </div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <button class="btn btn-outline btn-sm" onclick="go('vendors')">← All vendors</button>
      <a class="btn btn-outline btn-sm" href="/api/vendors/${esc(v.vendor_id)}/evidence" download>Download evidence packet</a>
      ${topAlert ? `<button class="btn btn-primary btn-sm" onclick="draftDisputeFor('${esc(topAlert.invoice_id || topAlert.amendment_id)}')">Draft dispute email</button>` : ''}
    </div>
  </div>

  <div class="scorecard">
    <div class="kpi-cell"><div class="kpi-label">Total spend</div><div class="kpi-num">${fmtMoney(v.total_spend_usd)}</div><div class="kpi-delta">${v.invoice_count} invoices</div></div>
    <div class="kpi-cell"><div class="kpi-label">Total overcharge</div><div class="kpi-num up-bad">${fmtMoney(v.total_overcharge_usd)}</div><div class="kpi-delta">${fmtMoney(v.recovered_usd)} recovered</div></div>
    <div class="kpi-cell"><div class="kpi-label">Violations</div><div class="kpi-num">${v.violations_count}</div><div class="kpi-delta">${v.open_count} open · ${v.resolved_count} resolved</div></div>
    <div class="kpi-cell"><div class="kpi-label">Trust score</div><div class="kpi-num">${v.trust_score}<small style="font-size:14px;color:var(--muted-fg)">/100</small></div><div class="trust-meter"><i style="width:${v.trust_score}%;background:${scoreColor}"></i></div><div class="kpi-delta ${v.trust_score_delta < 0 ? 'up-bad' : 'up-good'}" style="margin-top:6px">${v.trust_score_delta === 0 ? 'Stable vs 6m ago' : `${v.trust_score_delta > 0 ? '+' : ''}${v.trust_score_delta} vs ${esc(String(v.trust_delta_since||'').slice(0,7))}`}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Main problem types</div>${probRows}</div>
  </div>

  <div class="panel card-pad">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px">
      <div><h2 class="section-title">Price vs contract over time</h2><p class="section-sub">Primary SKU: <span class="mono">${esc(d.primary_sku || 'N/A')}</span> · 0% is the contracted baseline price.</p></div>
      <span class="tag tag-review">Recommended tactic: ${esc(ms.recommended_tactic || 'firm')}</span>
    </div>
    ${renderDriftSvg(d.drift_series)}
    <div style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);font-size:13.5px;color:var(--muted-fg)">
      <strong style="color:var(--fg)">Hindsight learning note:</strong> ${esc(ms.recommendation_reason || 'No outcomes recorded yet.')}
    </div>
  </div>

  <div class="vendor-split">
    <div style="display:flex;flex-direction:column;gap:22px">
      <div class="variance">
        <div style="padding:18px 20px 10px"><h2 class="section-title">Invoices</h2><p class="section-sub">${d.invoices.length} checked against ${esc(v.contract_id)}</p></div>
        <div class="v-head"><span>Invoice</span><span class="num hide-sm">Agreed</span><span class="num hide-sm">Billed</span><span class="num">Overcharge</span><span></span></div>
        ${d.invoices.slice(0, 12).map(inv => `<div class="v-row" onclick="${inv.alerts_count ? `draftDisputeFor('${esc(inv.invoice_id)}')` : ''}">
          <div>
            <p class="v-sentence"><strong>${esc(inv.invoice_id)}</strong> · ${esc(inv.invoice_date)}</p>
            <div class="v-meta"><span class="tag tag-${esc(inv.severity)}">${esc(inv.severity)}</span><span>${esc(inv.headline)}</span></div>
          </div>
          <div class="v-amt hide-sm">${fmtMoney(inv.agreed_usd)}</div>
          <div class="v-amt billed hide-sm">${fmtMoney(inv.billed_usd)}</div>
          <div class="v-diff ${inv.overcharge_usd>0?'':'ok'}">${inv.overcharge_usd>0?('+'+fmtMoney(inv.overcharge_usd)):'Clean'}</div>
          <div style="text-align:right;color:var(--muted-fg)">${inv.alerts_count?'›':''}</div>
        </div>`).join('')}
      </div>

      <div class="panel card-pad">
        <h2 class="section-title">Hindsight memory timeline</h2>
        <p class="section-sub">${(d.memories||[]).length} retained events for ${esc(v.name)}</p>
        <div style="margin-top:12px">
          ${(d.memories||[]).slice(0, 8).map(m => `<div class="mem-item"><span class="mem-cat">${esc(m.category)}</span><span class="mono" style="color:var(--muted-fg);margin-right:8px">${esc(m.event_date)}</span>${esc(m.content)}</div>`).join('')}
        </div>
      </div>
    </div>

    <div class="panel card-pad">
      <div class="card-title">Contract ${esc(c.contract_id || '')}</div>
      <div class="card-sub">Master supply agreement · ${esc(c.currency || 'USD')}</div>
      <dl style="margin-top:12px">
        <div class="term"><dt>Effective</dt><dd>${esc(c.effective_date)} to ${esc(c.end_date)}</dd></div>
        <div class="term"><dt>Price lock</dt><dd class="${lock.enabled?'up-warn':''}">${lock.enabled ? `Locked to ${esc(lock.end_date)}` : 'None'}</dd></div>
        <div class="term"><dt>Post-lock max increase</dt><dd>${esc(c.post_lock_max_annual_increase_pct ?? 0)}% / yr</dd></div>
        <div class="term"><dt>Escalation index</dt><dd>${esc(c.post_lock_escalation_index || 'None')}</dd></div>
        <div class="term"><dt>Payment terms</dt><dd>Net ${esc(c.payment_terms_days ?? '—')} days</dd></div>
        <div class="term"><dt>Shipping terms</dt><dd>${esc(c.incoterm || '—')}</dd></div>
        <div class="term"><dt>Allowed fees</dt><dd>${esc((c.permitted_fee_types||[]).join(', ') || 'None')}</dd></div>
      </dl>
      <div style="margin-top:16px">
        <div class="eyebrow" style="margin-bottom:8px">Contracted Line Items</div>
        ${(c.line_items||[]).map(li => `<div class="term"><dt>${esc(li.sku)} <small>(${esc(li.unit)})</small></dt><dd>${esc(c.currency)} ${esc(li.unit_price)}</dd></div>`).join('')}
      </div>
      <div class="contract-text">
        <b>Clauses:</b> <span class="clause-hl">${esc((c.clauses||[])[0] || c.contract_text || '')}</span>
        ${(c.clauses||[]).slice(1,3).map(cl => ` ${esc(cl)}`).join('')}
      </div>
    </div>
  </div>`;
}

function renderUpload() {
  const contracts = STATE.contracts || [];
  const first = contracts[0] || {};
  const amendments = STATE.dashboard?.amendments || [];
  return `
  <div><h1 class="page-title">Upload / Inbox</h1><p class="section-sub">Screen a new invoice live against the SHA-256 verified contract baseline, audit log, and Hindsight memory.</p></div>
  <div class="split">
    <div class="panel card-pad">
      <div class="card-title">Screen incoming invoice</div>
      <div class="card-sub" style="margin-bottom:16px">Try bumping the unit price by +4.5% to watch the price-lock violation trigger instantly.</div>
      <form id="invoice-form" onsubmit="submitInvoice(event)" class="form-grid">
        <div class="field"><label>Invoice ID</label><input id="f-inv-id" value="DEMO-INV-2025-901" required></div>
        <div class="field"><label>Contract / Vendor</label>
          <select id="f-contract" onchange="onContractPick(this.value)">
            ${contracts.map(c => `<option value="${esc(c.contract_id)}">${esc(c.contract_id)} — ${esc(c.vendor.name)}</option>`).join('')}
          </select>
        </div>
        <div class="field"><label>SKU</label><input id="f-sku" value="${esc((first.line_items||[])[0]?.sku || '')}" required></div>
        <div class="field"><label>Unit</label><input id="f-unit" value="${esc((first.line_items||[])[0]?.unit || 'each')}" required></div>
        <div class="field"><label>Quantity</label><input id="f-qty" type="number" step="0.01" value="1000" required></div>
        <div class="field"><label>Billed Unit Price (<span id="f-cur-lbl">${esc(first.currency||'USD')}</span>)</label><input id="f-price" type="number" step="0.0001" value="${((first.line_items||[])[0]?.unit_price * 1.045 || 1.8686).toFixed(4)}" required></div>
        <div class="field"><label>Invoice Date</label><input id="f-date" type="date" value="2025-05-22" required></div>
        <div class="field"><label>Payment Terms (days)</label><input id="f-terms" type="number" value="${esc(first.payment_terms_days || 60)}"></div>
        <div class="field"><label>Shipping Incoterm</label><input id="f-inco" value="${esc(first.incoterm || 'EXW')}"></div>
        <div class="field"><label>Extra Fee Type (optional)</label><input id="f-fee-type" placeholder="e.g. fuel_surcharge"></div>
        <div class="field full"><label>Extra Fee Amount (optional)</label><input id="f-fee-amt" type="number" step="0.01" value="0"></div>
        <div class="field full"><button class="btn btn-primary" type="submit">Validate &amp; screen invoice</button></div>
      </form>
      <div id="upload-result" style="margin-top:16px"></div>
    </div>

    <div class="panel card-pad">
      <div class="card-title">Incoming contract amendments</div>
      <div class="card-sub" style="margin-bottom:14px">Proposals are reviewed separately and never silently overwrite approved contracts.</div>
      ${amendments.map(a => `<div class="mem-item" style="padding:14px;margin-bottom:10px">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <strong>${esc(a.amendment_id)} · ${esc(a.vendor_name)}</strong>
          <span class="tag tag-review">${esc(a.document_status)}</span>
        </div>
        <div class="eyebrow" style="margin:6px 0">Base: ${esc(a.base_contract_id)} · Received ${esc(a.received_date)} → Effective ${esc(a.proposed_effective_date)}</div>
        <div style="font-size:12.5px;color:var(--muted-fg);margin-bottom:10px">
          ${((a.changes||{}).line_items||[]).map(li => `${esc(li.sku)}: ${li.contract_unit_price} → <strong>${li.proposed_unit_price} (+${li.change_pct}%)</strong>`).join('<br>')}
        </div>
        <button class="btn btn-outline btn-sm" onclick="draftDisputeFor('${esc(a.amendment_id)}')">Draft response email</button>
      </div>`).join('')}
    </div>
  </div>`;
}

function renderContracts() {
  const sec = STATE.security || {};
  const list = STATE.contracts || [];
  return `
  <div class="section-head">
    <div><h1 class="page-title">Contract watch</h1><p class="section-sub">${list.length} active agreements protected by SHA-256 baseline hashing.</p></div>
    <span class="tag ${sec.contract_integrity_valid?'tag-ok':'tag-high'}">${sec.contract_integrity_valid?'SHA-256 baseline verified':'Integrity warning!'}</span>
  </div>
  <div class="variance">
    <table class="data-table">
      <thead><tr><th>Contract</th><th>Vendor</th><th>Price lock</th><th>Max post-lock</th><th>Index</th><th>Terms</th><th>Currency</th></tr></thead>
      <tbody>
        ${list.map(c => {
          const lk = c.price_lock || {};
          return `<tr style="cursor:pointer" onclick="go('vendor-detail','${esc(c.vendor.vendor_id)}')">
            <td class="mono"><strong>${esc(c.contract_id)}</strong></td>
            <td>${esc(c.vendor.name)}<div style="font-size:11.5px;color:var(--muted-fg)">${esc(c.vendor.category)}</div></td>
            <td>${lk.enabled ? `<span class="tag tag-medium">Until ${esc(lk.end_date)}</span>` : `<span class="tag">None</span>`}</td>
            <td>${esc(c.post_lock_max_annual_increase_pct ?? 0)}% / yr</td>
            <td>${esc(c.post_lock_escalation_index || '—')}</td>
            <td>Net ${esc(c.payment_terms_days)} · ${esc(c.incoterm)}</td>
            <td class="mono">${esc(c.currency)}</td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  </div>`;
}

function renderDisputes() {
  const list = STATE.disputes || [];
  const quickTargets = (STATE.dashboard?.alerts || []).filter(a => a.severity === 'high').slice(0, 6);
  return `
  <div class="section-head">
    <div><h1 class="page-title">Disputes</h1><p class="section-sub">Hindsight-grounded supplier emails. Recording outcomes teaches the agent which tactic works per vendor.</p></div>
  </div>
  <div class="panel card-pad">
    <div class="card-title">Quick-draft from top high-severity alerts</div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:12px">
      ${quickTargets.map(a => `<button class="btn btn-outline btn-sm" onclick="draftDisputeFor('${esc(a.invoice_id || a.amendment_id)}')">${esc(a.vendor_name)} · ${esc(a.invoice_id || a.amendment_id)}</button>`).join('')}
    </div>
  </div>
  ${list.length ? list.map(d => `<div class="panel card-pad">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap">
      <div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <strong style="font-size:16px">${esc(d.subject)}</strong>
          <span class="tag tag-${esc(d.status)}">${esc(d.status)}</span>
          <span class="tag tag-review">${esc(d.tactic)}</span>
          <span class="tag">${esc(d.generator)}</span>
        </div>
        <div class="eyebrow" style="margin-top:6px">${esc(d.dispute_id)} · ${esc(d.vendor_name)} · Est. ${fmtMoney(d.estimated_overcharge_usd)} · ${d.memories_recalled} memories recalled</div>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn btn-outline btn-sm" onclick="copyText(${JSON.stringify(d.subject + '\n\n' + d.body)})">Copy email</button>
        ${d.status !== 'resolved' ? `<button class="btn btn-ok btn-sm" onclick="openOutcomeModal('${esc(d.dispute_id)}', ${d.estimated_overcharge_usd})">Log vendor reply / credit</button>` : `<span class="tag tag-ok">Recovered ${fmtMoney(d.amount_recovered)}</span>`}
      </div>
    </div>
    <div class="email-pre" style="margin-top:14px">${esc(d.body)}</div>
  </div>`).join('') : `<div class="panel card-pad" style="color:var(--muted-fg)">No disputes drafted yet. Click any high-severity alert above to generate a memory-aware dispute email.</div>`}`;
}

function renderMonthPlan() {
  const p = STATE.monthPlan;
  if (!p) return '';
  return `
  <div class="risk-hero">
    <div>
      <div class="eyebrow">Active monthly recovery plan (persisted)</div>
      <div class="risk-figure"><span class="cur">$</span>${splitMoney(p.recovered_usd)[0]}<span class="cents">.${splitMoney(p.recovered_usd)[1]}</span></div>
      <div class="risk-label">recovered so far · goal ${fmtMoney(p.goal_usd)}</div>
      <p class="risk-sentence">Completing the remaining review sessions addresses approximately <strong>${fmtMoney(p.expected_remaining_usd)}</strong> in open vendor discrepancies.</p>
      <div class="hero-actions">
        <button class="btn btn-primary" onclick="go('dashboard')">Start today's session →</button>
        <button class="btn btn-outline" onclick="openGoalModal(${p.goal_usd})">Change goal</button>
        <button class="btn btn-outline" onclick="openAddSessionModal()">+ Add session</button>
      </div>
    </div>
    <div class="plan-measure">
      <div class="measure-title">Next session</div>
      <div style="font-size:19px;font-weight:600;margin:6px 0">${esc(p.next_session.when)}</div>
      <p class="measure-note">${esc(p.next_session.summary)}</p>
      <div style="margin-top:10px;font-size:13px;color:var(--primary);font-weight:600">${fmtMoney(p.next_session.amount_at_stake_usd)} at stake</div>
    </div>
  </div>
  <div class="panel card-pad">
    <div class="card-title">The month at a glance</div>
    <div class="mt-weeks">
      ${p.weeks.map(w => `<div>
        <div style="display:flex;justify-content:space-between;font-weight:600;font-size:13px"><span>${esc(w.label)}</span><span style="color:var(--muted-fg);font-weight:400">${esc(w.status)}</span></div>
        <div style="margin-top:8px">${w.sessions.map(s => `<span class="mt-dot ${s.state}" title="${esc(s.task)}"></span>`).join('')}</div>
        <div class="mt-bar"><i class="${w.completed?'':'plan'}" style="width:${w.completed?100:65}%"></i></div>
        <div style="font-size:13.5px;font-weight:600">${fmtMoney(w.amount_usd)}</div>
      </div>`).join('')}
    </div>
  </div>
  <div class="variance">
    ${p.weeks.map((w, wi) => `<div style="padding:18px 20px;border-bottom:1px solid var(--border)">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <strong>${esc(w.label)} — ${esc(w.status)}</strong>
        <span style="font-weight:600;color:${w.completed?'var(--ok)':'var(--muted-fg)'}">${fmtMoney(w.amount_usd)}</span>
      </div>
      ${w.sessions.map(s => `<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;padding:7px 0;font-size:13.5px">
        <span style="${s.state==='skipped'?'text-decoration:line-through;color:var(--muted-fg)':''}"><span style="color:var(--muted-fg);display:inline-block;width:44px">${esc(s.day)}</span>${esc(s.task)}</span>
        <div style="display:flex;gap:6px;align-items:center">
          <span class="tag ${s.state==='done'?'tag-ok':(s.state==='today'?'tag-review':'')}">${esc(s.state)}</span>
          ${s.session_id ? `<button class="btn btn-outline btn-sm" style="height:26px;padding:0 10px;font-size:11px" onclick="updateSession('${esc(s.session_id)}','${s.state==='done'?'planned':'done'}')">${s.state==='done'?'Reopen':'Done'}</button>` : ''}
          ${s.session_id ? `<button class="btn btn-outline btn-sm" style="height:26px;padding:0 10px;font-size:11px" onclick="updateSession('${esc(s.session_id)}','skipped')">Skip</button>` : ''}
          ${s.session_id && wi < p.weeks.length - 1 ? `<button class="btn btn-outline btn-sm" style="height:26px;padding:0 10px;font-size:11px" onclick="moveSession('${esc(s.session_id)}',${wi+1})">Next wk</button>` : ''}
        </div>
      </div>`).join('')}
    </div>`).join('')}
  </div>`;
}

function renderNotifications() {
  const n = STATE.notifications || { total: 0, unread: 0, read_count: 0, high_only: false, counts: {}, items: [] };
  const c = n.counts;
  const allIds = n.items.map(it => it.id);
  return `
  <div class="risk-hero">
    <div>
      <div class="eyebrow">Real-time operational feed (persisted)</div>
      <div class="risk-figure">${n.unread}<span class="cents" style="font-size:28px;margin:24px 0 0 10px">of ${n.total} unread</span></div>
      <p class="risk-sentence">Prioritized overcharge alerts, pending amendment reviews, vendor replies, and security log events.</p>
      <div class="hero-actions">
        <button class="btn btn-primary btn-sm" onclick='notifAction("mark_all_read", { notif_ids: ${JSON.stringify(allIds)} })'>Mark all read</button>
        <button class="btn btn-outline btn-sm" onclick='notifAction("clear_read", {})'>Clear ${n.read_count || 0} read</button>
        <button class="btn btn-outline btn-sm" onclick='notifAction("set_high_only", { high_only: ${!n.high_only} })'>${n.high_only ? 'Showing high severity only' : 'Email/filter: High severity only'}</button>
        <button class="btn btn-outline btn-sm" onclick='notifAction("reset", {})'>Restore dismissed</button>
      </div>
    </div>
    <div class="plan-measure">
      <div class="measure-title">Activity mix</div>
      <div class="mix-bar">
        <i style="flex:${Math.max(1,c.overcharge||0)};background:var(--bad)"></i>
        <i style="flex:${Math.max(1,c.renewal||0)};background:var(--warn)"></i>
        <i style="flex:${Math.max(1,c.reply||0)};background:var(--primary)"></i>
        <i style="flex:${Math.max(1,c.credit||0)};background:var(--ok)"></i>
      </div>
      <div style="font-size:12.5px;color:var(--muted-fg);display:grid;grid-template-columns:1fr 1fr;gap:6px">
        <span>Overcharges: <strong>${c.overcharge||0}</strong></span>
        <span>Renewals/Amend: <strong>${c.renewal||0}</strong></span>
        <span>Dispute drafts: <strong>${c.reply||0}</strong></span>
        <span>Credits logged: <strong>${c.credit||0}</strong></span>
      </div>
    </div>
  </div>
  <div class="variance">
    ${n.items.length ? n.items.map(it => `<div class="v-row" style="opacity:${it.unread?'1':'0.62'}">
      <div onclick="${it.vendor_id?`go('vendor-detail','${esc(it.vendor_id)}')`:''}">
        <p class="v-sentence">${it.unread?'<span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--primary);margin-right:8px;vertical-align:middle"></span>':''}<strong>${esc(it.title)}</strong></p>
        <div class="v-meta"><span class="tag tag-${it.severity==='ok'?'ok':(it.severity==='warn'?'medium':(it.severity==='high'?'high':'review'))}">${esc(it.kind)}</span><span>${esc(it.detail)}</span></div>
      </div>
      <div class="v-amt hide-sm">${esc(it.time)}</div>
      <div class="v-amt hide-sm mono">${esc(it.ref_id||'')}</div>
      <div class="v-diff ${it.kind==='credit'?'ok':''}">${it.amount_usd>0?fmtMoney(it.amount_usd):'—'}</div>
      <div style="display:flex;gap:4px;justify-content:flex-end">
        ${it.unread ? `<button class="icon-btn" style="width:28px;height:28px" title="Mark read" onclick='event.stopPropagation();notifAction("mark_read",{notif_id:${JSON.stringify(it.id)}})'>✓</button>` : ''}
        <button class="icon-btn" style="width:28px;height:28px" title="Dismiss" onclick='event.stopPropagation();notifAction("dismiss",{notif_id:${JSON.stringify(it.id)}})'>×</button>
      </div>
    </div>`).join('') : `<div style="padding:28px;text-align:center;color:var(--muted-fg)">All caught up! Click "Restore dismissed" to bring back cleared items.</div>`}
  </div>`;
}

function renderReports() {
  const s = STATE.dashboard.summary;
  const sec = STATE.security || {};
  const mem = STATE.dashboard.memory;
  return `
  <div class="section-head">
    <div><h1 class="page-title">Reports &amp; Audit log</h1><p class="section-sub">Cryptographic contract integrity, append-only hash-chained audit logs, and Hindsight memory sync status.</p></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <a class="btn btn-outline btn-sm" href="/api/export/findings.csv" download>Export CSV</a>
      <a class="btn btn-outline btn-sm" href="/api/export/findings.json" download>Export JSON</a>
      <button class="btn btn-primary btn-sm" onclick="syncMemory()">Sync Hindsight Memory</button>
    </div>
  </div>
  <div class="kpi-strip">
    <div class="kpi-cell"><div class="kpi-label">Contract baseline</div><div class="kpi-num ${sec.contract_integrity_valid?'up-good':'up-bad'}">${sec.contract_integrity_valid?'Verified':'Tampered'}</div><div class="kpi-delta">SHA-256 checked</div></div>
    <div class="kpi-cell"><div class="kpi-label">Audit hash chain</div><div class="kpi-num ${sec.audit_log_valid?'up-good':'up-bad'}">${sec.audit_log_valid?'Intact':'Broken'}</div><div class="kpi-delta">${(sec.audit_entries||[]).length} recent events</div></div>
    <div class="kpi-cell"><div class="kpi-label">Hindsight memory</div><div class="kpi-num">${mem.total_memories}</div><div class="kpi-delta">${esc(mem.mode_label)}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Benchmark F1</div><div class="kpi-num up-good">100.0%</div><div class="kpi-delta">Synthetic eval split (TP 201 / FP 0)</div></div>
  </div>
  <div class="split">
    <div class="panel card-pad">
      <div class="card-title">Findings by category</div>
      <div style="margin-top:12px">
        ${Object.entries(s.category_counts||{}).sort((a,b)=>b[1]-a[1]).map(([k,v]) =>
          `<div class="term"><dt>${esc(k.replace(/_/g,' '))}</dt><dd><strong>${v}</strong></dd></div>`
        ).join('')}
      </div>
    </div>
    <div class="panel card-pad">
      <div class="card-title">Recent audit log entries</div>
      <div style="margin-top:12px;max-height:360px;overflow-y:auto">
        ${(sec.audit_entries||[]).slice(0,18).map(e => `<div class="mem-item">
          <span class="mem-cat">${esc(e.action)}</span>
          <span class="mono" style="color:var(--muted-fg)">${esc(String(e.timestamp||'').slice(0,19).replace('T',' '))} · ${esc(e.actor)}</span>
          <div class="mono" style="color:var(--muted-fg);margin-top:3px">hash: ${esc(String(e.entry_hash||'').slice(0,20))}…</div>
        </div>`).join('')}
      </div>
    </div>
  </div>`;
}

function setFilter(key, val) {
  STATE.filters[key] = val;
  if (key !== 'page') STATE.filters.page = 1;
  document.getElementById('view-root').innerHTML = renderDashboard();
}

async function switchCompareVendor(vendorId) {
  STATE.compareVendorId = vendorId;
  STATE.compare = await api(`/api/memory/compare/${vendorId}`);
  document.getElementById('view-root').innerHTML = renderDashboard();
}

function onContractPick(cid) {
  const c = (STATE.contracts || []).find(x => x.contract_id === cid);
  if (!c) return;
  const li = (c.line_items || [])[0];
  if (li) {
    document.getElementById('f-sku').value = li.sku;
    document.getElementById('f-unit').value = li.unit;
    document.getElementById('f-price').value = (li.unit_price * 1.045).toFixed(4);
  }
  document.getElementById('f-cur-lbl').textContent = c.currency || 'USD';
  document.getElementById('f-terms').value = c.payment_terms_days || 45;
  document.getElementById('f-inco').value = c.incoterm || 'EXW';
}

async function submitInvoice(ev) {
  ev.preventDefault();
  const cid = document.getElementById('f-contract').value;
  const c = (STATE.contracts || []).find(x => x.contract_id === cid);
  const feeType = document.getElementById('f-fee-type').value.trim();
  const feeAmt = parseFloat(document.getElementById('f-fee-amt').value || '0');
  const payload = {
    invoice_id: document.getElementById('f-inv-id').value.trim(),
    vendor_id: c.vendor.vendor_id,
    contract_id: cid,
    po_id: 'AUTO-PO',
    invoice_date: document.getElementById('f-date').value,
    currency: c.currency || 'USD',
    payment_terms_days: parseInt(document.getElementById('f-terms').value || '45', 10),
    incoterm: document.getElementById('f-inco').value.trim() || c.incoterm,
    lines: [{
      sku: document.getElementById('f-sku').value.trim(),
      unit: document.getElementById('f-unit').value.trim(),
      quantity: parseFloat(document.getElementById('f-qty').value),
      unit_price: parseFloat(document.getElementById('f-price').value),
    }],
    fees: feeType && feeAmt > 0 ? [{ type: feeType, description: feeType, amount: feeAmt }] : [],
  };
  const out = document.getElementById('upload-result');
  out.innerHTML = '<div class="eyebrow">Validating, checking contract baseline &amp; updating Hindsight memory…</div>';
  try {
    const res = await api('/api/invoices/screen', { method: 'POST', body: JSON.stringify(payload) });
    out.innerHTML = `<div class="mem-item" style="border-color:${res.findings.length?'var(--bad)':'var(--ok)'}">
      <strong>${res.findings.length ? `FLAGGED (${res.findings.length} discrepancies found)` : 'CLEAN — matches contract terms'}</strong>
      ${res.findings.map(f => `<div style="margin-top:6px"><span class="tag tag-${esc(f.severity)}">${esc(f.severity)}</span> ${esc(f.message)}</div>`).join('')}
      ${res.findings.length ? `<button class="btn btn-primary btn-sm" style="margin-top:12px" onclick="draftDisputeFor('${esc(res.invoice_id)}')">Draft dispute email</button>` : ''}
    </div>`;
    toast(`Screened ${res.invoice_id} (${res.status})`);
    STATE.dashboard = await api('/api/dashboard');
    renderNav();
  } catch (err) {
    out.innerHTML = `<div class="mem-item" style="border-color:var(--bad);color:var(--bad)">${esc(err.message)}</div>`;
  }
}

function closeModal() {
  document.getElementById('modal-root').classList.add('hidden');
}

function openAlertModal(fid) {
  const a = (STATE.dashboard?.alerts || []).find(x => x.finding_id === fid);
  if (!a) return;
  const ref = a.invoice_id || a.amendment_id || a.contract_id;
  const m = document.getElementById('modal-root');
  m.innerHTML = `<div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
      <div>
        <div style="display:flex;gap:8px;align-items:center"><span class="tag tag-${esc(a.severity)}">${esc(a.severity)}</span><span class="tag">${esc(String(a.category).replace(/_/g,' '))}</span><span class="mono" style="color:var(--muted-fg)">${esc(ref)}</span></div>
        <h2 class="section-title" style="margin-top:10px">${esc(a.vendor_name)}</h2>
      </div>
      <button class="icon-btn" onclick="closeModal()">✕</button>
    </div>
    <p style="font-size:15px;line-height:1.6;margin:14px 0">${esc(a.message)}</p>
    <div class="term"><dt>Estimated Overcharge</dt><dd style="color:var(--bad)"><strong>${esc(a.display_diff)}</strong></dd></div>
    <div class="term"><dt>Confidence / Macro Evidence</dt><dd>${a.confidence_pct || 94}% · <span class="tag">${esc(a.macro_badge || 'Contract baseline')}</span></dd></div>
    <div class="term"><dt>Contract / Date</dt><dd>${esc(a.contract_id)} · ${esc(a.invoice_date || 'N/A')}</dd></div>
    <div class="term"><dt>Evidence Packet</dt><dd class="mono">${esc(a.evidence_id || 'N/A')} ${a.evidence_hash ? `(${esc(a.evidence_hash.slice(0,12))}…)` : ''}</dd></div>
    <div class="term"><dt>Review Status</dt><dd><span class="tag tag-${esc(a.status)}">${esc(a.status)}</span></dd></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:20px">
      <button class="btn btn-primary btn-sm" onclick="closeModal();draftDisputeFor('${esc(ref)}')">Draft dispute email</button>
      <button class="btn btn-outline btn-sm" onclick="closeModal();go('vendor-detail','${esc(a.vendor_id)}')">Open vendor history</button>
      <button class="btn btn-ok btn-sm" onclick="reviewAlert('${esc(fid)}','approved')">Approve (RBAC)</button>
      <button class="btn btn-danger btn-sm" onclick="reviewAlert('${esc(fid)}','rejected')">Reject (RBAC)</button>
    </div>
  </div>`;
  m.classList.remove('hidden');
}

async function reviewAlert(fid, decision) {
  const u = STATE.userMap[STATE.role];
  try {
    const res = await api('/api/findings/review', {
      method: 'POST',
      body: JSON.stringify({ finding_id: fid, decision, role: STATE.role, user_id: u.id, remarks: `Reviewed in dashboard by ${u.name}` }),
    });
    toast(res.message);
    closeModal();
    STATE.dashboard = await api('/api/dashboard');
    renderNav();
    document.getElementById('view-root').innerHTML = renderDashboard();
  } catch (err) {
    toast(`RBAC: ${err.message}`);
  }
}

async function draftDisputeFor(refId, tactic = null) {
  try {
    toast(`Recalling Hindsight memory & drafting dispute for ${refId}…`);
    const draft = await api('/api/disputes/draft', {
      method: 'POST',
      body: JSON.stringify({ ref_id: refId, tactic }),
    });
    STATE.disputes = (await api('/api/disputes')).disputes;
    STATE.dashboard = await api('/api/dashboard');
    renderNav();
    const m = document.getElementById('modal-root');
    m.innerHTML = `<div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
        <div>
          <span class="tag tag-review">Hindsight tactic: ${esc(draft.tactic)}</span>
          <span class="tag">${esc(draft.generator)}</span>
          <h2 class="section-title" style="margin-top:8px">${esc(draft.subject)}</h2>
        </div>
        <button class="icon-btn" onclick="closeModal()">✕</button>
      </div>
      <div class="eyebrow" style="margin:10px 0">${esc(draft.recommendation_reason)}</div>
      <div class="email-pre">${esc(draft.body)}</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">
        <button class="btn btn-primary btn-sm" onclick="copyText(${JSON.stringify(draft.subject + '\n\n' + draft.body)})">Copy email</button>
        <button class="btn btn-outline btn-sm" onclick="draftDisputeFor('${esc(refId)}','collaborative')">Collaborative tone</button>
        <button class="btn btn-outline btn-sm" onclick="draftDisputeFor('${esc(refId)}','firm')">Firm tone</button>
        <button class="btn btn-outline btn-sm" onclick="draftDisputeFor('${esc(refId)}','escalation')">Escalation tone</button>
        <button class="btn btn-ok btn-sm" onclick="closeModal();go('disputes')">View all disputes</button>
      </div>
    </div>`;
    m.classList.remove('hidden');
  } catch (err) {
    toast(err.message);
  }
}

function openOutcomeModal(disputeId, estAmt) {
  const m = document.getElementById('modal-root');
  m.innerHTML = `<div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <h2 class="section-title">Log vendor reply &amp; teach Hindsight</h2>
      <button class="icon-btn" onclick="closeModal()">✕</button>
    </div>
    <p class="section-sub" style="margin:6px 0 16px">Saving this outcome writes back into Hindsight memory so future disputes pick the winning tone automatically.</p>
    <form onsubmit="submitOutcome(event,'${esc(disputeId)}')" class="form-grid">
      <div class="field"><label>Outcome</label>
        <select id="o-outcome"><option value="credited">Credited (full)</option><option value="partial_credit">Partial credit</option><option value="accepted">Accepted revised invoice</option><option value="pushed_back">Vendor pushed back</option></select>
      </div>
      <div class="field"><label>Amount recovered (USD)</label><input id="o-amt" type="number" step="0.01" value="${Number(estAmt||0).toFixed(2)}"></div>
      <div class="field full"><label>Vendor contact name</label><input id="o-contact" placeholder="e.g. R. Okafor"></div>
      <div class="field full"><label>Vendor reply / lesson learned</label><textarea id="o-notes" rows="3" placeholder="e.g. Agreed to issue credit note after seeing clause 4.2 and SHA-256 evidence packet."></textarea></div>
      <div class="field full"><button class="btn btn-primary" type="submit">Save &amp; retain in Hindsight</button></div>
    </form>
  </div>`;
  m.classList.remove('hidden');
}

async function submitOutcome(ev, disputeId) {
  ev.preventDefault();
  try {
    await api('/api/disputes/outcome', {
      method: 'POST',
      body: JSON.stringify({
        dispute_id: disputeId,
        outcome: document.getElementById('o-outcome').value,
        amount_recovered: parseFloat(document.getElementById('o-amt').value || '0'),
        contact_name: document.getElementById('o-contact').value.trim(),
        notes: document.getElementById('o-notes').value.trim(),
      }),
    });
    closeModal();
    toast('Outcome saved & retained in Hindsight memory!');
    STATE.dashboard = await api('/api/dashboard');
    STATE.compare = null;
    await go('disputes');
  } catch (err) {
    toast(err.message);
  }
}

async function syncMemory() {
  try {
    const res = await api('/api/memory/sync', { method: 'POST' });
    toast(`Hindsight synced: +${res.added} new (${res.total_memories} total)`);
    STATE.dashboard = await api('/api/dashboard');
    document.getElementById('view-root').innerHTML = renderReports();
  } catch (err) {
    toast(err.message);
  }
}

async function runTrendScan() {
  try {
    toast('Running full trend scan across contracts & invoices…');
    const scan = await api('/api/scan/run', { method: 'POST' });
    STATE.dashboard = await api('/api/dashboard');
    STATE.notifications = await api('/api/notifications');
    renderNav();
    toast(`Scan #${scan.scan_count} done in ${scan.last_scan_duration_ms}ms — ${scan.last_drifts} drift flags, ${scan.last_fair_changes} fair changes`);
    if (STATE.view === 'dashboard') document.getElementById('view-root').innerHTML = renderDashboard();
  } catch (err) {
    toast(`Scan failed: ${err.message}`);
  }
}

function openGoalModal(currentGoal) {
  const m = document.getElementById('modal-root');
  m.innerHTML = `<div class="modal" style="width:460px">
    <div style="display:flex;justify-content:space-between;align-items:center"><h2 class="section-title">Update monthly recovery goal</h2><button class="icon-btn" onclick="closeModal()">✕</button></div>
    <form onsubmit="saveGoal(event)" class="form-grid" style="margin-top:16px">
      <div class="field full"><label>Goal (USD)</label><input id="g-usd" type="number" step="50" min="100" value="${Number(currentGoal||6500).toFixed(2)}" required></div>
      <div class="field full"><button class="btn btn-primary" type="submit">Save goal</button></div>
    </form>
  </div>`;
  m.classList.remove('hidden');
}

async function saveGoal(ev) {
  ev.preventDefault();
  try {
    STATE.monthPlan = await api('/api/month-plan/goal', { method: 'POST', body: JSON.stringify({ goal_usd: parseFloat(document.getElementById('g-usd').value) }) });
    closeModal();
    toast('Monthly recovery goal saved!');
    document.getElementById('view-root').innerHTML = renderMonthPlan();
  } catch (err) { toast(err.message); }
}

function openAddSessionModal() {
  const m = document.getElementById('modal-root');
  m.innerHTML = `<div class="modal" style="width:520px">
    <div style="display:flex;justify-content:space-between;align-items:center"><h2 class="section-title">Add review session</h2><button class="icon-btn" onclick="closeModal()">✕</button></div>
    <form onsubmit="saveNewSession(event)" class="form-grid" style="margin-top:16px">
      <div class="field"><label>Week</label><select id="ns-week"><option value="0">Week 1</option><option value="1">Week 2</option><option value="2" selected>Week 3</option><option value="3">Week 4</option></select></div>
      <div class="field"><label>Day</label><input id="ns-day" value="Fri" required></div>
      <div class="field full"><label>Task</label><input id="ns-task" placeholder="e.g. Call vendor regarding fuel surcharge clause" required></div>
      <div class="field full"><button class="btn btn-primary" type="submit">Add session</button></div>
    </form>
  </div>`;
  m.classList.remove('hidden');
}

async function saveNewSession(ev) {
  ev.preventDefault();
  try {
    STATE.monthPlan = await api('/api/month-plan/session', {
      method: 'POST',
      body: JSON.stringify({ action: 'add', week_index: parseInt(document.getElementById('ns-week').value, 10), day: document.getElementById('ns-day').value, task: document.getElementById('ns-task').value }),
    });
    closeModal();
    toast('Session added to month plan!');
    document.getElementById('view-root').innerHTML = renderMonthPlan();
  } catch (err) { toast(err.message); }
}

async function updateSession(sessionId, newState) {
  try {
    STATE.monthPlan = await api('/api/month-plan/session', { method: 'POST', body: JSON.stringify({ action: 'update', session_id: sessionId, state: newState }) });
    document.getElementById('view-root').innerHTML = renderMonthPlan();
  } catch (err) { toast(err.message); }
}

async function moveSession(sessionId, moveToWeek) {
  try {
    STATE.monthPlan = await api('/api/month-plan/session', { method: 'POST', body: JSON.stringify({ action: 'move', session_id: sessionId, move_to_week: moveToWeek }) });
    toast(`Moved session to Week ${moveToWeek + 1}`);
    document.getElementById('view-root').innerHTML = renderMonthPlan();
  } catch (err) { toast(err.message); }
}

async function notifAction(action, extra) {
  try {
    STATE.notifications = await api('/api/notifications/state', { method: 'POST', body: JSON.stringify({ action, ...(extra || {}) }) });
    renderNav();
    document.getElementById('view-root').innerHTML = renderNotifications();
  } catch (err) { toast(err.message); }
}

function copyText(txt) {
  navigator.clipboard?.writeText(txt).then(() => toast('Copied to clipboard!')).catch(() => toast('Select text to copy.'));
}

// Wire controls
document.getElementById('theme-toggle').addEventListener('click', () => {
  const html = document.documentElement;
  html.setAttribute('data-theme', html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
});
document.getElementById('notif-bell').addEventListener('click', () => go('notifications'));
document.getElementById('role-select').addEventListener('change', e => {
  STATE.role = e.target.value;
  const u = STATE.userMap[STATE.role];
  document.getElementById('user-avatar').textContent = u.initials;
  document.getElementById('user-name').textContent = u.name;
  document.getElementById('user-role-label').textContent = u.label;
  toast(`Switched role to ${u.label}`);
  if (STATE.view === 'dashboard') document.getElementById('view-root').innerHTML = renderDashboard();
});
document.getElementById('global-search').addEventListener('input', e => {
  STATE.filters.search = e.target.value;
  STATE.filters.page = 1;
  if (STATE.view === 'dashboard') document.getElementById('view-root').innerHTML = renderDashboard();
  if (STATE.view === 'vendors') document.getElementById('view-root').innerHTML = renderVendors();
});
document.addEventListener('keydown', e => {
  if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
    e.preventDefault();
    document.getElementById('global-search').focus();
  }
  if (e.key === 'Escape') closeModal();
});
document.getElementById('modal-root').addEventListener('click', e => {
  if (e.target.id === 'modal-root') closeModal();
});

(async function init() {
  try {
    const [dash, disputes, notifs] = await Promise.all([
      api('/api/dashboard'),
      api('/api/disputes'),
      api('/api/notifications'),
    ]);
    STATE.dashboard = dash;
    STATE.disputes = disputes.disputes || [];
    STATE.notifications = notifs;
    await go('dashboard');
  } catch (err) {
    document.getElementById('view-root').innerHTML = `<div class="panel card-pad" style="color:var(--bad)">Failed to load dashboard data: ${esc(err.message)}</div>`;
  }
})();
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    data_dir: Path = PROJECT_ROOT / "data" / "full"
    output_dir: Path = PROJECT_ROOT / "reports"
    lock = threading.Lock()

    def log_message(self, format: str, *args: Any) -> None:
        return  # quiet console output

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html: str, status: int = 200) -> None:
        raw = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._send_html(DASHBOARD_HTML)
            return

        if path == "/api/health":
            mem = HindsightMemory()
            self._send_json({"status": "ok", "memory_mode": mem.mode, "memory_mode_label": mem.mode_label})
            return

        if path == "/api/dashboard":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            mem = HindsightMemory()
            self._send_json({
                "summary": enr["summary"],
                "monthly_overcharge": enr["monthly_overcharge"],
                "top_vendors": enr["top_vendors"],
                "all_vendor_options": [{"vendor_id": v["vendor_id"], "name": v["name"]} for v in enr["vendors"]],
                "alerts": enr["alerts"],
                "fair_changes": enr["fair_changes"],
                "amendments": enr["amendments"],
                "memory": mem.status(),
                "scan": get_scan_state(self.output_dir),
            })
            return

        if path == "/api/vendors":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            self._send_json({"vendors": enr["vendors"]})
            return

        if path.startswith("/api/vendors/") and path.endswith("/evidence"):
            vid = urllib.parse.unquote(path[len("/api/vendors/"):-len("/evidence")])
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            mem = HindsightMemory()
            bundle = build_vendor_evidence_packet(vid, snap, enr, mem.get_vendor_learning_summary(vid))
            if not bundle:
                self._send_json({"detail": "Vendor not found."}, 404)
                return
            raw = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="evidence_{vid}.json"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path.startswith("/api/vendors/"):
            vid = urllib.parse.unquote(path.split("/api/vendors/", 1)[1])
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            detail = build_vendor_detail(vid, snap, enr)
            if not detail:
                self._send_json({"detail": "Vendor not found."}, 404)
                return
            mem = HindsightMemory()
            detail["memory_summary"] = mem.get_vendor_learning_summary(vid)
            detail["memories"] = mem.list_vendor_memories(vid, limit=30)
            self._send_json(detail)
            return

        if path == "/api/contracts":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            self._send_json({"contracts": snap["contracts"]})
            return

        if path == "/api/disputes":
            self._send_json({"disputes": load_disputes(self.output_dir / "disputes.json")})
            return

        if path == "/api/month-plan":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            self._send_json(load_month_plan_state(self.output_dir, _build_default_month_plan(enr)))
            return

        if path == "/api/notifications":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            disputes = load_disputes(self.output_dir / "disputes.json")
            self._send_json(_build_notifications(enr, disputes, _read_audit_entries(30), self.output_dir))
            return

        if path == "/api/scan/status":
            self._send_json(get_scan_state(self.output_dir))
            return

        if path == "/api/security":
            self._send_json({
                "audit_log_valid": verify_logs(),
                "contract_integrity_valid": verify_contract(self.data_dir),
                "baseline_file": str(baseline_path_for(self.data_dir)),
                "audit_entries": _read_audit_entries(50),
            })
            return

        if path.startswith("/api/memory/compare/"):
            vid = urllib.parse.unquote(path.split("/api/memory/compare/", 1)[1])
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            vendor = next((v for v in enr["vendors"] if v["vendor_id"] == vid), None)
            if not vendor:
                self._send_json({"detail": "Vendor not found."}, 404)
                return
            con = next((c for c in snap["contracts"] if (c.get("vendor") or {}).get("vendor_id") == vid), None)
            latest = next((a for a in enr["alerts"] if a.get("vendor_id") == vid), None)
            self._send_json(HindsightMemory().compare_with_without_memory(
                vid,
                vendor_name=vendor["name"],
                contract=con,
                latest_finding=latest,
                vendor_invoice_count=vendor["invoice_count"],
                vendor_overcharge_usd=vendor["total_overcharge_usd"],
            ))
            return

        if path in ("/api/export/findings.csv", "/api/export/findings.json"):
            fname = path.rsplit("/", 1)[1]
            target = self.output_dir / fname
            if not target.is_file():
                self._send_json({"detail": "Report file not found."}, 404)
                return
            raw = target.read_bytes()
            ctype = mimetypes.guess_type(fname)[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        self._send_json({"detail": "Not found"}, 404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except json.JSONDecodeError:
            self._send_json({"detail": "Invalid JSON body."}, 400)
            return

        if path == "/api/memory/sync":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            stats = HindsightMemory().sync_operational_data(
                snap["contracts"], snap["invoices"], snap["findings"], snap["amendments"],
                seed_remote=bool(body.get("push_remote", False)),
            )
            self._send_json(stats)
            return

        if path == "/api/scan/run":
            with self.lock:
                scan = _execute_trend_scan(self.data_dir, self.output_dir, trigger=str(body.get("trigger") or "manual"))
            self._send_json(scan)
            return

        if path == "/api/month-plan/goal":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            plan = update_month_plan_goal(self.output_dir, _build_default_month_plan(enr), float(body.get("goal_usd") or 5000.0))
            self._send_json(plan)
            return

        if path == "/api/month-plan/session":
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            default_plan = _build_default_month_plan(enr)
            act = body.get("action", "update")
            if act == "add":
                plan = add_month_plan_session(
                    self.output_dir, default_plan,
                    week_index=int(body.get("week_index") or 2),
                    day=str(body.get("day") or "Thu"),
                    task=str(body.get("task") or "Follow up vendor"),
                )
            elif act == "move":
                plan = update_month_plan_session(
                    self.output_dir, default_plan,
                    session_id=str(body.get("session_id") or ""),
                    move_to_week=int(body.get("move_to_week") or 3),
                )
            elif act == "delete":
                plan = update_month_plan_session(
                    self.output_dir, default_plan,
                    session_id=str(body.get("session_id") or ""),
                    delete=True,
                )
            else:
                plan = update_month_plan_session(
                    self.output_dir, default_plan,
                    session_id=str(body.get("session_id") or ""),
                    new_state=str(body.get("state") or "done"),
                )
            self._send_json(plan)
            return

        if path == "/api/notifications/state":
            update_notification_state(
                self.output_dir,
                action=str(body.get("action") or ""),
                notif_id=body.get("notif_id"),
                notif_ids=body.get("notif_ids"),
                high_only=body.get("high_only"),
            )
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            disputes = load_disputes(self.output_dir / "disputes.json")
            self._send_json(_build_notifications(enr, disputes, _read_audit_entries(30), self.output_dir))
            return

        if path == "/api/disputes/draft":
            ref_id = str(body.get("ref_id") or "").strip()
            tactic = body.get("tactic")
            if not ref_id:
                self._send_json({"detail": "ref_id is required."}, 400)
                return
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            enr = compute_enriched_data(snap)
            matches = [a for a in enr["alerts"] if a.get("invoice_id") == ref_id or a.get("amendment_id") == ref_id]
            if not matches:
                self._send_json({"detail": f"No findings found for {ref_id}."}, 404)
                return
            first = matches[0]
            con = next((c for c in snap["contracts"] if c.get("contract_id") == first.get("contract_id")), None)
            draft = generate_dispute_email(
                vendor_id=first["vendor_id"],
                vendor_name=first.get("vendor_name", first["vendor_id"]),
                contract=con,
                ref_id=ref_id,
                findings=matches,
                memory=HindsightMemory(),
                tactic=tactic,
            )
            log_event("dashboard", "DISPUTE_EMAIL_DRAFTED", {
                "dispute_id": draft["dispute_id"],
                "invoice_id": ref_id,
                "vendor_id": first["vendor_id"],
                "tactic": draft["tactic"],
            })
            self._send_json(draft)
            return

        if path == "/api/disputes/outcome":
            dispute_id = body.get("dispute_id")
            dpath = self.output_dir / "disputes.json"
            disputes = load_disputes(dpath)
            target = next((d for d in disputes if d.get("dispute_id") == dispute_id), None)
            if not target:
                self._send_json({"detail": "Dispute not found."}, 404)
                return
            outcome = str(body.get("outcome") or "credited")
            amt = float(body.get("amount_recovered") or 0.0)
            notes = str(body.get("notes") or "")
            contact = str(body.get("contact_name") or "")
            target["status"] = "resolved"
            target["outcome"] = outcome
            target["amount_recovered"] = round(amt, 2)
            target["notes"] = notes
            save_disputes(disputes, dpath)
            mem_res = HindsightMemory().record_dispute_outcome(
                vendor_id=target["vendor_id"],
                vendor_name=target["vendor_name"],
                invoice_id=target["invoice_id"],
                tactic=target["tactic"],
                outcome=outcome,
                amount_recovered=amt,
                notes=notes,
                contact_name=contact,
            )
            log_event("dashboard", "DISPUTE_OUTCOME_RECORDED", {
                "dispute_id": dispute_id, "outcome": outcome, "amount_recovered": amt
            })
            self._send_json({"dispute": target, "memory": mem_res})
            return

        if path == "/api/findings/review":
            fid = body.get("finding_id")
            decision = body.get("decision")
            role = body.get("role", "manager")
            user_id = body.get("user_id", "dana.whitfield")
            remarks = body.get("remarks", "")
            snap = load_workspace_snapshot(self.data_dir, self.output_dir)
            raw_finding = next((f for f in snap["findings"] if generate_finding_id(f) == fid), None)
            if not raw_finding:
                self._send_json({"detail": "Finding not found."}, 404)
                return
            ok, msg = review_finding({"user_id": user_id, "role": role}, raw_finding, decision, remarks)
            if not ok:
                self._send_json({"detail": msg}, 403 if "permission" in msg.lower() else 409)
                return
            self._send_json({"success": True, "message": msg})
            return

        if path == "/api/invoices/screen":
            with self.lock:
                if not verify_logs():
                    self._send_json({"detail": "Audit log integrity check failed."}, 503)
                    return
                if not verify_contract(self.data_dir):
                    self._send_json({"detail": "Contract integrity check failed."}, 503)
                    return
                datasets = load_datasets(self.data_dir)
                inv_id = str(body.get("invoice_id") or "").strip()
                if not inv_id:
                    self._send_json({"detail": "invoice_id is required."}, 422)
                    return
                if any(x.get("invoice_id") == inv_id for x in datasets["invoices"]):
                    self._send_json({"detail": f"Invoice ID '{inv_id}' already exists."}, 409)
                    return

                # Auto-create/match a PO ID if user left AUTO-PO so live demos never trip on missing PO refs
                po_id = body.get("po_id")
                if not po_id or po_id == "AUTO-PO":
                    match_po = next(
                        (p for p in datasets["purchase_orders"] if p.get("contract_id") == body.get("contract_id")),
                        None,
                    )
                    if match_po:
                        body["po_id"] = match_po["po_id"]

                # Compute subtotal/total if omitted
                subtotal = sum(float(l.get("quantity") or 0) * float(l.get("unit_price") or 0) for l in body.get("lines") or [])
                fees_total = sum(float(fe.get("amount") or 0) for fe in body.get("fees") or [])
                body.setdefault("subtotal", round(subtotal, 2))
                body.setdefault("fees_total", round(fees_total, 2))
                body.setdefault("total", round(subtotal + fees_total, 2))

                datasets["invoices"] = datasets["invoices"] + [body]
                errors, warnings = validate_datasets(datasets)
                if errors:
                    self._send_json({"detail": "; ".join(errors[:4])}, 422)
                    return
                try:
                    standardized = standardize_datasets(datasets)
                    findings = analyze_discrepancies(standardized)
                    findings.extend(analyze_amendments(datasets.get("amendments", []), standardized.get("contracts", [])))
                except (StandardizationError, ValueError) as exc:
                    self._send_json({"detail": str(exc)}, 422)
                    return

                # Persist invoice + regenerate reports + evidence + retain into Hindsight
                inv_file = self.data_dir / "invoices.json"
                tmp = inv_file.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(datasets["invoices"], indent=2), encoding="utf-8")
                tmp.replace(inv_file)

                out = generate_reports(findings, self.output_dir)
                generate_evidence(out)

                inv_findings = [f for f in findings if f.get("invoice_id") == inv_id]
                mem = HindsightMemory()
                for f in inv_findings:
                    mem.retain(
                        f"[{f.get('severity','').upper()} / {f.get('category')}] on {inv_id} ({body.get('contract_id')}): {f.get('message')}",
                        vendor_id=body.get("vendor_id"),
                        category="violation",
                        event_date=str(body.get("invoice_date") or ""),
                        metadata={"invoice_id": inv_id, "category": f.get("category")},
                    )
                log_event("dashboard", "INVOICE_SCREENED", {"invoice_id": inv_id, "findings_generated": len(inv_findings)})
                self._send_json({
                    "success": True,
                    "invoice_id": inv_id,
                    "status": "flagged" if inv_findings else "clear",
                    "findings": inv_findings,
                    "warnings": warnings,
                })
            return

        self._send_json({"detail": "Not found"}, 404)


def run_server(
    host: str = "127.0.0.1",
    port: int = 8500,
    data_dir: str = "data/full",
    output_dir: str = "reports",
    enable_nightly: bool = False,
    nightly_interval_sec: int = 86400,
) -> None:
    DashboardHandler.data_dir = (PROJECT_ROOT / data_dir).resolve() if not Path(data_dir).is_absolute() else Path(data_dir)
    DashboardHandler.output_dir = (PROJECT_ROOT / output_dir).resolve() if not Path(output_dir).is_absolute() else Path(output_dir)

    snap = load_workspace_snapshot(DashboardHandler.data_dir, DashboardHandler.output_dir)
    mem = HindsightMemory()
    if mem.status()["total_memories"] == 0:
        mem.sync_operational_data(snap["contracts"], snap["invoices"], snap["findings"], snap["amendments"])

    # Initialize scan metadata if missing
    if not (DashboardHandler.output_dir / "scan_state.json").is_file():
        enr = compute_enriched_data(snap)
        drifts = sum(1 for f in snap["findings"] if f.get("category") == "cumulative_price_drift")
        record_scan_state(
            DashboardHandler.output_dir,
            duration_ms=0,
            findings_count=len(snap["findings"]),
            drifts_count=drifts,
            fair_changes_count=len(enr["fair_changes"]),
            trigger="startup_baseline",
            nightly_enabled=enable_nightly,
        )

    stop_event = threading.Event()
    if enable_nightly:
        def _nightly_worker() -> None:
            while not stop_event.wait(nightly_interval_sec):
                with DashboardHandler.lock:
                    try:
                        _execute_trend_scan(DashboardHandler.data_dir, DashboardHandler.output_dir, trigger="nightly", nightly_enabled=True)
                    except Exception:
                        pass
        threading.Thread(target=_nightly_worker, daemon=True, name="nightly-trend-scan").start()

    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"\nVendor Price Audit Dashboard running at http://{host}:{port}")
    print(f"Memory layer: {mem.mode_label} ({mem.status()['total_memories']} memories)")
    print(f"Nightly trend scan: {'ENABLED' if enable_nightly else 'manual trigger (pass --enable-nightly for background schedule)'}")
    print("Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard.")
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vendor Price Audit Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8500)
    parser.add_argument("--data", default="data/full")
    parser.add_argument("--output", default="reports")
    parser.add_argument("--enable-nightly", action="store_true", help="Enable background nightly trend scan")
    parser.add_argument("--nightly-interval", type=int, default=86400, help="Seconds between background trend scans")
    args = parser.parse_args()
    run_server(
        host=args.host,
        port=args.port,
        data_dir=args.data,
        output_dir=args.output,
        enable_nightly=args.enable_nightly,
        nightly_interval_sec=args.nightly_interval,
    )
