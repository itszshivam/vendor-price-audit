"""Shared real-data analytics for Vendor Price Audit (dashboard, API, CLI)."""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def finding_id_for(finding: dict[str, Any]) -> str:
    """Matches CYBERSECURITY.approval_workflow.generate_finding_id exactly."""
    text = json.dumps(finding, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def fx_rate_for(currency: str, invoice_date: str, fx_rates: dict[str, Any]) -> float:
    cur = (currency or "USD").upper()
    if cur == "USD":
        return 1.0
    month = (invoice_date or "")[:7]
    rates = fx_rates.get("rates") if isinstance(fx_rates, dict) else None
    if isinstance(rates, dict):
        if month in rates and isinstance(rates[month], dict) and cur in rates[month]:
            return float(rates[month][cur])
        if cur in rates and isinstance(rates[cur], dict):
            return float(rates[cur].get(month) or next(iter(rates[cur].values()), 1.0))
    if isinstance(fx_rates, dict) and month in fx_rates and isinstance(fx_rates[month], dict):
        if cur in fx_rates[month]:
            return float(fx_rates[month][cur])
    return 1.0


def _prev_year_month(ym: str) -> str:
    if len(ym) != 7 or "-" not in ym:
        return ""
    y, m = ym.split("-", 1)
    try:
        return f"{int(y) - 1:04d}-{m}"
    except ValueError:
        return ""


def _cpi_context(invoice_date: str, cpi: dict[str, Any]) -> dict[str, Any] | None:
    ym = (invoice_date or "")[:7]
    if not ym or not isinstance(cpi, dict):
        return None
    cur_val = cpi.get(ym)
    prev_ym = _prev_year_month(ym)
    prev_val = cpi.get(prev_ym)
    if cur_val is not None and prev_val:
        yoy = ((float(cur_val) - float(prev_val)) / float(prev_val)) * 100.0
        return {"month": ym, "value": float(cur_val), "yoy_pct": round(yoy, 2), "label": f"CPI US {ym}: {yoy:+.2f}% YoY"}
    # Try Dec-over-Dec fallback
    if len(ym) == 7:
        y = int(ym[:4])
        d1, d0 = cpi.get(f"{y-1}-12"), cpi.get(f"{y-2}-12")
        if d1 is not None and d0:
            yoy = ((float(d1) - float(d0)) / float(d0)) * 100.0
            return {"month": f"{y-1}-12", "value": float(d1), "yoy_pct": round(yoy, 2), "label": f"CPI Dec-Dec ({y-1}): {yoy:+.2f}%"}
    return None


def _brent_context(invoice_date: str, brent: dict[str, Any]) -> dict[str, Any] | None:
    ym = (invoice_date or "")[:7]
    if not ym or not isinstance(brent, dict):
        return None
    cur_val = brent.get(ym)
    prev_ym = _prev_year_month(ym)
    prev_val = brent.get(prev_ym)
    if cur_val is not None and prev_val:
        yoy = ((float(cur_val) - float(prev_val)) / float(prev_val)) * 100.0
        return {"month": ym, "value": float(cur_val), "yoy_pct": round(yoy, 2), "label": f"Brent {ym}: ${float(cur_val):.2f} ({yoy:+.1f}% YoY)"}
    if cur_val is not None:
        return {"month": ym, "value": float(cur_val), "yoy_pct": None, "label": f"Brent {ym}: ${float(cur_val):.2f}/bbl"}
    return None


def _confidence_and_macro(
    finding: dict[str, Any],
    invoice: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    inv_date: str,
    cpi: dict[str, Any],
    brent: dict[str, Any],
    fx_rates: dict[str, Any],
) -> tuple[int, str]:
    """Return (confidence_pct, macro_or_clause_badge)."""
    cat = finding.get("category", "")
    cpi_ctx = _cpi_context(inv_date, cpi)
    brent_ctx = _brent_context(inv_date, brent)
    inv_cur = (invoice or {}).get("currency") or (contract or {}).get("currency") or "USD"
    fx_val = fx_rate_for(inv_cur, inv_date, fx_rates)

    if cat == "unpermitted_fee":
        return 99, brent_ctx["label"] if brent_ctx and "fuel" in str(finding.get("fee_type", "")).lower() else "Permitted fees schedule"
    if cat == "freight_cap_exceeded":
        return 98, brent_ctx["label"] if brent_ctx else "Contract freight cap"
    if cat == "unauthorized_freight":
        return 98, brent_ctx["label"] if brent_ctx else f"Incoterm {(contract or {}).get('incoterm', '')}"
    if cat == "contract_price_increase":
        lock_active = bool(finding.get("price_lock_active"))
        if lock_active:
            end_d = ((contract or {}).get("price_lock") or {}).get("end_date", "")
            return 97, f"Locked until {end_d}" if end_d else "Active price lock"
        if cpi_ctx:
            return 95, cpi_ctx["label"]
        return 94, "Contract baseline"
    if cat == "cumulative_price_drift":
        n_hist = finding.get("invoices_in_history") or 0
        badge = f"{n_hist} past invoices"
        if cpi_ctx:
            badge += f" · {cpi_ctx['label']}"
        return 95, badge
    if cat == "billing_currency_changed":
        return 93, f"FX {inv_cur} {inv_date[:7]}: {fx_val:.4f}"
    if cat == "shipping_terms_changed":
        return 97, f"Contract incoterm {(contract or {}).get('incoterm', '')}"
    if cat == "payment_terms_changed":
        return 96, f"Contract Net {(contract or {}).get('payment_terms_days', '')}d"
    if cat == "insufficient_amendment_notice":
        return 98, f"Notice {finding.get('notice_days_given')}d / {finding.get('notice_days_required')}d req"
    if cat == "proposed_price_increase":
        return 98, "Price lock conflict"
    if cat in ("amendment_review", "signed_amendment_not_verified"):
        return 92, "Signature / approval required"
    return 90, "Rule-based signal"


def load_workspace_snapshot(data_dir: Path | str | None = None, output_dir: Path | str | None = None) -> dict[str, Any]:
    data_path = Path(data_dir or (PROJECT_ROOT / "data" / "full"))
    out_path = Path(output_dir or (PROJECT_ROOT / "reports"))

    contracts = _read_json(data_path / "contracts.json", [])
    invoices = _read_json(data_path / "invoices.json", [])
    purchase_orders = _read_json(data_path / "purchase_orders.json", [])
    amendments = _read_json(data_path / "incoming_contract_amendments.json", [])
    fx_rates = _read_json(data_path / "fx_rates.json", {})
    cpi = _read_json(data_path / "cpi_us_monthly.json", {})
    brent = _read_json(data_path / "brent_usd_monthly.json", {})

    findings = _read_json(out_path / "findings.json", [])
    interpretations = _read_json(out_path / "contract_interpretations.json", [])
    evidence_packets = _read_json(out_path / "evidence_packets.json", [])
    approvals = _read_json(out_path / "approvals.json", [])
    disputes = _read_json(out_path / "disputes.json", [])

    return {
        "data_dir": str(data_path),
        "output_dir": str(out_path),
        "contracts": contracts,
        "invoices": invoices,
        "purchase_orders": purchase_orders,
        "amendments": amendments,
        "fx_rates": fx_rates,
        "cpi": cpi,
        "brent": brent,
        "findings": findings,
        "interpretations": interpretations,
        "evidence_packets": evidence_packets,
        "approvals": approvals,
        "disputes": disputes,
    }


def _estimate_finding_exposure(
    finding: dict[str, Any],
    invoice: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    fx_rates: dict[str, Any],
) -> tuple[float, float, float, str]:
    cat = finding.get("category", "")
    inv_cur = (invoice or {}).get("currency") or (contract or {}).get("currency") or "USD"
    inv_date = (invoice or {}).get("invoice_date") or ""
    inv_fx = fx_rate_for(inv_cur, inv_date, fx_rates)
    if invoice:
        for li in invoice.get("lines") or []:
            norm = li.get("normalized") or {}
            if norm.get("fx_rate_to_usd"):
                inv_fx = float(norm["fx_rate_to_usd"])
                break

    if cat == "contract_price_increase" and invoice:
        sku = finding.get("sku")
        line = next((l for l in invoice.get("lines") or [] if l.get("sku") == sku), None)
        if line:
            qty = float(line.get("quantity") or 0)
            norm = line.get("normalized") or {}
            line_total_usd = float(norm.get("line_total_usd") or (qty * float(line.get("unit_price") or 0) * inv_fx))
            chg_pct = float(finding.get("change_pct") or 0)
            if chg_pct > -99:
                agreed_usd = line_total_usd / (1.0 + chg_pct / 100.0)
                over_usd = max(0.0, line_total_usd - agreed_usd)
                return round(agreed_usd, 2), round(line_total_usd, 2), round(over_usd, 2), f"+${over_usd:,.2f}"

    if cat == "unpermitted_fee":
        fee_amt = float(finding.get("fee_amount") or 0.0)
        over_usd = round(fee_amt * inv_fx, 2)
        return 0.0, over_usd, over_usd, f"+${over_usd:,.2f}"

    if cat == "freight_cap_exceeded" and invoice:
        subtotal = float(invoice.get("subtotal") or 0.0) * inv_fx
        actual_pct = float(finding.get("freight_pct") or 0.0)
        allowed_pct = float(finding.get("allowed_freight_pct") or 0.0)
        billed_f = subtotal * actual_pct / 100.0
        allowed_f = subtotal * allowed_pct / 100.0
        over_usd = max(0.0, billed_f - allowed_f)
        return round(allowed_f, 2), round(billed_f, 2), round(over_usd, 2), f"+${over_usd:,.2f}"

    if cat == "unauthorized_freight" and invoice:
        fee_sum = sum(
            float(fe.get("amount") or 0.0)
            for fe in (invoice.get("fees") or [])
            if str(fe.get("type") or "").lower() == "freight"
        )
        over_usd = round(fee_sum * inv_fx, 2)
        return 0.0, over_usd, over_usd, f"+${over_usd:,.2f}"

    if cat == "proposed_price_increase":
        chg = float(finding.get("change_pct") or 0.0)
        return 0.0, 0.0, 0.0, f"+{chg:.1f}% proposed"
    if cat == "cumulative_price_drift":
        chg = float(finding.get("cumulative_change_pct") or 0.0)
        return 0.0, 0.0, 0.0, f"+{chg:.1f}% drift"
    if cat == "payment_terms_changed":
        return 0.0, 0.0, 0.0, "Terms shortened"
    if cat == "shipping_terms_changed":
        return 0.0, 0.0, 0.0, "Term shift"
    if cat == "billing_currency_changed":
        return 0.0, 0.0, 0.0, "FX changed"
    if cat == "insufficient_amendment_notice":
        return 0.0, 0.0, 0.0, f"{finding.get('notice_days_given')}d / {finding.get('notice_days_required')}d req"
    return 0.0, 0.0, 0.0, finding.get("severity", "info").title()


def _detect_fair_changes(
    contracts: list[dict[str, Any]],
    invoices: list[dict[str, Any]],
    flagged_invoice_ids: set[str],
    cpi: dict[str, Any],
    brent: dict[str, Any],
    fx_rates: dict[str, Any],
) -> list[dict[str, Any]]:
    """Surface clean (unflagged) invoices that changed price/unit/currency fairly inside contract rules."""
    contract_by_id = {c["contract_id"]: c for c in contracts}
    fair: list[dict[str, Any]] = []
    seen_inv: set[str] = set()

    for inv in sorted(invoices, key=lambda x: x.get("invoice_date", ""), reverse=True):
        inv_id = inv.get("invoice_id")
        if not inv_id or inv_id in flagged_invoice_ids or inv_id in seen_inv:
            continue
        con = contract_by_id.get(inv.get("contract_id"))
        if not con:
            continue
        vname = (con.get("vendor") or {}).get("name") or inv.get("vendor_id")
        con_cur = con.get("currency", "USD")
        inv_cur = inv.get("currency", con_cur)
        inv_date = inv.get("invoice_date", "")
        con_lines = {li["sku"]: li for li in (con.get("line_items") or [])}
        lock_end = ((con.get("price_lock") or {}).get("end_date") or "")
        esc_idx = str(con.get("post_lock_escalation_index") or "").upper()
        cap_pct = float(con.get("post_lock_max_annual_increase_pct") or 0.0)

        for li in inv.get("lines") or []:
            sku = li.get("sku")
            cli = con_lines.get(sku)
            if not cli:
                continue
            c_norm = cli.get("normalized") or {}
            i_norm = li.get("normalized") or {}
            base_p_usd = float(c_norm.get("unit_price_per_base_unit_usd") or cli.get("unit_price") or 0.0)
            inv_p_usd = float(i_norm.get("unit_price_per_base_unit_usd") or li.get("unit_price") or 0.0)
            if base_p_usd <= 0:
                continue

            # Compare in contract currency when possible
            fx_inv = float(i_norm.get("fx_rate_to_usd") or fx_rate_for(inv_cur, inv_date, fx_rates))
            fx_con = float(c_norm.get("fx_rate_to_usd") or fx_rate_for(con_cur, inv_date, fx_rates))
            c_base_cc = float(c_norm.get("unit_price_per_base_unit") or cli.get("unit_price") or 0.0)
            i_base_cc = (float(i_norm.get("unit_price_per_base_unit") or li.get("unit_price") or 0.0) * fx_inv) / max(fx_con, 1e-9)
            pct = ((i_base_cc - c_base_cc) / max(c_base_cc, 1e-9)) * 100.0

            unit_changed = str(li.get("unit", "")).strip().lower() != str(cli.get("unit", "")).strip().lower()
            reason = None
            macro = ""
            if pct > 0.15 and ((not lock_end) or inv_date > lock_end):
                cpi_ctx = _cpi_context(inv_date, cpi)
                brent_ctx = _brent_context(inv_date, brent)
                if "BRENT" in esc_idx or "CRUDE" in esc_idx or "OIL" in esc_idx:
                    reason = f"Inside contract Brent-indexed allowance ({esc_idx}, max {cap_pct:.1f}%)"
                    macro = brent_ctx["label"] if brent_ctx else f"Index: {esc_idx}"
                elif "CPI" in esc_idx:
                    reason = f"Inside CPI-linked post-lock escalation cap (max {cap_pct:.1f}%)"
                    macro = cpi_ctx["label"] if cpi_ctx else f"Index: {esc_idx}"
                elif cap_pct > 0 and pct <= cap_pct + 0.15:
                    reason = f"Inside post-lock annual cap of {cap_pct:.1f}%"
                    macro = cpi_ctx["label"] if cpi_ctx else f"Cap {cap_pct:.1f}%"
            elif unit_changed and abs(pct) <= 0.25:
                reason = f"Unit changed ({cli.get('unit')} → {li.get('unit')}), equivalent normalized price"
                macro = "Normalized unit parity"

            if reason:
                line_usd = float(i_norm.get("line_total_usd") or (inv_p_usd * float(i_norm.get("quantity_base_units") or li.get("quantity") or 0)))
                agreed_usd = line_usd / (1.0 + pct / 100.0) if pct > -99 else line_usd
                delta_usd = line_usd - agreed_usd
                fair.append({
                    "invoice_id": inv_id,
                    "vendor_id": inv.get("vendor_id"),
                    "vendor_name": vname,
                    "contract_id": inv.get("contract_id"),
                    "invoice_date": inv_date,
                    "sku": sku,
                    "change_pct": round(pct, 2),
                    "agreed_usd": round(agreed_usd, 2),
                    "billed_usd": round(line_usd, 2),
                    "delta_usd": round(delta_usd, 2),
                    "display_diff": f"{delta_usd:+,.2f}" if abs(delta_usd) >= 0.01 else "Fair (0%)",
                    "reason": reason,
                    "macro_badge": macro,
                    "status": "fair",
                })
                seen_inv.add(inv_id)
                break
    return fair


def _compute_trust_score(high_ct: int, med_ct: int, flagged_inv_ct: int, total_inv_ct: int) -> int:
    ratio = flagged_inv_ct / max(1, total_inv_ct)
    penalty = min(65, high_ct * 3.5 + med_ct * 1.2 + ratio * 35)
    return max(15, round(100 - penalty))


def compute_enriched_data(snapshot: dict[str, Any]) -> dict[str, Any]:
    contracts = snapshot["contracts"]
    invoices = snapshot["invoices"]
    findings = snapshot["findings"]
    amendments = snapshot["amendments"]
    fx_rates = snapshot["fx_rates"]
    cpi = snapshot["cpi"]
    brent = snapshot["brent"]
    approvals = snapshot["approvals"]
    disputes = snapshot["disputes"]
    evidence_packets = snapshot["evidence_packets"]
    interpretations = snapshot["interpretations"]

    contract_by_id = {c["contract_id"]: c for c in contracts}
    contract_by_vendor = {(c.get("vendor") or {}).get("vendor_id"): c for c in contracts}
    invoice_by_id = {i["invoice_id"]: i for i in invoices}
    approval_by_fid = {a.get("finding_id"): a for a in approvals}
    interp_by_cid = {i.get("contract_id"): i for i in interpretations}

    evidence_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    for pkt in evidence_packets:
        td = pkt.get("transaction_details") or {}
        f = pkt.get("finding") or {}
        key = (td.get("invoice_id"), td.get("vendor_id"), td.get("sku"), f.get("category"), f.get("amendment_id"))
        evidence_by_key.setdefault(key, pkt)

    dispute_by_inv: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in disputes:
        if d.get("invoice_id"):
            dispute_by_inv[d["invoice_id"]].append(d)

    freight_cap_invoices = {f.get("invoice_id") for f in findings if f.get("category") == "freight_cap_exceeded"}

    # Determine cutoff date for historical trust score delta (6 months prior to latest invoice)
    all_dates = sorted(i.get("invoice_date", "") for i in invoices if i.get("invoice_date"))
    max_date = all_dates[-1] if all_dates else "2025-12-31"
    try:
        y, m = int(max_date[:4]), int(max_date[5:7])
        m -= 6
        if m <= 0:
            m += 12
            y -= 1
        delta_cutoff = f"{y:04d}-{m:02d}-01"
    except ValueError:
        delta_cutoff = "2025-01-01"

    enriched_findings: list[dict[str, Any]] = []
    vendor_stats: dict[str, dict[str, Any]] = {}
    for c in contracts:
        v = c.get("vendor") or {}
        vid = v.get("vendor_id")
        vendor_stats[vid] = {
            "vendor_id": vid,
            "name": v.get("name", vid),
            "country": v.get("country", ""),
            "category": v.get("category", ""),
            "contract_id": c.get("contract_id"),
            "currency": c.get("currency", "USD"),
            "price_lock": c.get("price_lock") or {},
            "payment_terms_days": c.get("payment_terms_days"),
            "incoterm": c.get("incoterm"),
            "total_spend_usd": 0.0,
            "total_overcharge_usd": 0.0,
            "open_overcharge_usd": 0.0,
            "recovered_usd": 0.0,
            "invoice_count": 0,
            "prev_invoice_count": 0,
            "flagged_invoices": set(),
            "prev_flagged_invoices": set(),
            "violations_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "review_count": 0,
            "prev_high_count": 0,
            "prev_medium_count": 0,
            "open_count": 0,
            "resolved_count": 0,
            "problem_types": Counter(),
        }

    for inv in invoices:
        vid = inv.get("vendor_id")
        if vid not in vendor_stats:
            continue
        inv_fx = fx_rate_for(inv.get("currency", "USD"), inv.get("invoice_date", ""), fx_rates)
        usd_total = float(inv.get("total_usd") or (float(inv.get("total") or 0.0) * inv_fx))
        vendor_stats[vid]["total_spend_usd"] += usd_total
        vendor_stats[vid]["invoice_count"] += 1
        if str(inv.get("invoice_date", "")) < delta_cutoff:
            vendor_stats[vid]["prev_invoice_count"] += 1

    monthly_overcharge: dict[str, float] = defaultdict(float)
    total_overcharge_usd = 0.0
    open_overcharge_usd = 0.0
    recovered_usd = 0.0
    severity_counts = Counter()
    category_counts = Counter()

    for f in findings:
        fid = finding_id_for(f)
        vid = f.get("vendor_id")
        cid = f.get("contract_id")
        inv_id = f.get("invoice_id")
        inv = invoice_by_id.get(inv_id) if inv_id else None
        con = contract_by_id.get(cid) or contract_by_vendor.get(vid)
        vname = ((con or {}).get("vendor") or {}).get("name") or vid

        agreed_usd, billed_usd, over_usd, display_diff = _estimate_finding_exposure(f, inv, con, fx_rates)
        counted_over = 0.0 if (f.get("category") == "unauthorized_freight" and inv_id in freight_cap_invoices) else over_usd

        approval = approval_by_fid.get(fid)
        status = approval.get("status") if approval else "open"
        if inv_id and inv_id in dispute_by_inv and status == "open":
            status = "dispute_sent"

        sev = str(f.get("severity") or "info").lower()
        cat = str(f.get("category") or "other")
        severity_counts[sev] += 1
        category_counts[cat] += 1

        ev_key = (inv_id, vid, f.get("sku"), cat, f.get("amendment_id"))
        pkt = evidence_by_key.get(ev_key)
        inv_date = (inv or {}).get("invoice_date") or (
            next((a.get("received_date") for a in amendments if a.get("amendment_id") == f.get("amendment_id")), "")
        )
        conf_pct, macro_badge = _confidence_and_macro(f, inv, con, inv_date, cpi, brent, fx_rates)

        if cat != "invoice_above_po_price":
            total_overcharge_usd += counted_over
            if status in ("open", "dispute_sent"):
                open_overcharge_usd += counted_over
            elif status == "approved":
                recovered_usd += counted_over
            if inv_date and counted_over > 0:
                monthly_overcharge[inv_date[:7]] += counted_over

        vs = vendor_stats.get(vid)
        if vs:
            vs["violations_count"] += 1
            vs["problem_types"][cat] += 1
            if inv_id:
                vs["flagged_invoices"].add(inv_id)
                if inv_date and inv_date < delta_cutoff:
                    vs["prev_flagged_invoices"].add(inv_id)
            if sev == "high":
                vs["high_count"] += 1
                if inv_date and inv_date < delta_cutoff:
                    vs["prev_high_count"] += 1
            elif sev == "medium":
                vs["medium_count"] += 1
                if inv_date and inv_date < delta_cutoff:
                    vs["prev_medium_count"] += 1
            elif sev == "review":
                vs["review_count"] += 1
            if status in ("open", "dispute_sent"):
                vs["open_count"] += 1
                if cat != "invoice_above_po_price":
                    vs["open_overcharge_usd"] += counted_over
            else:
                vs["resolved_count"] += 1
                if status == "approved" and cat != "invoice_above_po_price":
                    vs["recovered_usd"] += counted_over
            if cat != "invoice_above_po_price":
                vs["total_overcharge_usd"] += counted_over

        enriched_findings.append({
            **f,
            "finding_id": fid,
            "vendor_name": vname,
            "invoice_date": inv_date,
            "agreed_usd": agreed_usd,
            "billed_usd": billed_usd,
            "overcharge_usd": round(counted_over, 2),
            "display_diff": display_diff,
            "confidence_pct": conf_pct,
            "macro_badge": macro_badge,
            "status": status,
            "reviewed_by": approval.get("reviewed_by") if approval else None,
            "reviewed_at": approval.get("reviewed_at") if approval else None,
            "evidence_id": pkt.get("evidence_id") if pkt else None,
            "evidence_hash": pkt.get("evidence_hash") if pkt else None,
            "has_dispute": bool(inv_id and inv_id in dispute_by_inv),
        })

    dispute_recovered_usd = sum(float(d.get("amount_recovered") or 0.0) for d in disputes)
    if dispute_recovered_usd > 0:
        recovered_usd += dispute_recovered_usd

    vendors_list: list[dict[str, Any]] = []
    for vid, vs in vendor_stats.items():
        trust_score = _compute_trust_score(vs["high_count"], vs["medium_count"], len(vs["flagged_invoices"]), vs["invoice_count"])
        trust_prev = _compute_trust_score(vs["prev_high_count"], vs["prev_medium_count"], len(vs["prev_flagged_invoices"]), max(1, vs["prev_invoice_count"]))
        vendors_list.append({
            "vendor_id": vid,
            "name": vs["name"],
            "country": vs["country"],
            "category": vs["category"],
            "contract_id": vs["contract_id"],
            "currency": vs["currency"],
            "price_lock": vs["price_lock"],
            "payment_terms_days": vs["payment_terms_days"],
            "incoterm": vs["incoterm"],
            "total_spend_usd": round(vs["total_spend_usd"], 2),
            "total_overcharge_usd": round(vs["total_overcharge_usd"], 2),
            "open_overcharge_usd": round(vs["open_overcharge_usd"], 2),
            "recovered_usd": round(vs["recovered_usd"], 2),
            "invoice_count": vs["invoice_count"],
            "flagged_invoice_count": len(vs["flagged_invoices"]),
            "violations_count": vs["violations_count"],
            "high_count": vs["high_count"],
            "medium_count": vs["medium_count"],
            "review_count": vs["review_count"],
            "open_count": vs["open_count"],
            "resolved_count": vs["resolved_count"],
            "trust_score": trust_score,
            "trust_score_prev": trust_prev,
            "trust_score_delta": trust_score - trust_prev,
            "trust_delta_since": delta_cutoff,
            "problem_types": dict(vs["problem_types"].most_common(5)),
        })

    vendors_list.sort(key=lambda v: (v["total_overcharge_usd"], v["high_count"]), reverse=True)

    sorted_months = sorted(monthly_overcharge.items())
    monthly_series = [{"month": m, "amount_usd": round(amt, 2)} for m, amt in sorted_months[-8:]]

    flagged_vendors = sum(1 for v in vendors_list if v["high_count"] + v["medium_count"] > 0)
    all_flagged_inv_ids = {f.get("invoice_id") for f in findings if f.get("invoice_id") and f.get("severity") in ("high", "medium")}
    clean_invoices = max(0, len(invoices) - len(all_flagged_inv_ids))

    fair_changes = _detect_fair_changes(contracts, invoices, all_flagged_inv_ids, cpi, brent, fx_rates)

    sev_rank = {"high": 0, "medium": 1, "review": 2, "info": 3}
    alerts_sorted = sorted(
        [f for f in enriched_findings if f.get("category") != "invoice_above_po_price"],
        key=lambda f: (0 if f["status"] == "open" else 1, sev_rank.get(f.get("severity", "info"), 9), -float(f.get("overcharge_usd") or 0)),
    )

    return {
        "summary": {
            "total_contracts": len(contracts),
            "total_invoices": len(invoices),
            "clean_invoices": clean_invoices,
            "flagged_invoices": len(all_flagged_inv_ids),
            "fair_changes_count": len(fair_changes),
            "total_findings": len(findings),
            "open_alerts": sum(1 for f in alerts_sorted if f["status"] in ("open", "dispute_sent")),
            "high_severity": severity_counts["high"],
            "medium_severity": severity_counts["medium"],
            "review_severity": severity_counts["review"],
            "flagged_vendors": flagged_vendors,
            "total_vendors": len(contracts),
            "amendments_pending": sum(1 for a in amendments if a.get("document_status") == "PENDING_REVIEW"),
            "disputes_count": len(disputes),
            "total_overcharge_usd": round(total_overcharge_usd, 2),
            "open_overcharge_usd": round(open_overcharge_usd, 2),
            "recovered_usd": round(recovered_usd, 2),
            "plan_price_usd": 50.0,
            "roi_multiple": round(max(total_overcharge_usd, recovered_usd) / 50.0, 1),
            "severity_counts": dict(severity_counts),
            "category_counts": dict(category_counts),
        },
        "monthly_overcharge": monthly_series,
        "top_vendors": vendors_list[:5],
        "vendors": vendors_list,
        "alerts": alerts_sorted,
        "fair_changes": fair_changes,
        "amendments": amendments,
        "interpretations_map": interp_by_cid,
    }


def build_vendor_detail(vendor_id: str, snapshot: dict[str, Any], enriched: dict[str, Any]) -> dict[str, Any] | None:
    vendor = next((v for v in enriched["vendors"] if v["vendor_id"] == vendor_id), None)
    if not vendor:
        return None
    contracts = snapshot["contracts"]
    invoices = snapshot["invoices"]
    amendments = snapshot["amendments"]
    contract = next((c for c in contracts if (c.get("vendor") or {}).get("vendor_id") == vendor_id), None)
    v_invoices = sorted(
        [i for i in invoices if i.get("vendor_id") == vendor_id],
        key=lambda i: i.get("invoice_date", ""),
    )
    v_alerts = [a for a in enriched["alerts"] if a.get("vendor_id") == vendor_id]
    v_amendments = [a for a in amendments if a.get("vendor_id") == vendor_id]
    v_interp = enriched["interpretations_map"].get(vendor["contract_id"], {})

    primary_sku = None
    baseline_usd = None
    if contract and contract.get("line_items"):
        li0 = contract["line_items"][0]
        primary_sku = li0.get("sku")
        baseline_usd = float((li0.get("normalized") or {}).get("unit_price_per_base_unit_usd") or li0.get("unit_price") or 0)

    drift_series: list[dict[str, Any]] = []
    if primary_sku and baseline_usd and baseline_usd > 0:
        for inv in v_invoices:
            for line in inv.get("lines") or []:
                if line.get("sku") == primary_sku:
                    p_usd = float((line.get("normalized") or {}).get("unit_price_per_base_unit_usd") or line.get("unit_price") or 0)
                    pct = ((p_usd - baseline_usd) / baseline_usd) * 100.0
                    drift_series.append({
                        "invoice_id": inv["invoice_id"],
                        "date": inv["invoice_date"],
                        "price_usd": round(p_usd, 4),
                        "baseline_usd": round(baseline_usd, 4),
                        "pct_vs_contract": round(pct, 2),
                    })
                    break

    alert_by_inv: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in v_alerts:
        if a.get("invoice_id"):
            alert_by_inv[a["invoice_id"]].append(a)

    invoice_rows = []
    for inv in reversed(v_invoices):
        inv_alerts = alert_by_inv.get(inv["invoice_id"], [])
        over = sum(float(a.get("overcharge_usd") or 0.0) for a in inv_alerts)
        top_sev = None
        for s in ("high", "medium", "review"):
            if any(a.get("severity") == s for a in inv_alerts):
                top_sev = s
                break
        billed_usd = float(inv.get("total_usd") or inv.get("total") or 0.0)
        invoice_rows.append({
            "invoice_id": inv["invoice_id"],
            "po_id": inv.get("po_id"),
            "invoice_date": inv["invoice_date"],
            "currency": inv.get("currency"),
            "payment_terms_days": inv.get("payment_terms_days"),
            "incoterm": inv.get("incoterm"),
            "billed_usd": round(billed_usd, 2),
            "agreed_usd": round(max(0.0, billed_usd - over), 2),
            "overcharge_usd": round(over, 2),
            "severity": top_sev or "clean",
            "alerts_count": len(inv_alerts),
            "headline": inv_alerts[0]["message"] if inv_alerts else "Matches contract & PO terms",
            "status": inv_alerts[0]["status"] if inv_alerts else "clean",
        })

    return {
        "vendor": vendor,
        "contract": contract,
        "interpretation": v_interp,
        "primary_sku": primary_sku,
        "drift_series": drift_series,
        "invoices": invoice_rows,
        "alerts": v_alerts,
        "amendments": v_amendments,
    }


def build_vendor_evidence_packet(
    vendor_id: str,
    snapshot: dict[str, Any],
    enriched: dict[str, Any],
    memory_summary: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Create a downloadable, SHA-256-sealed evidence bundle for a single vendor."""
    detail = build_vendor_detail(vendor_id, snapshot, enriched)
    if not detail:
        return None
    packets = [
        p for p in snapshot.get("evidence_packets", [])
        if (p.get("transaction_details") or {}).get("vendor_id") == vendor_id
    ]
    bundle = {
        "packet_type": "vendor_evidence_bundle",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "vendor": detail["vendor"],
        "contract_id": detail["vendor"]["contract_id"],
        "contract_clauses": (detail.get("contract") or {}).get("clauses", []),
        "price_drift_series": detail["drift_series"],
        "hindsight_memory_summary": memory_summary or {},
        "finding_evidence_packets_count": len(packets),
        "finding_evidence_packets": packets,
    }
    digest = hashlib.sha256(json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle["bundle_sha256"] = digest
    return bundle
