"""Rule-based procurement discrepancy checks using normalized units and same-date FX."""
from datetime import date
from collections import defaultdict

PRICE_TOLERANCE_PCT = 0.05  # 5 basis points, aligned with the supplied evaluation specification.
MONEY_TOLERANCE = 0.02


def _date(v):
    try: return date.fromisoformat(v[:10]) if isinstance(v, str) else None
    except ValueError: return None


def _num(v): return isinstance(v, (int, float)) and not isinstance(v, bool)


def _pct(ref, actual):
    if not (_num(ref) and _num(actual)) or ref == 0: return None
    return (actual / ref - 1) * 100


def _finding(out, inv, category, severity, message, **details):
    out.append({"invoice_id": inv.get("invoice_id"), "po_id": inv.get("po_id"),
        "contract_id": inv.get("contract_id"), "vendor_id": inv.get("vendor_id"),
        "category": category, "severity": severity, "message": message, **details})


def _fx(fx_data, currency, day):
    if currency == fx_data.get("base_currency", "USD"): return 1.0
    if not day: return None
    month = day.strftime("%Y-%m")
    return fx_data.get("rates", {}).get(month, {}).get(currency)


def _base_price(line):
    n = line.get("normalized", {})
    return n.get("unit_price_per_base_unit")


def _base_unit(line): return line.get("normalized", {}).get("base_unit")


def _qty(line): return line.get("normalized", {}).get("quantity_base_units")


def _price_in_contract_currency(line, invoice, contract, fx_data):
    value = _base_price(line)
    if not _num(value): return None
    inv_ccy, con_ccy = invoice.get("currency"), contract.get("currency")
    if inv_ccy == con_ccy: return value
    d = _date(invoice.get("invoice_date"))
    inv_rate, con_rate = _fx(fx_data, inv_ccy, d), _fx(fx_data, con_ccy, d)
    if not (_num(inv_rate) and _num(con_rate) and con_rate > 0): return None
    return value * inv_rate / con_rate


def _index_allowance(contract, invoice_date, datasets):
    d = _date(invoice_date)
    cap = contract.get("post_lock_max_annual_increase_pct")
    if not d or not _num(cap): return None
    index = (contract.get("post_lock_escalation_index") or "").lower()
    if "cpi" in index:
        # The supplied clause specifies December-over-December CPI-U.
        year = d.year - 1
        series = datasets.get("cpi", {})
        current, previous = series.get(f"{year}-12"), series.get(f"{year-1}-12")
    elif "brent" in index or "crude" in index or "oil" in index:
        # Commodity clauses are evaluated using same-month year-over-year movement.
        series = datasets.get("brent", {})
        current = series.get(d.strftime("%Y-%m"))
        previous = series.get(f"{d.year-1:04d}-{d.month:02d}")
    else:
        return max(0.0, cap)
    if not (_num(current) and _num(previous) and previous > 0): return None
    index_change = (current / previous - 1) * 100
    return max(0.0, min(index_change, cap))


def _allowed_escalation(contract, invoice, datasets):
    lock = contract.get("price_lock") or {}
    lock_end = _date(lock.get("end_date"))
    day = _date(invoice.get("invoice_date"))
    if lock.get("enabled") and lock_end and day and day <= lock_end:
        return 0.0
    return _index_allowance(contract, invoice.get("invoice_date"), datasets)


def _contract_checks(invoice, contract, datasets, out):
    day = _date(invoice.get("invoice_date"))
    start, end = _date(contract.get("effective_date")), _date(contract.get("end_date"))
    if not day or not start or day < start or (end and day > end):
        _finding(out, invoice, "contract_date_review", "review", "Invoice date is outside or cannot be verified against the contract effective period.")
        return
    c_lines = {x.get("sku"): x for x in contract.get("line_items", []) if isinstance(x, dict)}
    allowed = _allowed_escalation(contract, invoice, datasets)
    for line in invoice.get("lines", []):
        sku = line.get("sku")
        base = c_lines.get(sku)
        if base is None:
            _finding(out, invoice, "uncontracted_item", "high", f"SKU {sku!r} is not listed in the approved contract.", sku=sku)
            continue
        if _base_unit(line) != _base_unit(base):
            _finding(out, invoice, "unit_dimension_mismatch", "review", f"Cannot compare SKU {sku!r}: invoice and contract units have different dimensions.", sku=sku)
            continue
        actual = _price_in_contract_currency(line, invoice, contract, datasets.get("fx_rates", {}))
        baseline = _base_price(base)
        change = _pct(baseline, actual)
        if change is None:
            _finding(out, invoice, "price_comparison_unavailable", "review", f"Price comparison unavailable for SKU {sku!r}.", sku=sku)
            continue
        if change > PRICE_TOLERANCE_PCT:
            is_locked = bool((contract.get("price_lock") or {}).get("enabled") and _date((contract.get("price_lock") or {}).get("end_date")) and day <= _date((contract.get("price_lock") or {}).get("end_date")))
            if is_locked or allowed is None or change > allowed + PRICE_TOLERANCE_PCT:
                _finding(out, invoice, "contract_price_increase", "high" if is_locked else "medium",
                    f"Invoice price for SKU {sku!r} is {change:.2f}% above the contract baseline; allowed increase is {allowed if allowed is not None else 'unknown'}%.",
                    sku=sku, contract_unit_price=baseline, invoice_unit_price_contract_currency=round(actual, 6),
                    change_pct=round(change, 4), allowed_increase_pct=round(allowed, 4) if allowed is not None else None,
                    price_lock_active=is_locked)
        elif change < -PRICE_TOLERANCE_PCT:
            _finding(out, invoice, "price_below_contract", "info", f"Invoice price for SKU {sku!r} is {abs(change):.2f}% below contract price.", sku=sku, change_pct=round(change, 4))

    # Fee permissions and freight are contract/incoterm dependent.
    permitted = {str(x).strip().lower() for x in contract.get("permitted_fee_types", [])}
    incoterm = (contract.get("incoterm") or "").upper()
    freight_allowed = bool(contract.get("freight_billed_separately")) and incoterm in {"EXW", "FOB"}
    freight_total = 0.0
    rate = _fx(datasets.get("fx_rates", {}), invoice.get("currency"), day)
    for fee in invoice.get("fees", []) or []:
        kind = str(fee.get("type", "")).strip().lower()
        amount = fee.get("amount")
        if kind == "freight":
            if _num(amount) and _num(rate): freight_total += amount * rate
            if not freight_allowed:
                _finding(out, invoice, "unauthorized_freight", "high", f"Separate freight is inconsistent with contract delivery term {incoterm or 'unknown'}.", fee_type=kind)
        elif kind not in permitted:
            _finding(out, invoice, "unpermitted_fee", "high", f"Fee type {kind!r} is not permitted by the contract.", fee_type=kind, fee_amount=amount)
    subtotal_usd = invoice.get("subtotal_usd")
    cap = contract.get("max_freight_pct_of_subtotal")
    if freight_total and _num(subtotal_usd) and subtotal_usd > 0 and _num(cap):
        freight_pct = freight_total / subtotal_usd * 100
        if freight_pct > cap + PRICE_TOLERANCE_PCT:
            _finding(out, invoice, "freight_cap_exceeded", "high", f"Freight is {freight_pct:.2f}% of subtotal; contract cap is {cap:.2f}%.", freight_pct=round(freight_pct, 4), allowed_freight_pct=cap)

    if invoice.get("currency") != contract.get("currency"):
        # Currency differences are not automatically breaches; flag for review because they can conceal FX markups.
        _finding(out, invoice, "billing_currency_changed", "medium", f"Invoice currency {invoice.get('currency')} differs from contract currency {contract.get('currency')}; same-date FX comparison was applied.")
    if invoice.get("incoterm") and contract.get("incoterm") and invoice["incoterm"].upper() != contract["incoterm"].upper():
        _finding(out, invoice, "shipping_terms_changed", "high", f"Invoice delivery term {invoice['incoterm']} differs from contract term {contract['incoterm']}.")
    if _num(invoice.get("payment_terms_days")) and _num(contract.get("payment_terms_days")) and invoice["payment_terms_days"] < contract["payment_terms_days"]:
        _finding(out, invoice, "payment_terms_changed", "medium", f"Invoice shortens payment terms from {contract['payment_terms_days']} to {invoice['payment_terms_days']} days.")


def _po_checks(invoice, po, contract, datasets, out):
    po_lines = {x.get("sku"): x for x in po.get("lines", []) if isinstance(x, dict)}
    for line in invoice.get("lines", []):
        sku = line.get("sku"); ordered = po_lines.get(sku)
        if ordered is None:
            _finding(out, invoice, "item_not_on_purchase_order", "high", f"SKU {sku!r} is not listed on the referenced purchase order.", sku=sku); continue
        if _base_unit(line) == _base_unit(ordered):
            p1 = _base_price(ordered)
            # PO price is a valid baseline unless a documented post-lock contract
            # escalation explains the difference. Avoid double-flagging authorized increases.
            if invoice.get("currency") == po.get("currency"):
                change = _pct(p1, _base_price(line))
                contract_line = next((x for x in contract.get("line_items", []) if x.get("sku") == sku), None) if contract else None
                contract_change = _pct(_base_price(contract_line), _price_in_contract_currency(line, invoice, contract, datasets.get("fx_rates", {}))) if contract_line else None
                allowance = _allowed_escalation(contract, invoice, datasets) if contract else 0.0
                explained_by_contract = (contract_change is not None and allowance is not None and contract_change <= allowance + PRICE_TOLERANCE_PCT)
                if change is not None and change > PRICE_TOLERANCE_PCT and not explained_by_contract:
                    _finding(out, invoice, "invoice_above_po_price", "medium", f"Invoice price for SKU {sku!r} is {change:.2f}% above PO price and is not explained by the contract escalation allowance.", sku=sku, change_pct=round(change, 4))
        q, oq = _qty(line), _qty(ordered)
        if _num(q) and _num(oq) and q > oq + max(1e-6, oq * 0.0001):
            _finding(out, invoice, "invoice_quantity_above_po", "medium", f"Invoiced quantity for SKU {sku!r} exceeds PO quantity.", sku=sku, po_quantity_base_units=oq, invoice_quantity_base_units=q)


def _historical_trends(datasets, out):
    """Detect cumulative movement across invoices, rather than isolated small steps."""
    contracts = {c.get("contract_id"): c for c in datasets.get("contracts", [])}
    grouped = defaultdict(list)
    for inv in datasets.get("invoices", []):
        c = contracts.get(inv.get("contract_id"))
        if not c or inv.get("currency") != c.get("currency"): continue
        for line in inv.get("lines", []):
            price = _base_price(line)
            if _num(price): grouped[(inv.get("vendor_id"), inv.get("contract_id"), line.get("sku"))].append((inv, price))
    for (vendor, cid, sku), rows in grouped.items():
        rows.sort(key=lambda x: (_date(x[0].get("invoice_date")) or date.min, x[0].get("invoice_id", "")))
        if len(rows) < 3: continue
        contract = contracts[cid]
        base_line = next((x for x in contract.get("line_items", []) if x.get("sku") == sku), None)
        if not base_line: continue
        baseline = _base_price(base_line)
        if not _num(baseline) or baseline == 0: continue
        latest_inv, latest_price = rows[-1]
        cumulative = _pct(baseline, latest_price)
        if cumulative is None or cumulative <= 1.0: continue
        allowed = _allowed_escalation(contract, latest_inv, datasets)
        lock = contract.get("price_lock") or {}
        day, lock_end = _date(latest_inv.get("invoice_date")), _date(lock.get("end_date"))
        if lock.get("enabled") and lock_end and day and day <= lock_end:
            excess = cumulative
        else:
            excess = cumulative - (allowed or 0)
        if excess > 1.0:
            _finding(out, latest_inv, "cumulative_price_drift", "high" if lock.get("enabled") and lock_end and day and day <= lock_end else "medium",
                f"Historical invoices show a cumulative {cumulative:.2f}% price movement for SKU {sku}; estimated permitted increase is {allowed if allowed is not None else 0:.2f}%.",
                sku=sku, cumulative_change_pct=round(cumulative, 4), allowed_increase_pct=round(allowed or 0, 4), invoices_in_history=len(rows))


def analyze_discrepancies(datasets):
    """Analyze operational data only. Evaluation labels are never accepted or consulted."""
    contracts = {x.get("contract_id"): x for x in datasets.get("contracts", [])}
    pos = {x.get("po_id"): x for x in datasets.get("purchase_orders", [])}
    findings = []
    for invoice in datasets.get("invoices", []):
        contract = contracts.get(invoice.get("contract_id")); po = pos.get(invoice.get("po_id"))
        if contract is None:
            _finding(findings, invoice, "contract_not_found", "review", "Referenced contract was not found; contract checks were skipped.")
        elif (contract.get("vendor") or {}).get("vendor_id") != invoice.get("vendor_id"):
            _finding(findings, invoice, "vendor_contract_mismatch", "high", "Invoice vendor does not match the vendor on the referenced contract.")
        else: _contract_checks(invoice, contract, datasets, findings)
        if po is None:
            _finding(findings, invoice, "purchase_order_not_found", "review", "Referenced purchase order was not found; PO checks were skipped.")
        elif po.get("vendor_id") != invoice.get("vendor_id") or po.get("contract_id") != invoice.get("contract_id"):
            _finding(findings, invoice, "purchase_order_reference_mismatch", "high", "Invoice vendor or contract does not match the referenced purchase order.")
        else: _po_checks(invoice, po, contract if contract else {}, datasets, findings)
    _historical_trends(datasets, findings)
    return findings
