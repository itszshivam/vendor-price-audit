"""Conservative extraction of supported procurement clauses (not legal advice)."""
import re


def interpret_contract(contract):
    clauses = contract.get("clauses", []) or []
    text = " ".join(str(x) for x in clauses) + " " + str(contract.get("contract_text", ""))
    low = text.lower()
    result = {
        "currency": contract.get("currency"),
        "incoterm": contract.get("incoterm"),
        "payment_terms_days": contract.get("payment_terms_days"),
        "freight_billed_separately": contract.get("freight_billed_separately"),
        "max_freight_pct_of_subtotal": contract.get("max_freight_pct_of_subtotal"),
        "permitted_fee_types": list(contract.get("permitted_fee_types", [])),
        "price_lock": contract.get("price_lock", {}),
        "post_lock_max_annual_increase_pct": contract.get("post_lock_max_annual_increase_pct", 0),
        "post_lock_escalation_index": contract.get("post_lock_escalation_index"),
        "notice_days_required": None,
        "signed_amendment_required": False,
        "no_other_fees_clause": bool(re.search(r"no (?:other )?fees|no fees|no other fees, surcharges", low)),
        "no_separate_freight_clause": bool(re.search(r"no separate freight", low)),
        "fixed_price_period": None,
        "extracted_from": "structured_fields",
        "interpretation_warnings": [],
    }
    m = re.search(r"net\s+(\d+)\s+days", low)
    if result["payment_terms_days"] is None and m:
        result["payment_terms_days"] = int(m.group(1))
        result["extracted_from"] = "structured_fields+clauses"
    m = re.search(r"up to\s+(\d+(?:\.\d+)?)\s*%", low)
    if result["max_freight_pct_of_subtotal"] is None and m and "freight" in low:
        result["max_freight_pct_of_subtotal"] = float(m.group(1))
        result["extracted_from"] = "structured_fields+clauses"
    for code, phrase in (("DDP", "delivery duty paid"), ("CIF", "cost, insurance and freight"),
                         ("FOB", "free on board"), ("EXW", "ex works")):
        if phrase in low:
            if result["incoterm"] is None:
                result["incoterm"] = code
                result["extracted_from"] = "structured_fields+clauses"
            elif result["incoterm"].upper() != code:
                result["interpretation_warnings"].append(f"Clause text mentions {code}, but structured incoterm is {result['incoterm']}.")
    m = re.search(r"(\d+)\s+days['’]?\s+(?:prior )?written notice", low)
    if m:
        result["notice_days_required"] = int(m.group(1))
        result["signed_amendment_required"] = "signed amendment" in low
    m = re.search(r"(?:fixed|remain fixed)[^.]{0,100}?from\s+(\d{4}-\d{2}-\d{2})\s+through\s+(\d{4}-\d{2}-\d{2})", low)
    if m:
        result["fixed_price_period"] = {"start_date": m.group(1), "end_date": m.group(2)}
    if "lesser of" in low and "cpi" in low:
        result["escalation_formula"] = "lesser_of_cpi_and_cap"
    elif "brent" in low or "crude oil" in low:
        result["escalation_formula"] = "commodity_index_reference"
    else:
        result["escalation_formula"] = None
    if result["fixed_price_period"] and result["price_lock"].get("enabled"):
        lock = result["price_lock"]
        if lock.get("start_date") != result["fixed_price_period"]["start_date"] or lock.get("end_date") != result["fixed_price_period"]["end_date"]:
            result["interpretation_warnings"].append("Fixed-price dates in clause text differ from structured price-lock dates.")
    if result["no_separate_freight_clause"] and result["freight_billed_separately"]:
        result["interpretation_warnings"].append("Clause text prohibits separate freight, but structured fields permit it.")
    if not clauses and not contract.get("contract_text"):
        result["interpretation_warnings"].append("No clause text available; only structured contract fields were interpreted.")
    result["supported_clause_checks"] = [
        "price-lock period", "written-notice days and signed-amendment requirement",
        "incoterm/freight responsibility", "separate-freight prohibition and cap",
        "no-other-fees language", "payment-term days", "CPI/commodity index references"
    ]
    result["not_interpreted"] = [
        "signature authenticity or authority", "proof/timing of notice delivery", "legal enforceability",
        "exceptions, waivers and conflicting documents", "ambiguous prose and nuanced legal obligations"
    ]
    return result
