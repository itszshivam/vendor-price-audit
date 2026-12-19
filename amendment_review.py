"""Review proposed amendments without applying them to approved contracts."""
from datetime import date
from contract_interpreter import interpret_contract


def _date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def analyze_amendments(amendments, contracts):
    contract_map = {c.get("contract_id"): c for c in contracts}
    findings = []
    for amendment in amendments:
        cid = amendment.get("base_contract_id")
        contract = contract_map.get(cid)
        status = str(amendment.get("document_status", "UNKNOWN")).upper()
        result = {
            "amendment_id": amendment.get("amendment_id"),
            "contract_id": cid,
            "vendor_id": amendment.get("vendor_id"),
            "category": "amendment_review",
            "severity": "review",
        }
        if contract is None:
            result["message"] = "Proposed amendment references a contract that was not found."
            findings.append(result)
            continue
        if (contract.get("vendor") or {}).get("vendor_id") != amendment.get("vendor_id"):
            result["severity"] = "high"
            result["message"] = "Amendment vendor does not match the referenced contract vendor."
            findings.append(result)
            continue
        if status not in {"APPROVED", "SIGNED", "EXECUTED"}:
            result["message"] = f"Amendment status is {status}; proposal was not applied to the approved contract baseline."
            findings.append(result)
        changes = amendment.get("changes", {})
        terms = interpret_contract(contract)
        notice_days = terms.get("notice_days_required")
        received = _date(amendment.get("received_date"))
        effective = _date(amendment.get("proposed_effective_date"))
        if notice_days and received and effective:
            actual_notice = (effective - received).days
            if actual_notice < notice_days:
                findings.append({**result, "category": "insufficient_amendment_notice", "severity": "high",
                    "notice_days_required": notice_days, "notice_days_given": actual_notice,
                    "message": f"Amendment provides {actual_notice} days' notice; contract clause requires {notice_days} days."})
        if terms.get("signed_amendment_required") and status not in {"SIGNED", "EXECUTED"}:
            findings.append({**result, "category": "signed_amendment_not_verified", "severity": "review",
                "message": "Contract clause requires a signed amendment; supplied amendment status does not confirm signed/executed."})
        lock = contract.get("price_lock", {})
        effective = _date(amendment.get("proposed_effective_date"))
        lock_start, lock_end = _date(lock.get("start_date")), _date(lock.get("end_date"))
        lock_overlaps = bool(lock.get("enabled") and effective and lock_start and lock_end and lock_start <= effective <= lock_end)
        for line in changes.get("line_items", []) if isinstance(changes, dict) else []:
            old, proposed = line.get("contract_unit_price"), line.get("proposed_unit_price")
            if isinstance(old, (int, float)) and not isinstance(old, bool) and old != 0 and isinstance(proposed, (int, float)) and not isinstance(proposed, bool):
                pct = round((proposed - old) / old * 100, 4)
                if pct > 0:
                    findings.append({**result, "category": "proposed_price_increase", "severity": "high" if lock_overlaps else "review",
                                     "sku": line.get("sku"), "change_pct": pct,
                                     "message": f"Proposed increase of {pct:.2f}% for SKU {line.get('sku')}" + (" overlaps an active price lock." if lock_overlaps else ".")})
    return findings
