"""Structural and cross-reference validation for the supplied dataset."""
from datetime import date
import math
import re


def _is_nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def _valid_date(value):
    if not _is_nonempty_string(value):
        return False
    try:
        date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _valid_month(value):
    """Check a YYYY-MM key without accepting impossible months."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}", value):
        return False
    try:
        date.fromisoformat(value + "-01")
        return True
    except ValueError:
        return False


def _positive_number(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _validate_unit_conversions(conversions, errors):
    """Validate unit definitions and their links to a base unit."""
    for unit, details in conversions.items():
        label = f"unit_conversions[{unit!r}]"
        if not _is_nonempty_string(unit):
            errors.append("unit_conversions contains an invalid unit name.")
            continue
        if not isinstance(details, dict):
            errors.append(f"{label} must be an object.")
            continue

        dimension = details.get("dimension")
        base_unit = details.get("base_unit")
        factor = details.get("base_units_per_unit")

        if not _is_nonempty_string(dimension):
            errors.append(f"{label}.dimension must be a non-empty string.")
        if not _is_nonempty_string(base_unit):
            errors.append(f"{label}.base_unit must be a non-empty string.")
        if not _positive_number(factor):
            errors.append(f"{label}.base_units_per_unit must be a positive finite number.")

    # Check base-unit references after checking the individual entries.
    for unit, details in conversions.items():
        if not isinstance(unit, str) or not isinstance(details, dict):
            continue
        base_unit = details.get("base_unit")
        dimension = details.get("dimension")
        if not _is_nonempty_string(base_unit) or not _is_nonempty_string(dimension):
            continue

        base_details = conversions.get(base_unit)
        if not isinstance(base_details, dict):
            errors.append(f"unit_conversions[{unit!r}] refers to unknown base unit {base_unit!r}.")
            continue
        if base_details.get("dimension") != dimension:
            errors.append(f"unit_conversions[{unit!r}] and its base unit have different dimensions.")
        if base_details.get("base_unit") != base_unit:
            errors.append(f"Base unit {base_unit!r} must refer to itself as its base_unit.")
        if base_details.get("base_units_per_unit") != 1:
            errors.append(f"Base unit {base_unit!r} must have base_units_per_unit equal to 1.")


def _validate_fx_rates(fx_data, errors):
    """Validate the monthly currency-rate table and its base currency."""
    base_currency = fx_data.get("base_currency")
    if not _is_nonempty_string(base_currency):
        errors.append("fx_rates.base_currency must be a non-empty string.")

    rates = fx_data.get("rates")
    if not isinstance(rates, dict) or not rates:
        errors.append("fx_rates.rates must be a non-empty object of monthly rates.")
        return

    for month, month_rates in rates.items():
        label = f"fx_rates.rates[{month!r}]"
        if not _valid_month(month):
            errors.append(f"{label} has an invalid month key; expected YYYY-MM.")
        if not isinstance(month_rates, dict) or not month_rates:
            errors.append(f"{label} must be a non-empty object of currency rates.")
            continue

        for currency, rate in month_rates.items():
            if not _is_nonempty_string(currency):
                errors.append(f"{label} contains an invalid currency code.")
            if not _positive_number(rate):
                errors.append(f"{label}[{currency!r}] must be a positive finite number.")

        if _is_nonempty_string(base_currency) and base_currency in month_rates:
            if month_rates[base_currency] != 1:
                errors.append(f"{label}[{base_currency!r}] must equal 1 for the base currency.")
        elif _is_nonempty_string(base_currency):
            errors.append(f"{label} is missing the base currency {base_currency!r}.")


def validate_datasets(data):
    """Return (errors, warnings). Does not modify the input datasets."""
    errors = []
    warnings = []

    list_names = ("contracts", "invoices", "purchase_orders", "amendments")
    for name in list_names:
        if not isinstance(data.get(name), list):
            errors.append(f"{name} must contain a JSON array.")

    object_names = ("fx_rates", "unit_conversions", "cpi", "brent")
    for name in object_names:
        if not isinstance(data.get(name), dict):
            errors.append(f"{name} must contain a JSON object.")

    # Do not continue into record-level checks when the top-level shapes are wrong.
    if errors:
        return errors, warnings

    _validate_unit_conversions(data["unit_conversions"], errors)
    _validate_fx_rates(data["fx_rates"], errors)

    contracts = data["contracts"]
    invoices = data["invoices"]
    purchase_orders = data["purchase_orders"]
    amendments = data["amendments"]

    contract_ids = set()
    for index, contract in enumerate(contracts):
        label = f"contracts[{index}]"
        if not isinstance(contract, dict):
            errors.append(f"{label} must be an object.")
            continue
        cid = contract.get("contract_id")
        if not _is_nonempty_string(cid):
            errors.append(f"{label} is missing contract_id.")
        elif cid in contract_ids:
            errors.append(f"Duplicate contract_id: {cid}")
        else:
            contract_ids.add(cid)

        vendor = contract.get("vendor")
        if not isinstance(vendor, dict) or not _is_nonempty_string(vendor.get("vendor_id")):
            errors.append(f"{label} has missing/invalid vendor.vendor_id.")
        if not isinstance(contract.get("line_items"), list):
            errors.append(f"{label} line_items must be an array.")
        if not _valid_date(contract.get("effective_date")):
            errors.append(f"{label} has invalid effective_date.")
        if not _is_nonempty_string(contract.get("currency")):
            errors.append(f"{label} has missing currency.")

    po_ids = set()
    for index, po in enumerate(purchase_orders):
        label = f"purchase_orders[{index}]"
        if not isinstance(po, dict):
            errors.append(f"{label} must be an object.")
            continue
        pid = po.get("po_id")
        if not _is_nonempty_string(pid):
            errors.append(f"{label} is missing po_id.")
        elif pid in po_ids:
            errors.append(f"Duplicate po_id: {pid}")
        else:
            po_ids.add(pid)
        if po.get("contract_id") not in contract_ids:
            warnings.append(f"{label} references contract not present in this dataset: {po.get('contract_id')}")
        if not isinstance(po.get("lines"), list):
            errors.append(f"{label} lines must be an array.")

    invoice_ids = set()
    for index, invoice in enumerate(invoices):
        label = f"invoices[{index}]"
        if not isinstance(invoice, dict):
            errors.append(f"{label} must be an object.")
            continue
        iid = invoice.get("invoice_id")
        if not _is_nonempty_string(iid):
            errors.append(f"{label} is missing invoice_id.")
        elif iid in invoice_ids:
            errors.append(f"Duplicate invoice_id: {iid}")
        else:
            invoice_ids.add(iid)

        for field in ("vendor_id", "contract_id", "po_id", "currency"):
            if not _is_nonempty_string(invoice.get(field)):
                errors.append(f"{label} is missing/invalid {field}.")
        if invoice.get("contract_id") not in contract_ids:
            warnings.append(f"{label} references contract not present in this dataset: {invoice.get('contract_id')}")
        if invoice.get("po_id") not in po_ids:
            warnings.append(f"{label} references PO not present in this dataset: {invoice.get('po_id')}")
        if not _valid_date(invoice.get("invoice_date")):
            errors.append(f"{label} has invalid invoice_date.")
        if not isinstance(invoice.get("lines"), list) or not invoice.get("lines"):
            errors.append(f"{label} must contain at least one line item.")
        else:
            for line_no, line in enumerate(invoice["lines"]):
                if not isinstance(line, dict):
                    errors.append(f"{label}.lines[{line_no}] must be an object.")
                    continue
                for field in ("sku", "unit", "quantity", "unit_price"):
                    if field not in line:
                        errors.append(f"{label}.lines[{line_no}] is missing {field}.")
                for field in ("quantity", "unit_price"):
                    value = line.get(field)
                    if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0):
                        errors.append(f"{label}.lines[{line_no}].{field} must be a non-negative finite number.")

    for index, amendment in enumerate(amendments):
        label = f"amendments[{index}]"
        if not isinstance(amendment, dict):
            errors.append(f"{label} must be an object.")
            continue
        if amendment.get("base_contract_id") not in contract_ids:
            warnings.append(f"{label} references contract not present in this dataset: {amendment.get('base_contract_id')}")
        if not _valid_date(amendment.get("proposed_effective_date")):
            errors.append(f"{label} has invalid proposed_effective_date.")
        if not isinstance(amendment.get("changes"), dict):
            errors.append(f"{label} changes must be an object.")

    if not contracts:
        warnings.append("No contracts were loaded.")
    if not invoices:
        warnings.append("No invoices were loaded.")

    return errors, warnings
