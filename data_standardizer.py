"""Normalize procurement quantities and monetary values using dataset reference data."""

from copy import deepcopy
from datetime import datetime
import math


UNIT_ALIASES = {
    "ea": "each", "piece": "each", "pieces": "each", "pcs": "each",
    "pc": "each", "unit": "each", "units": "each",
    "dz": "dozen", "doz": "dozen",
    "lbs": "lb", "pound": "lb", "pounds": "lb",
    "kg": "kg", "kilogram": "kg", "kilograms": "kg", "kgs": "kg",
    "ltr": "l", "liter": "l", "liters": "l", "litre": "l", "litres": "l",
    "gallon": "gal", "gallons": "gal", "usgal": "gal",
    "tonnes": "tonne",
}


class StandardizationError(ValueError):
    """Raised when a record cannot be standardized safely."""


def _get_fx_rate(fx_data, currency, date_value):
    """Return the monthly rate for 1 unit of currency in the configured base currency."""
    if not isinstance(currency, str) or not currency:
        raise StandardizationError("Currency is missing or invalid.")

    if not isinstance(date_value, str):
        raise StandardizationError("A valid date is required for currency conversion.")

    try:
        month = datetime.strptime(date_value[:10], "%Y-%m-%d").strftime("%Y-%m")
    except ValueError:
        raise StandardizationError(f"Invalid date for currency conversion: {date_value}")

    rates = fx_data.get("rates", {})
    if month not in rates:
        raise StandardizationError(f"No exchange rates available for {month}.")

    month_rates = rates[month]
    if currency not in month_rates:
        raise StandardizationError(
            f"No exchange rate for currency {currency} in {month}."
        )

    rate = month_rates[currency]
    if isinstance(rate, bool) or not isinstance(rate, (int, float)):
        raise StandardizationError(f"Invalid exchange rate for {currency} in {month}.")
    if not math.isfinite(rate) or rate <= 0:
        raise StandardizationError(f"Exchange rate for {currency} in {month} must be positive.")

    return rate


def _get_unit_info(unit_conversions, unit):
    """Return the conversion information for a source unit."""
    if not isinstance(unit, str):
        raise StandardizationError(f"Unknown or missing unit: {unit}")

    original_unit = unit
    lookup_unit = unit.strip().lower()
    lookup_unit = UNIT_ALIASES.get(lookup_unit, lookup_unit)
    if lookup_unit not in unit_conversions:
        raise StandardizationError(f"Unknown or missing unit: {unit}")

    info = unit_conversions[lookup_unit]
    factor = info.get("base_units_per_unit")
    base_unit = info.get("base_unit")

    if isinstance(factor, bool) or not isinstance(factor, (int, float)):
        raise StandardizationError(f"Invalid conversion factor for unit {unit}.")
    if not math.isfinite(factor) or factor <= 0:
        raise StandardizationError(f"Conversion factor for unit {unit} must be positive.")
    if not isinstance(base_unit, str) or not base_unit:
        raise StandardizationError(f"Missing base unit for {unit}.")

    return base_unit, factor, lookup_unit


def _valid_number(value, field_name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise StandardizationError(f"{field_name} must be a number.")
    if not math.isfinite(value):
        raise StandardizationError(f"{field_name} must be finite.")
    return value


def _standardize_line(line, currency_rate, unit_conversions, currency):
    """Add normalized values to a copied line item."""
    unit = line.get("unit")
    base_unit, unit_factor, canonical_unit = _get_unit_info(unit_conversions, unit)
    unit_price = _valid_number(line.get("unit_price"), "unit_price")

    normalized = {
        "unit": unit,
        "canonical_unit": canonical_unit,
        "base_unit": base_unit,
        "base_units_per_unit": unit_factor,
        "unit_price_per_base_unit": round(unit_price / unit_factor, 6),
        "unit_price_per_base_unit_usd": round((unit_price / unit_factor) * currency_rate, 6),
        "fx_rate_to_usd": currency_rate,
        "currency": currency,
    }

    if "quantity" in line:
        quantity = _valid_number(line["quantity"], "quantity")
        normalized["quantity_base_units"] = round(quantity * unit_factor, 6)

    if "line_total" in line:
        line_total = _valid_number(line["line_total"], "line_total")
        normalized["line_total_usd"] = round(line_total * currency_rate, 2)

    line["normalized"] = normalized
    return line


def _standardize_records(records, date_field, fx_data, unit_conversions, record_name):
    """Standardize line items in a list of records."""
    if not isinstance(records, list):
        raise StandardizationError(f"{record_name} must be a list.")

    standardized_records = []
    for record_index, original in enumerate(records):
        record = deepcopy(original)
        currency = record.get("currency")
        date_value = record.get(date_field)
        try:
            fx_rate = _get_fx_rate(fx_data, currency, date_value)
            lines = record.get("lines", record.get("line_items", []))
            if not isinstance(lines, list):
                raise StandardizationError("Line items must be a list.")

            standardized_lines = [
                _standardize_line(deepcopy(line), fx_rate, unit_conversions, currency)
                for line in lines
            ]

            if "lines" in record:
                record["lines"] = standardized_lines
            elif "line_items" in record:
                record["line_items"] = standardized_lines

            if "subtotal" in record:
                subtotal = _valid_number(record["subtotal"], "subtotal")
                record["subtotal_usd"] = round(subtotal * fx_rate, 2)
            if "fees_total" in record:
                fees_total = _valid_number(record["fees_total"], "fees_total")
                record["fees_total_usd"] = round(fees_total * fx_rate, 2)
            if "total" in record:
                total = _valid_number(record["total"], "total")
                record["total_usd"] = round(total * fx_rate, 2)

            record["normalized_currency"] = fx_data.get("base_currency", "USD")
            record["fx_rate_to_usd"] = fx_rate
            standardized_records.append(record)
        except StandardizationError as error:
            record_id = record.get("invoice_id", record.get("po_id", record.get("contract_id", record_index)))
            raise StandardizationError(f"{record_name} record {record_id}: {error}")

    return standardized_records


def standardize_datasets(datasets):
    """Return a standardized copy of the operational datasets.

    The original input is not modified. Existing normalized fields are replaced
    with values calculated from the reference conversion tables.
    """
    if not isinstance(datasets, dict):
        raise StandardizationError("datasets must be a dictionary.")

    fx_data = datasets.get("fx_rates")
    unit_conversions = datasets.get("unit_conversions")
    if not isinstance(fx_data, dict) or not isinstance(unit_conversions, dict):
        raise StandardizationError("fx_rates and unit_conversions must be dictionaries.")

    result = deepcopy(datasets)

    result["contracts"] = _standardize_records(
        datasets.get("contracts", []), "effective_date", fx_data,
        unit_conversions, "contracts"
    )
    result["invoices"] = _standardize_records(
        datasets.get("invoices", []), "invoice_date", fx_data,
        unit_conversions, "invoices"
    )
    result["purchase_orders"] = _standardize_records(
        datasets.get("purchase_orders", []), "po_date", fx_data,
        unit_conversions, "purchase_orders"
    )

    # Amendments are proposals and may not contain price lines or a currency.
    # Preserve them unchanged until their exact schema is needed by the analyzer.
    return result
