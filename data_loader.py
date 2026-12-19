"""Load the operational Vendor Price Audit JSON datasets.

ground_truth.json is intentionally not loaded by this module. It is reserved
for evaluation and must not be passed to the detection logic.
"""
import json
from pathlib import Path


DATA_FILES = {
    "contracts": "contracts.json",
    "invoices": "invoices.json",
    "purchase_orders": "purchase_orders.json",
    "amendments": "incoming_contract_amendments.json",
    "fx_rates": "fx_rates.json",
    "unit_conversions": "unit_conversions.json",
    "cpi": "cpi_us_monthly.json",
    "brent": "brent_usd_monthly.json",
}


class DataLoadError(Exception):
    """Raised when a required dataset cannot be loaded."""


def load_json_file(path):
    path = Path(path)
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError as exc:
        raise DataLoadError(f"Dataset file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise DataLoadError(
            f"Invalid JSON in {path} (line {exc.lineno}, column {exc.colno})"
        ) from exc


def load_datasets(data_dir="data/test_small"):
    """Return all operational datasets as a dictionary."""
    data_dir = Path(data_dir)
    datasets = {}

    for key, filename in DATA_FILES.items():
        datasets[key] = load_json_file(data_dir / filename)

    return datasets
