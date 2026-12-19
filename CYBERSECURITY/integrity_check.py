"""SHA-256 integrity verification for the selected dataset's contracts."""
import argparse
import hashlib
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BASELINE_DIR = PROJECT_ROOT / "security_baseline"


def calculate_sha256(file_path):
    digest = hashlib.sha256()
    with open(file_path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def baseline_path_for(data_dir):
    data_dir = Path(data_dir).resolve()
    full_dir = (PROJECT_ROOT / "data" / "full").resolve()
    if data_dir == full_dir:
        return BASELINE_DIR / "contracts_hash.json"  # preserve existing full baseline
    return BASELINE_DIR / f"{data_dir.name}_contracts_hash.json"


def create_baseline(data_dir="data/full"):
    data_dir = Path(data_dir)
    contract_file = data_dir / "contracts.json"
    baseline_file = baseline_path_for(data_dir)
    if not contract_file.is_file():
        print(f"ERROR: Contract file not found: {contract_file}")
        return False
    digest = calculate_sha256(contract_file)
    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    baseline_file.write_text(json.dumps({
        "filename": contract_file.name,
        "data_directory": str(data_dir),
        "sha256": digest
    }, indent=4), encoding="utf-8")
    print(f"Baseline saved: {baseline_file}")
    print("SHA-256:", digest)
    return True


def verify_contract(data_dir="data/full"):
    data_dir = Path(data_dir)
    contract_file = data_dir / "contracts.json"
    baseline_file = baseline_path_for(data_dir)
    if not baseline_file.is_file():
        print(f"ERROR: No baseline found for {data_dir}.")
        print(f"Create it once after validating the source data: python -m CYBERSECURITY.integrity_check --data {data_dir} --create-baseline")
        return False
    if not contract_file.is_file():
        print(f"ALERT: Contract file is missing: {contract_file}")
        return False
    try:
        baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
        expected = baseline["sha256"]
    except (json.JSONDecodeError, KeyError, OSError):
        print("ALERT: Contract baseline is invalid or unreadable.")
        return False
    actual = calculate_sha256(contract_file)
    if actual == expected:
        print("SAFE: Contract has not been modified.")
        return True
    print("WARNING: Contract has been modified!")
    return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Contract SHA-256 baseline utility")
    parser.add_argument("--data", default="data/full")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--create-baseline", action="store_true")
    group.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    ok = create_baseline(args.data) if args.create_baseline else verify_contract(args.data)
    raise SystemExit(0 if ok else 1)
