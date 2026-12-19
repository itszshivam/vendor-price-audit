"""Append-only JSONL audit log with a SHA-256 hash chain."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_ROOT / "security_logs" / "audit.jsonl"
GENESIS_HASH = "0" * 64


def calculate_hash(record):
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def verify_logs():
    if not LOG_FILE.exists():
        print("No audit log found; a new log will be created.")
        return True
    previous_hash = GENESIS_HASH
    try:
        with LOG_FILE.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, start=1):
                record = json.loads(line)
                stored_hash = record.pop("entry_hash", None)
                if record.get("previous_hash") != previous_hash:
                    print(f"WARNING: Chain broken at line {line_number}")
                    return False
                if not stored_hash or calculate_hash(record) != stored_hash:
                    print(f"WARNING: Modified entry at line {line_number}")
                    return False
                previous_hash = stored_hash
    except (OSError, json.JSONDecodeError, AttributeError):
        print("WARNING: Audit log is unreadable or malformed.")
        return False
    print("SUCCESS: Audit log integrity verified.")
    return True


def log_event(actor, action, details=None):
    if not verify_logs():
        raise RuntimeError("Audit log integrity check failed; refusing to append.")
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    previous_hash = GENESIS_HASH
    if LOG_FILE.exists():
        with LOG_FILE.open("r", encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    previous_hash = json.loads(line)["entry_hash"]
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "details": details or {},
        "previous_hash": previous_hash
    }
    record["entry_hash"] = calculate_hash(record)
    with LOG_FILE.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record["entry_hash"]


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--test-event", action="store_true")
    args = parser.parse_args()
    if args.test_event:
        log_event("test_operator", "TEST_EVENT", {"purpose": "manual verification"})
        print("Test event recorded.")
    else:
        raise SystemExit(0 if verify_logs() else 1)
