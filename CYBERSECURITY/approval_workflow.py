
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from CYBERSECURITY.access_control import check_permission
from CYBERSECURITY.audit_logger import log_event, verify_logs


APPROVAL_FILE = Path("reports/approvals.json")


def generate_finding_id(finding):
    """Generate a unique ID from finding data."""

    finding_text = json.dumps(finding, sort_keys=True)
    return hashlib.sha256(
        finding_text.encode("utf-8")
    ).hexdigest()[:16]


def load_approvals():
    """Load existing approval records."""

    if not APPROVAL_FILE.exists():
        return []

    try:
        with APPROVAL_FILE.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return []


def review_finding(user, finding, decision, remarks=""):
    """Authorize and record a finding review."""

    if not isinstance(user, dict) or not isinstance(finding, dict):
        return False, "Invalid user or finding data."

    if not all(key in user for key in ("user_id", "role")):
        return False, "Missing user information."

    if "invoice_id" not in finding:
        return False, "Missing invoice information."

    if decision not in ("approved", "rejected"):
        return False, "Invalid decision."

    user_id = user["user_id"]
    role = user["role"]
    invoice_id = finding["invoice_id"]
    finding_id = generate_finding_id(finding)

    action = (
        "approve_discrepancy"
        if decision == "approved"
        else "reject_discrepancy"
    )

    if not check_permission(role, action):
        reason = "Insufficient permissions"

        log_event(user_id, "FINDING_REVIEW_DENIED", {
            "invoice_id": invoice_id,
            "finding_id": finding_id,
            "decision": decision,
            "reason": reason
        })

        return False, reason

    if not verify_logs():
        return False, "Audit log integrity check failed."

    approvals = load_approvals()

    if any(item.get("finding_id") == finding_id for item in approvals):
        return False, "This finding has already been reviewed."

    record = {
        "invoice_id": invoice_id,
        "finding_id": finding_id,
        "status": decision,
        "reviewed_by": user_id,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "remarks": remarks
    }

    # Record the decision in the audit log first.
    log_event(user_id, "FINDING_REVIEW_COMPLETED", {
        "invoice_id": invoice_id,
        "finding_id": finding_id,
        "decision": decision
    })

    approvals.append(record)

    APPROVAL_FILE.parent.mkdir(parents=True, exist_ok=True)

    temp_file = APPROVAL_FILE.with_suffix(".tmp")

    with temp_file.open("w", encoding="utf-8") as file:
        json.dump(approvals, file, indent=2)

    temp_file.replace(APPROVAL_FILE)

    return True, f"Finding {finding_id} {decision} successfully."


def get_approval_status(finding_id):
    """Retrieve the status of a finding."""

    approvals = load_approvals()

    for record in approvals:
        if record.get("finding_id") == finding_id:
            return record["status"]

    return "pending"
