

from CYBERSECURITY.audit_logger import log_event

# Role-Based Access Control

ROLE_PERMISSIONS = {
    "employee": [
        "upload_invoice",
        "view_own_invoice"
    ],
    "manager": [
        "view_discrepancies",
        "approve_discrepancy",
        "reject_discrepancy"
    ],
    "auditor": [
        "view_reports",
        "view_audit_logs",
        "view_evidence"
    ],
    "admin": [
        "manage_users",
        "view_reports",
        "view_audit_logs",
        "view_evidence"
    ]
}


def check_permission(role, action):
    """Check whether a role can perform an action."""

    if not isinstance(role, str) or not isinstance(action, str):
        return False

    return action in ROLE_PERMISSIONS.get(role, [])


def approve_discrepancy(user, invoice):
    """Authorize approval and record the decision."""

    if not isinstance(user, dict) or not isinstance(invoice, dict):
        print("ACCESS DENIED: Invalid data.")
        return False

    if not all(k in user for k in ["user_id", "role"]):
        print("ACCESS DENIED: Missing user information.")
        return False

    if not all(k in invoice for k in ["invoice_id", "uploaded_by"]):
        print("ACCESS DENIED: Missing invoice information.")
        return False

    user_id = user["user_id"]
    role = user["role"]
    invoice_id = invoice["invoice_id"]

    if not check_permission(role, "approve_discrepancy"):
        reason = "Insufficient permissions"

    elif user_id == invoice["uploaded_by"]:
        reason = "Self-approval prohibited"

    else:
        log_event(user_id, "APPROVAL_AUTHORIZED", {
            "invoice_id": invoice_id,
            "role": role
        })

        print("ACCESS GRANTED: Approval authorized.")
        return True

    log_event(user_id, "APPROVAL_DENIED", {
        "invoice_id": invoice_id,
        "role": role,
        "reason": reason
    })

    print(f"ACCESS DENIED: {reason}.")
    return False

