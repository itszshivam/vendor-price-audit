
from CYBERSECURITY.access_control import (
    check_permission,
    approve_discrepancy,
    ROLE_PERMISSIONS
)

print("\n===== RBAC SECURITY TESTING =====")

# Test 1: Check permissions for every role
print("\n[TEST 1] Role Permission Checks")

for role, permissions in ROLE_PERMISSIONS.items():
    print(f"\nRole: {role}")

    for permission in permissions:
        result = check_permission(role, permission)
        print(f"{permission}: {'PASS' if result else 'FAIL'}")


# Test 2: Employee cannot approve
print("\n[TEST 2] Employee Approval")

employee = {
    "user_id": "EMP001",
    "role": "employee"
}

invoice = {
    "invoice_id": "INV001",
    "uploaded_by": "EMP002"
}

assert approve_discrepancy(employee, invoice) is False
print("PASS: Employee approval denied.")


# Test 3: Manager can approve another employee's invoice
print("\n[TEST 3] Manager Approval")

manager = {
    "user_id": "MGR001",
    "role": "manager"
}

assert approve_discrepancy(manager, invoice) is True
print("PASS: Manager approval permitted.")


# Test 4: Manager cannot approve own invoice
print("\n[TEST 4] Separation of Duties")

own_invoice = {
    "invoice_id": "INV002",
    "uploaded_by": "MGR001"
}

assert approve_discrepancy(manager, own_invoice) is False
print("PASS: Self-approval denied.")


# Test 5: Unknown role denied
print("\n[TEST 5] Unknown Role")

unknown_user = {
    "user_id": "USR001",
    "role": "guest"
}

assert approve_discrepancy(unknown_user, invoice) is False
print("PASS: Unknown role denied.")


print("\n===== ALL RBAC TESTS PASSED =====")
