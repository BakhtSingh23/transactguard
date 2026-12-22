"""One permission map, enforced by a FastAPI dependency. Deny by default."""

from __future__ import annotations

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_AUDITOR = "auditor"
ROLE_MERCHANT_OWNER = "merchant_owner"
ROLE_MERCHANT_STAFF = "merchant_staff"

ALL_ROLES = (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_AUDITOR,
    ROLE_MERCHANT_OWNER,
    ROLE_MERCHANT_STAFF,
)

# Platform roles are not attached to a merchant.
PLATFORM_ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR)
MERCHANT_ROLES = (ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF)

# Permission -> roles allowed to hold it.
PERMISSIONS: dict[str, frozenset[str]] = {
    # Identity
    "auth:me": frozenset(ALL_ROLES),
    "users:read": frozenset({ROLE_ADMIN, ROLE_MERCHANT_OWNER}),
    "users:write": frozenset({ROLE_ADMIN, ROLE_MERCHANT_OWNER}),
    # Payments
    "payment_methods:create": frozenset({ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF}),
    "payments:create": frozenset({ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF}),
    "payments:read": frozenset(
        {ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF, ROLE_ADMIN, ROLE_AUDITOR}
    ),
    "payments:capture": frozenset({ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF}),
    "payments:void": frozenset({ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF}),
    "payments:refund": frozenset({ROLE_MERCHANT_OWNER}),
    # Webhooks (phase 4)
    "webhooks:manage": frozenset({ROLE_MERCHANT_OWNER}),
    "webhooks:read": frozenset({ROLE_MERCHANT_OWNER}),
    # Audit
    "audit:read": frozenset({ROLE_ADMIN, ROLE_AUDITOR}),
    # Scanning
    "scan_targets:read": frozenset({ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR}),
    "scans:read": frozenset({ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR}),
    "scans:create": frozenset({ROLE_ADMIN, ROLE_ANALYST}),
    "scans:cancel": frozenset({ROLE_ADMIN, ROLE_ANALYST}),
    "findings:read": frozenset({ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR}),
    "findings:write": frozenset({ROLE_ADMIN, ROLE_ANALYST}),
    "reports:read": frozenset({ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR}),
}

# Roles that may read across every merchant.
CROSS_MERCHANT_ROLES = frozenset({ROLE_ADMIN, ROLE_AUDITOR, ROLE_ANALYST})

# Roles a given actor may assign. A merchant owner may not mint platform roles.
ASSIGNABLE_ROLES: dict[str, frozenset[str]] = {
    ROLE_ADMIN: frozenset(ALL_ROLES),
    ROLE_MERCHANT_OWNER: frozenset({ROLE_MERCHANT_OWNER, ROLE_MERCHANT_STAFF}),
}


def role_has_permission(role: str | None, permission: str) -> bool:
    if not role:
        return False
    allowed = PERMISSIONS.get(permission)
    if allowed is None:  # unknown permission -> deny
        return False
    return role in allowed


def permissions_for_role(role: str) -> list[str]:
    return sorted(name for name, roles in PERMISSIONS.items() if role in roles)


def can_assign_role(actor_role: str, target_role: str) -> bool:
    return target_role in ASSIGNABLE_ROLES.get(actor_role, frozenset())


def is_platform_role(role: str) -> bool:
    return role in PLATFORM_ROLES


def is_merchant_role(role: str) -> bool:
    return role in MERCHANT_ROLES
