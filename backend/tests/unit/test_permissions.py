"""The permission map is the whole authorization model; test it exhaustively."""

from __future__ import annotations

import pytest

from app.core.permissions import (
    ALL_ROLES,
    PERMISSIONS,
    can_assign_role,
    is_merchant_role,
    is_platform_role,
    permissions_for_role,
    role_has_permission,
)

# Expected matrix written out independently of the implementation, straight
# from the route table in the specification.
EXPECTED = {
    "admin": {
        "auth:me",
        "users:read",
        "users:write",
        "payments:read",
        "audit:read",
        "scan_targets:read",
        "scans:read",
        "scans:create",
        "scans:cancel",
        "findings:read",
        "findings:write",
        "reports:read",
    },
    "analyst": {
        "auth:me",
        "scan_targets:read",
        "scans:read",
        "scans:create",
        "scans:cancel",
        "findings:read",
        "findings:write",
        "reports:read",
    },
    "auditor": {
        "auth:me",
        "payments:read",
        "audit:read",
        "scan_targets:read",
        "scans:read",
        "findings:read",
        "reports:read",
    },
    "merchant_owner": {
        "auth:me",
        "users:read",
        "users:write",
        "payment_methods:create",
        "payments:create",
        "payments:read",
        "payments:capture",
        "payments:void",
        "payments:refund",
        "webhooks:manage",
        "webhooks:read",
    },
    "merchant_staff": {
        "auth:me",
        "payment_methods:create",
        "payments:create",
        "payments:read",
        "payments:capture",
        "payments:void",
    },
}


@pytest.mark.parametrize("role", ALL_ROLES)
def test_role_permission_set_matches_specification(role):
    assert set(permissions_for_role(role)) == EXPECTED[role]


@pytest.mark.parametrize("role", ALL_ROLES)
@pytest.mark.parametrize("permission", sorted(PERMISSIONS))
def test_every_role_permission_pair(role, permission):
    assert role_has_permission(role, permission) is (permission in EXPECTED[role])


@pytest.mark.parametrize("permission", sorted(PERMISSIONS))
def test_unknown_role_denied(permission):
    assert role_has_permission("superuser", permission) is False
    assert role_has_permission(None, permission) is False
    assert role_has_permission("", permission) is False


@pytest.mark.parametrize("role", ALL_ROLES)
def test_unknown_permission_denied(role):
    assert role_has_permission(role, "payments:delete") is False
    assert role_has_permission(role, "") is False


def test_only_merchants_can_write_payments():
    for role in ("admin", "analyst", "auditor"):
        assert role_has_permission(role, "payments:create") is False
        assert role_has_permission(role, "payments:refund") is False


def test_staff_cannot_refund():
    assert role_has_permission("merchant_staff", "payments:refund") is False
    assert role_has_permission("merchant_owner", "payments:refund") is True


def test_only_owner_manages_webhooks_and_users():
    assert role_has_permission("merchant_staff", "webhooks:manage") is False
    assert role_has_permission("merchant_staff", "users:write") is False
    assert role_has_permission("merchant_owner", "users:write") is True


def test_auditor_is_read_only_everywhere():
    for permission in permissions_for_role("auditor"):
        assert permission.endswith((":read", ":me")), permission


def test_owner_cannot_mint_platform_roles():
    assert can_assign_role("merchant_owner", "merchant_staff") is True
    assert can_assign_role("merchant_owner", "merchant_owner") is True
    for role in ("admin", "analyst", "auditor"):
        assert can_assign_role("merchant_owner", role) is False


def test_admin_can_assign_any_role():
    for role in ALL_ROLES:
        assert can_assign_role("admin", role) is True


def test_staff_and_platform_roles_cannot_assign():
    for actor in ("merchant_staff", "analyst", "auditor", "unknown"):
        assert can_assign_role(actor, "merchant_staff") is False


def test_scope_classification():
    assert is_platform_role("admin") and is_platform_role("auditor")
    assert not is_platform_role("merchant_owner")
    assert is_merchant_role("merchant_staff") and not is_merchant_role("analyst")
