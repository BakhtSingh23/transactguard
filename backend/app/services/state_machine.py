"""Payment status transitions. Everything not listed here is a 409."""

from __future__ import annotations

from app.core.errors import ConflictError

CREATED = "created"
AUTHORIZED = "authorized"
FAILED = "failed"
CAPTURED = "captured"
VOIDED = "voided"
PARTIALLY_REFUNDED = "partially_refunded"
REFUNDED = "refunded"

ALL_STATUSES = (
    CREATED,
    AUTHORIZED,
    FAILED,
    CAPTURED,
    VOIDED,
    PARTIALLY_REFUNDED,
    REFUNDED,
)

TERMINAL_STATUSES = frozenset({FAILED, VOIDED, REFUNDED})

# allowed[from] = set of reachable statuses
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    CREATED: frozenset({AUTHORIZED, FAILED}),
    AUTHORIZED: frozenset({CAPTURED, VOIDED}),
    CAPTURED: frozenset({PARTIALLY_REFUNDED, REFUNDED}),
    # A further partial refund keeps the payment partially refunded.
    PARTIALLY_REFUNDED: frozenset({PARTIALLY_REFUNDED, REFUNDED}),
    FAILED: frozenset(),
    VOIDED: frozenset(),
    REFUNDED: frozenset(),
}


def can_transition(from_status: str, to_status: str) -> bool:
    return to_status in ALLOWED_TRANSITIONS.get(from_status, frozenset())


def ensure_transition(from_status: str, to_status: str, action: str) -> None:
    if not can_transition(from_status, to_status):
        raise ConflictError(
            f"Cannot {action} a payment in status '{from_status}'.",
            code="invalid_state_transition",
        )


def is_terminal(status: str) -> bool:
    return status in TERMINAL_STATUSES
