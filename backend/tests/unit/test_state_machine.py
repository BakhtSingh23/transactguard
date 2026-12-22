"""Every allowed and forbidden payment transition."""

from __future__ import annotations

import pytest

from app.core.errors import ConflictError
from app.services.state_machine import (
    ALL_STATUSES,
    ALLOWED_TRANSITIONS,
    can_transition,
    ensure_transition,
    is_terminal,
)

EXPECTED_ALLOWED = {
    ("created", "authorized"),
    ("created", "failed"),
    ("authorized", "captured"),
    ("authorized", "voided"),
    ("captured", "partially_refunded"),
    ("captured", "refunded"),
    ("partially_refunded", "partially_refunded"),
    ("partially_refunded", "refunded"),
}


def test_matrix_matches_specification():
    actual = {
        (source, target)
        for source in ALL_STATUSES
        for target in ALL_STATUSES
        if can_transition(source, target)
    }
    assert actual == EXPECTED_ALLOWED


@pytest.mark.parametrize("source", ALL_STATUSES)
@pytest.mark.parametrize("target", ALL_STATUSES)
def test_every_pair(source, target):
    allowed = (source, target) in EXPECTED_ALLOWED
    assert can_transition(source, target) is allowed
    if allowed:
        ensure_transition(source, target, "test")
    else:
        with pytest.raises(ConflictError) as exc:
            ensure_transition(source, target, "test")
        assert exc.value.status_code == 409
        assert exc.value.code == "invalid_state_transition"


@pytest.mark.parametrize("status", ["failed", "voided", "refunded"])
def test_terminal_states_have_no_exits(status):
    assert is_terminal(status) is True
    assert ALLOWED_TRANSITIONS[status] == frozenset()


def test_cannot_refund_twice_past_full_refund():
    assert can_transition("refunded", "refunded") is False
    assert can_transition("refunded", "partially_refunded") is False


def test_cannot_capture_a_voided_payment():
    assert can_transition("voided", "captured") is False


def test_unknown_status_denied():
    assert can_transition("pending", "captured") is False
    assert can_transition("created", "settled") is False
