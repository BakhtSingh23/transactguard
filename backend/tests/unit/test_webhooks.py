"""Webhook signatures and the retry schedule."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.services.webhooks import (
    RETRY_DELAYS_SECONDS,
    SignatureError,
    canonical_body,
    next_attempt_at,
    parse_signature_header,
    sign_payload,
    verify_signature,
)

SECRET = "whsec_unit_test_secret"
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
BODY = b'{"id":"evt_1","type":"payment.captured"}'


def _header(timestamp: int = int(NOW.timestamp())) -> str:
    return sign_payload(SECRET, timestamp, BODY)


def test_signature_matches_the_specified_scheme():
    timestamp = int(NOW.timestamp())
    header = sign_payload(SECRET, timestamp, BODY)
    expected = hmac.new(
        SECRET.encode(), f"{timestamp}.".encode() + BODY, hashlib.sha256
    ).hexdigest()
    assert header == f"t={timestamp},v1={expected}"
    assert len(expected) == 64


def test_valid_signature_passes():
    verify_signature(SECRET, _header(), BODY, now=NOW)


def test_tampered_body_fails():
    with pytest.raises(SignatureError) as exc:
        verify_signature(SECRET, _header(), BODY + b" ", now=NOW)
    assert exc.value.reason == "signature_mismatch"


def test_wrong_secret_fails():
    with pytest.raises(SignatureError) as exc:
        verify_signature("another-secret", _header(), BODY, now=NOW)
    assert exc.value.reason == "signature_mismatch"


def test_old_timestamp_is_rejected():
    old = int((NOW - timedelta(minutes=6)).timestamp())
    with pytest.raises(SignatureError) as exc:
        verify_signature(SECRET, _header(old), BODY, now=NOW)
    assert exc.value.reason == "timestamp_out_of_tolerance"


def test_future_timestamp_is_rejected():
    future = int((NOW + timedelta(minutes=10)).timestamp())
    with pytest.raises(SignatureError) as exc:
        verify_signature(SECRET, _header(future), BODY, now=NOW)
    assert exc.value.reason == "timestamp_out_of_tolerance"


def test_timestamp_within_tolerance_passes():
    slightly_old = int((NOW - timedelta(seconds=299)).timestamp())
    verify_signature(SECRET, _header(slightly_old), BODY, now=NOW)


def test_replayed_header_with_a_different_body_fails():
    header = _header()
    with pytest.raises(SignatureError):
        verify_signature(SECRET, header, b'{"id":"evt_2"}', now=NOW)


@pytest.mark.parametrize("header", ["", "v1=abc", "t=notanumber,v1=abc", "t=123"])
def test_malformed_headers_are_rejected(header):
    with pytest.raises(SignatureError):
        verify_signature(SECRET, header, BODY, now=NOW)


def test_parse_signature_header_ignores_extra_schemes():
    timestamp, signature = parse_signature_header("t=123,v1=abc,v2=def")
    assert (timestamp, signature) == (123, "abc")


def test_canonical_body_is_stable():
    payload = {"b": 2, "a": 1, "c": {"z": [1, 2]}}
    assert canonical_body(payload) == canonical_body(dict(reversed(list(payload.items()))))
    assert canonical_body(payload) == json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def test_retry_schedule_matches_specification():
    assert RETRY_DELAYS_SECONDS == (60, 300, 1800, 7200, 43200)
    for attempt, expected in enumerate(RETRY_DELAYS_SECONDS, start=1):
        assert next_attempt_at(attempt, NOW) == NOW + timedelta(seconds=expected)


def test_delivery_is_abandoned_after_five_retries():
    assert next_attempt_at(6, NOW) is None
    assert next_attempt_at(99, NOW) is None


def test_first_attempt_is_immediate():
    assert next_attempt_at(0, NOW) == NOW
