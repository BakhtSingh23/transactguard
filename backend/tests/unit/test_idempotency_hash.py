from __future__ import annotations

import pytest

from app.core.errors import AppError
from app.services.idempotency import (
    canonical_body,
    compute_request_hash,
    validate_key,
)


def test_body_key_order_does_not_change_hash():
    a = compute_request_hash("POST", "/api/v1/payments", {"amount": 100, "currency": "INR"})
    b = compute_request_hash("POST", "/api/v1/payments", {"currency": "INR", "amount": 100})
    assert a == b


def test_different_body_changes_hash():
    a = compute_request_hash("POST", "/api/v1/payments", {"amount": 100})
    b = compute_request_hash("POST", "/api/v1/payments", {"amount": 101})
    assert a != b


def test_method_and_path_are_part_of_hash():
    body = {"amount": 100}
    base = compute_request_hash("POST", "/api/v1/payments", body)
    assert compute_request_hash("PUT", "/api/v1/payments", body) != base
    assert compute_request_hash("POST", "/api/v1/payments/1/capture", body) != base


def test_method_case_is_normalised():
    body = {"amount": 100}
    assert compute_request_hash("post", "/x", body) == compute_request_hash("POST", "/x", body)


def test_empty_body_is_stable():
    assert compute_request_hash("POST", "/x", None) == compute_request_hash("POST", "/x", {})


def test_hash_is_sha256_hex():
    digest = compute_request_hash("POST", "/x", {"a": 1})
    assert len(digest) == 64
    assert all(char in "0123456789abcdef" for char in digest)


def test_nested_bodies_hash_deterministically():
    body = {"a": {"b": [1, 2, {"c": "d"}]}, "e": None}
    assert canonical_body(body) == canonical_body(dict(reversed(list(body.items()))))


def test_key_validation():
    assert validate_key("  abc  ") == "  abc  "
    for bad in (None, "", "   "):
        with pytest.raises(AppError) as exc:
            validate_key(bad)
        assert exc.value.status_code == 400
    with pytest.raises(AppError):
        validate_key("x" * 256)
