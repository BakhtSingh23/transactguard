"""The audit hash chain: canonical form, determinism, tamper detection."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest

from app.services.audit import (
    GENESIS_HASH,
    canonical_entry,
    canonical_json,
    compute_hash,
)

BASE_TIME = datetime(2026, 12, 22, 10, 30, 0, 123456, tzinfo=timezone.utc)


def _entry(seq: int, prev: str, **overrides):
    entry = {
        "id": uuid.UUID(int=seq),
        "seq": seq,
        "actor_id": uuid.UUID(int=999),
        "action": "payment.captured",
        "resource_type": "payment",
        "resource_id": str(uuid.UUID(int=seq + 100)),
        "ip": "10.0.0.1",
        "request_id": "req-1",
        "metadata": {"amount": 5000, "currency": "INR"},
        "created_at": BASE_TIME,
        "prev_hash": prev,
    }
    entry.update(overrides)
    return entry


def test_canonical_json_is_stable():
    entry = _entry(1, GENESIS_HASH)
    assert canonical_json(entry) == canonical_json(entry)


def test_canonical_json_ignores_key_order():
    entry = _entry(1, GENESIS_HASH)
    shuffled = dict(reversed(list(entry.items())))
    assert canonical_json(entry) == canonical_json(shuffled)


def test_canonical_json_has_no_whitespace():
    text = canonical_json(_entry(1, GENESIS_HASH))
    assert " " not in text
    assert json.loads(text)["seq"] == 1


def test_naive_and_aware_timestamps_hash_identically():
    aware = _entry(1, GENESIS_HASH)
    naive = _entry(1, GENESIS_HASH, created_at=BASE_TIME.replace(tzinfo=None))
    assert compute_hash(GENESIS_HASH, aware) == compute_hash(GENESIS_HASH, naive)


def test_canonical_entry_casts_types():
    entry = canonical_entry(_entry(1, GENESIS_HASH))
    assert isinstance(entry["id"], str)
    assert isinstance(entry["seq"], int)
    assert entry["metadata"] == {"amount": 5000, "currency": "INR"}


def test_missing_metadata_becomes_empty_object():
    entry = canonical_entry(_entry(1, GENESIS_HASH, metadata=None))
    assert entry["metadata"] == {}


def test_hash_changes_when_any_field_changes():
    base = compute_hash(GENESIS_HASH, _entry(1, GENESIS_HASH))
    for field, value in [
        ("action", "payment.refunded"),
        ("resource_id", "different"),
        ("ip", "10.0.0.2"),
        ("metadata", {"amount": 5001}),
        ("created_at", BASE_TIME.replace(second=1)),
    ]:
        assert compute_hash(GENESIS_HASH, _entry(1, GENESIS_HASH, **{field: value})) != base


def test_chain_links_verify_and_detect_tampering():
    chain = []
    prev = GENESIS_HASH
    for seq in range(1, 6):
        entry = _entry(seq, prev)
        digest = compute_hash(prev, entry)
        chain.append({**entry, "hash": digest})
        prev = digest

    # Replaying the chain reproduces every hash.
    prev = GENESIS_HASH
    for row in chain:
        assert compute_hash(prev, row) == row["hash"]
        prev = row["hash"]

    # Tampering with the middle entry breaks verification at that entry.
    tampered = [dict(row) for row in chain]
    tampered[2]["metadata"] = {"amount": 999999}
    prev = GENESIS_HASH
    broken_at = None
    for row in tampered:
        if compute_hash(prev, row) != row["hash"]:
            broken_at = row["seq"]
            break
        prev = row["hash"]
    assert broken_at == 3


def test_prev_hash_breaks_detected():
    first = _entry(1, GENESIS_HASH)
    digest = compute_hash(GENESIS_HASH, first)
    second = _entry(2, digest)
    second["prev_hash"] = "f" * 64
    assert compute_hash(second["prev_hash"], second) != compute_hash(digest, _entry(2, digest))


def test_genesis_is_sixty_four_zeros():
    assert GENESIS_HASH == "0" * 64
    assert len(GENESIS_HASH) == 64


def test_metadata_with_nested_values_serialises():
    entry = _entry(1, GENESIS_HASH, metadata={"nested": {"a": [1, 2, {"b": "c"}]}})
    assert json.loads(canonical_json(entry))["metadata"]["nested"]["a"][2]["b"] == "c"
