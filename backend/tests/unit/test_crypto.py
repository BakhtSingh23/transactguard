from __future__ import annotations

import base64
import os
import uuid

import pytest

from app.core.crypto import DecryptionError, FieldCipher, generate_key_b64


def _cipher(version: int = 1, extra: dict[int, bytes] | None = None) -> FieldCipher:
    keyring = {version: os.urandom(32)}
    if extra:
        keyring.update(extra)
    return FieldCipher(keyring, version)


def test_round_trip():
    cipher = _cipher()
    row_id = uuid.uuid4()
    encrypted = cipher.encrypt("Bakht Singh", row_id)
    assert cipher.decrypt(encrypted.ciphertext, row_id, encrypted.key_version) == "Bakht Singh"


def test_ciphertext_is_not_plaintext():
    cipher = _cipher()
    row_id = uuid.uuid4()
    encrypted = cipher.encrypt("Bakht Singh", row_id)
    assert "Bakht" not in base64.b64decode(encrypted.ciphertext).decode("latin-1")


def test_nonce_is_fresh_each_time():
    cipher = _cipher()
    row_id = uuid.uuid4()
    first = cipher.encrypt("same value", row_id)
    second = cipher.encrypt("same value", row_id)
    assert first.ciphertext != second.ciphertext


def test_ciphertext_cannot_move_between_rows():
    cipher = _cipher()
    original = uuid.uuid4()
    other = uuid.uuid4()
    encrypted = cipher.encrypt("holder", original)
    with pytest.raises(DecryptionError):
        cipher.decrypt(encrypted.ciphertext, other, encrypted.key_version)


def test_tampered_ciphertext_fails_authentication():
    cipher = _cipher()
    row_id = uuid.uuid4()
    encrypted = cipher.encrypt("holder", row_id)
    raw = bytearray(base64.b64decode(encrypted.ciphertext))
    raw[-1] ^= 0x01
    tampered = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(DecryptionError):
        cipher.decrypt(tampered, row_id, encrypted.key_version)


def test_unknown_key_version_fails_cleanly():
    cipher = _cipher()
    row_id = uuid.uuid4()
    encrypted = cipher.encrypt("holder", row_id)
    with pytest.raises(DecryptionError):
        cipher.decrypt(encrypted.ciphertext, row_id, 99)


def test_key_rotation_reads_old_versions():
    old_key = os.urandom(32)
    new_key = os.urandom(32)
    old_cipher = FieldCipher({1: old_key}, 1)
    row_id = uuid.uuid4()
    encrypted = old_cipher.encrypt("holder", row_id)

    rotated = FieldCipher({1: old_key, 2: new_key}, 2)
    assert rotated.decrypt(encrypted.ciphertext, row_id, encrypted.key_version) == "holder"
    assert rotated.needs_rotation(encrypted.key_version) is True
    new_value = rotated.encrypt("holder", row_id)
    assert new_value.key_version == 2


def test_generate_key_helper_is_32_bytes():
    assert len(base64.b64decode(generate_key_b64())) == 32
