"""AES-256-GCM field encryption with key versioning.

Layout of a stored value: base64( nonce(12) || ciphertext || tag(16) ).
The row ID is the associated data, so a ciphertext cannot be moved to another
row and still decrypt.
"""

from __future__ import annotations

import base64
import os
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12
KEY_BYTES = 32


class DecryptionError(RuntimeError):
    """Raised when a stored value cannot be authenticated."""


@dataclass(frozen=True)
class EncryptedValue:
    ciphertext: str
    key_version: int


class FieldCipher:
    def __init__(self, keyring: dict[int, bytes], current_version: int) -> None:
        if current_version not in keyring:
            raise ValueError("current key version missing from keyring")
        for version, key in keyring.items():
            if len(key) != KEY_BYTES:
                raise ValueError(f"key version {version} is not {KEY_BYTES} bytes")
        self._keyring = dict(keyring)
        self._current_version = current_version
        self._current = AESGCM(keyring[current_version])

    @property
    def current_version(self) -> int:
        return self._current_version

    def encrypt(self, plaintext: str, row_id: uuid.UUID | str) -> EncryptedValue:
        if plaintext is None:
            raise ValueError("plaintext must not be None")
        nonce = os.urandom(NONCE_BYTES)
        aad = str(row_id).encode("utf-8")
        sealed = self._current.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return EncryptedValue(
            ciphertext=base64.b64encode(nonce + sealed).decode("ascii"),
            key_version=self._current_version,
        )

    def decrypt(self, ciphertext: str, row_id: uuid.UUID | str, key_version: int) -> str:
        key = self._keyring.get(key_version)
        if key is None:
            raise DecryptionError(f"no key for version {key_version}")
        try:
            raw = base64.b64decode(ciphertext, validate=True)
        except Exception as exc:  # binascii.Error, ValueError
            raise DecryptionError("stored value is not valid base64") from exc
        if len(raw) <= NONCE_BYTES:
            raise DecryptionError("stored value is truncated")
        nonce, sealed = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
        try:
            return AESGCM(key).decrypt(nonce, sealed, str(row_id).encode("utf-8")).decode("utf-8")
        except InvalidTag as exc:
            raise DecryptionError("authentication failed") from exc

    def needs_rotation(self, key_version: int) -> bool:
        return key_version != self._current_version


def generate_key_b64() -> str:
    """Helper for operators generating a key."""
    return base64.b64encode(os.urandom(KEY_BYTES)).decode("ascii")
