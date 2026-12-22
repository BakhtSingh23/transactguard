"""Process-wide field cipher built from configuration."""

from __future__ import annotations

from functools import lru_cache

from app.core.config import get_settings
from app.core.crypto import FieldCipher


@lru_cache(maxsize=1)
def get_cipher() -> FieldCipher:
    settings = get_settings()
    return FieldCipher(settings.encryption_keyring(), settings.ENCRYPTION_KEY_VERSION)


def reset_cipher_cache() -> None:
    get_cipher.cache_clear()
