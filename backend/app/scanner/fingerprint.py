"""Finding identity: stable across scans, independent of scan order."""

from __future__ import annotations

import hashlib


def fingerprint(
    check_id: str, method: str | None, path_template: str | None, parameter: str | None
) -> str:
    material = "|".join([check_id, (method or "").upper(), path_template or "", parameter or ""])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
