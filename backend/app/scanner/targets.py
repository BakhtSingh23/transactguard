"""The fixed, server-side list of scan targets.

A scan takes a target ID from this list. There is no way to pass a URL, which is
what stops the scanner being pointed at anything else.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanTarget:
    id: str
    label: str
    base_url: str
    description: str
    lab: bool = True


def _targets() -> dict[str, ScanTarget]:
    lab_url = os.environ.get("LAB_API_URL", "http://lab_api:8000")
    return {
        "lab-gateway": ScanTarget(
            id="lab-gateway",
            label="TransactGuard lab gateway",
            base_url=lab_url.rstrip("/"),
            description=(
                "The deliberately vulnerable copy of the gateway: its own database, "
                "two seeded merchants, twelve switchable flaws."
            ),
        )
    }


def list_targets() -> list[ScanTarget]:
    return list(_targets().values())


def get_target(target_id: str) -> ScanTarget | None:
    return _targets().get(target_id)


def is_allowed(target_id: str) -> bool:
    return target_id in _targets()
