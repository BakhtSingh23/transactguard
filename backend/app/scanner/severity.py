"""Severity levels and the mapping from ZAP's own scale."""

from __future__ import annotations

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")

# ZAP risk levels map onto the same scale the custom checks use.
ZAP_SEVERITY_MAP = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}


def normalise_severity(value: str | None) -> str:
    if not value:
        return "informational"
    lowered = value.strip().lower()
    if lowered in SEVERITY_ORDER:
        return lowered
    return ZAP_SEVERITY_MAP.get(lowered, "informational")


def severity_rank(value: str) -> int:
    try:
        return SEVERITY_ORDER.index(normalise_severity(value))
    except ValueError:  # pragma: no cover - normalise guarantees membership
        return len(SEVERITY_ORDER)


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda item: (severity_rank(item.severity), item.check_id))
