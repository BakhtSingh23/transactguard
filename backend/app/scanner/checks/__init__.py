"""The custom checks. One class per check, all registered below."""

from __future__ import annotations

from app.scanner.checks.auth import (
    BrokenAuthCheck,
    FunctionLevelAccessCheck,
    MassAssignmentCheck,
    MissingRateLimitCheck,
)
from app.scanner.checks.config import (
    DebugRouteCheck,
    MisconfigurationCheck,
    UnsignedWebhookCheck,
)
from app.scanner.checks.payments import (
    BolaCheck,
    ExcessiveDataExposureCheck,
    RefundReplayCheck,
    SqlInjectionCheck,
    SsrfCheck,
)


def all_checks() -> list:
    return [
        BolaCheck(),
        BrokenAuthCheck(),
        MassAssignmentCheck(),
        ExcessiveDataExposureCheck(),
        MissingRateLimitCheck(),
        FunctionLevelAccessCheck(),
        RefundReplayCheck(),
        SsrfCheck(),
        SqlInjectionCheck(),
        MisconfigurationCheck(),
        DebugRouteCheck(),
        UnsignedWebhookCheck(),
    ]


__all__ = ["all_checks"]
