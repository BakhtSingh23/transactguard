"""A scan must never report a clean result for a target it could not test."""

from __future__ import annotations

import httpx

from app.scanner.runner import run_checks
from app.scanner.targets import ScanTarget

ALL_CHECKS = 12


def _target(base_url: str = "http://127.0.0.1:9") -> ScanTarget:
    return ScanTarget(id="lab-gateway", label="Lab gateway", base_url=base_url, description="test")


async def test_unreachable_target_fails_the_scan_instead_of_reporting_clean() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_checks(_target(), client=client)

    assert result.status == "failed"
    assert result.findings == []
    assert len(result.errors) == ALL_CHECKS
    assert all("unreachable" in error.message for error in result.errors)
    assert result.zap_status == "skipped_target_unreachable"


async def test_missing_role_token_is_an_error_not_a_silent_pass() -> None:
    """The target answers but rejects every login: checks needing a token must error."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/health", "/lab/reset"):
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(401, json={"error": {"code": "unauthorized"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_checks(_target(), client=client)

    # A bare mock response legitimately trips the config and rate-limit checks;
    # what matters is that no token-dependent check reported a pass.
    reported = {finding.check_id for finding in result.findings}
    assert not reported & {"bola.cross_merchant_payment", "auth.token_validation"}
    errored = {error.check_id for error in result.errors}
    assert "bola.cross_merchant_payment" in errored
    assert "auth.token_validation" in errored
    assert all("login for" in error.message for error in result.errors)
    # Checks that need no token still run and are not blamed for the login failure.
    assert "auth.missing_rate_limit" in result.checks_run
