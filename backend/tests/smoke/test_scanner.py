"""The scanner end to end, against a real lab app running in this process.

The lab target is the real application in APP_MODE=lab, reached over ASGI. With
every flaw switched on the scan must find twelve distinct issues, one per check;
with none switched on it must find nothing and still complete every check.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.db import Database, get_database, set_database
from app.core.rate_limit import MemoryRateLimiter, set_rate_limiter
from app.lab_seed import reset_and_seed
from app.main import create_app
from app.models import Base
from app.models.scan import Evidence, Finding, FindingHistory, Scan
from app.scanner.checks import all_checks
from app.scanner.runner import execute_scan
from app.services.audit import AuditSink, set_audit_sink

REPO_ROOT = Path(__file__).resolve().parents[3]

ALL_FLAWS = {
    "FLAW_BOLA": True,
    "FLAW_JWT": True,
    "FLAW_MASS_ASSIGN": True,
    "FLAW_DATA_EXPOSURE": True,
    "FLAW_NO_RATE_LIMIT": True,
    "FLAW_BFLA": True,
    "FLAW_NO_IDEMPOTENCY": True,
    "FLAW_SSRF": True,
    "FLAW_SQLI": True,
    "FLAW_MISCONFIG": True,
    "FLAW_DEBUG_ROUTE": True,
    "FLAW_WEBHOOK_UNSIGNED": True,
}


def _settings(db_url: str, *, mode: str, **extra) -> Settings:
    base = get_settings()
    values = dict(
        APP_MODE=mode,
        DATABASE_URL=db_url,
        JWT_SECRET=base.JWT_SECRET,
        ENCRYPTION_KEY=base.ENCRYPTION_KEY,
        CORS_ORIGINS="http://localhost:5173",
        WEBHOOK_ALLOWED_HOSTS="merchant_mock,localhost",
        SEED_PASSWORD=base.SEED_PASSWORD,
        MOCK_WEBHOOK_SECRET="scanner-test-secret",
        COOKIE_SECURE=False,
        RATE_LIMIT_LOGIN_PER_MINUTE=2,
        RATE_LIMIT_REGISTER_PER_MINUTE=1000,
        RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE=1000,
        RATE_LIMIT_GENERAL_PER_MINUTE=5000,
        LAB_RESET_TOKEN="",
    )
    values.update(extra)
    return Settings(**values)


@pytest.fixture
async def rig(tmp_path):
    """One database, two apps: the scanner's API and the lab target it attacks.

    In a real deployment the lab target is its own container with its own
    database and APP_MODE=lab. Here the two apps share a process, so they share
    the process-wide flaw state and the database: the lab app is the one that
    answers the scanner's requests.
    """
    databases: list[Database] = []
    # Rate limits are read from the process settings, so the lab app in this
    # rig inherits them; pin the login limit to the specification's 5 per minute.
    global_settings = get_settings()
    original_login_limit = global_settings.RATE_LIMIT_LOGIN_PER_MINUTE
    global_settings.RATE_LIMIT_LOGIN_PER_MINUTE = 5

    async def build(**flaws):
        database = Database(f"sqlite+aiosqlite:///{tmp_path / (uuid.uuid4().hex + '.db')}")
        databases.append(database)
        async with database.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        set_database(database)
        set_rate_limiter(MemoryRateLimiter())
        set_audit_sink(AuditSink(database.session_factory))
        scanner_app = create_app(_settings(database.url, mode="test"))

        # Seed the lab accounts first: the lab reset deletes scans and findings,
        # so it must happen before a scan is queued.
        async with database.session_factory() as session:
            await reset_and_seed(session)
            await session.commit()

        lab_app = create_app(_settings(database.url, mode="lab", **flaws))
        lab_client = AsyncClient(
            transport=ASGITransport(app=lab_app), base_url="http://lab_api:8000", timeout=30.0
        )
        return scanner_app, lab_app, lab_client

    yield build

    for database in databases:
        await database.dispose()
    global_settings.RATE_LIMIT_LOGIN_PER_MINUTE = original_login_limit
    set_database(None)
    set_rate_limiter(None)
    set_audit_sink(None)


async def _queue_scan() -> uuid.UUID:
    database = get_database()
    async with database.session_factory() as session:
        scan = Scan(target_id="lab-gateway", profile="full", status="queued")
        session.add(scan)
        await session.commit()
        return scan.id


async def test_every_flaw_is_detected(rig):
    _scanner_app, _lab_app, lab_client = await rig(**ALL_FLAWS)
    scan_id = await _queue_scan()

    result = await execute_scan(get_database().session_factory, scan_id, client=lab_client)
    await lab_client.aclose()

    assert result is not None
    assert result.status == "completed"
    assert result.errors == [], result.errors
    assert len(result.checks_run) == 12
    detected = sorted(finding.check_id for finding in result.findings)
    expected = sorted(check.id for check in all_checks())
    assert detected == expected, f"missing: {set(expected) - set(detected)}"

    database = get_database()
    async with database.session_factory() as session:
        findings = (await session.execute(select(Finding))).scalars().all()
        evidence = (await session.execute(select(Evidence))).scalars().all()
        scan = await session.get(Scan, scan_id)
    assert len(findings) == 12
    assert all(finding.status == "open" for finding in findings)
    assert len(evidence) == 12
    assert all(row.steps for row in evidence)
    assert all(row.curl for row in evidence)
    # Authenticated probes carry a token placeholder, never a real token.
    assert sum("<" in row.curl for row in evidence) >= 6
    assert scan.status == "completed"
    assert scan.summary["findings"] == 12
    assert scan.summary["checks_errored"] == 0
    assert set(scan.summary["by_severity"]) <= {"critical", "high", "medium", "low", "informational"}


async def test_clean_lab_produces_zero_findings(rig):
    _scanner_app, _lab_app, lab_client = await rig()
    scan_id = await _queue_scan()

    result = await execute_scan(get_database().session_factory, scan_id, client=lab_client)
    await lab_client.aclose()

    assert result is not None
    assert result.errors == [], result.errors
    assert len(result.checks_run) == 12
    assert result.findings == []

    async with get_database().session_factory() as session:
        assert (await session.execute(select(Finding))).scalars().all() == []


async def test_a_fixed_finding_is_verified_by_a_later_clean_scan(rig):
    _scanner_app, _lab_app, lab_client = await rig(**ALL_FLAWS)
    first_scan = await _queue_scan()
    first = await execute_scan(get_database().session_factory, first_scan, client=lab_client)
    assert first is not None and len(first.findings) == 12
    await lab_client.aclose()

    database = get_database()
    async with database.session_factory() as session:
        finding = (
            await session.execute(select(Finding).where(Finding.check_id == "config.debug_route"))
        ).scalar_one()
        finding.status = "fixed"
        session.add(
            FindingHistory(
                finding_id=finding.id, from_status="open", to_status="fixed", note="route removed"
            )
        )
        await session.commit()
        fixed_id = finding.id

    # Same lab data, same database, flaws switched off: a new scan.
    from app.core.config import get_settings as _get_settings

    clean_lab_app = create_app(_settings(get_database().url, mode="lab"))
    clean_client = AsyncClient(
        transport=ASGITransport(app=clean_lab_app), base_url="http://lab_api:8000", timeout=30.0
    )
    second_scan = await _queue_scan()
    second = await execute_scan(get_database().session_factory, second_scan, client=clean_client)
    await clean_client.aclose()

    assert second is not None and second.findings == []
    async with get_database().session_factory() as session:
        finding = await session.get(Finding, fixed_id)
        assert finding.status == "verified"
        history = (
            await session.execute(
                select(FindingHistory).where(FindingHistory.finding_id == fixed_id)
            )
        ).scalars().all()
    assert any(row.to_status == "verified" for row in history)


async def test_a_crashing_check_is_recorded_as_an_error_not_a_pass(rig, monkeypatch):
    _scanner_app, _lab_app, lab_client = await rig(**ALL_FLAWS)

    import app.scanner.checks as checks_module

    original = checks_module.all_checks

    class Exploding:
        id = "test.exploding"
        title = "Explodes"
        owasp_category = "API8:2023"
        severity = "low"
        cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        description = "test"
        remediation = "test"

        async def run(self, context):
            raise RuntimeError("boom")

    def with_exploding():
        return [Exploding()] + original()

    monkeypatch.setattr("app.scanner.runner.all_checks", with_exploding)

    scan_id = await _queue_scan()
    result = await execute_scan(get_database().session_factory, scan_id, client=lab_client)
    await lab_client.aclose()

    assert result is not None
    assert [error.check_id for error in result.errors] == ["test.exploding"]
    assert "boom" in result.errors[0].message
    assert len(result.findings) == 12  # the other checks still ran
    assert "test.exploding" not in result.checks_run

    async with get_database().session_factory() as session:
        scan = await session.get(Scan, scan_id)
    assert scan.summary["checks_errored"] == 1


class _StubZap:
    """A ZAP client that answers without a ZAP."""

    alerts_payload: list = []
    should_fail = False

    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url

    async def run_plan(self, plan: str) -> str:
        if self.should_fail:
            from app.scanner.zap_client import ZapError

            raise ZapError("ZAP unreachable: ConnectError")
        assert "Bearer " in plan
        return "plan-1"

    async def wait_for_plan(self, plan_id: str) -> dict:
        return {"finished": "true"}

    async def alerts(self):
        return list(self.alerts_payload)


async def test_zap_alerts_are_merged_into_the_scan(rig, monkeypatch):
    from app.scanner.zap_client import ZapAlert

    _scanner_app, _lab_app, lab_client = await rig()
    settings = get_settings()
    original_key = settings.ZAP_API_KEY
    original_plan = settings.ZAP_PLAN_PATH
    settings.ZAP_API_KEY = "stub-key"
    settings.ZAP_PLAN_PATH = str(REPO_ROOT / "zap" / "automation-plan.yaml")
    _StubZap.alerts_payload = [
        ZapAlert(
            plugin_id="10038",
            name="Content Security Policy (CSP) Header Not Set",
            risk="Medium",
            confidence="High",
            url="http://lab_api:8000/api/v1/payments",
            method="GET",
            parameter="",
            evidence="",
            description="CSP header is missing.",
            solution="Set a Content-Security-Policy header.",
            reference="",
            cwe_id="693",
            tags={},
        )
    ]
    _StubZap.should_fail = False
    monkeypatch.setattr("app.scanner.runner.ZapClient", _StubZap)

    try:
        scan_id = await _queue_scan()
        result = await execute_scan(get_database().session_factory, scan_id, client=lab_client)
    finally:
        settings.ZAP_API_KEY = original_key
        settings.ZAP_PLAN_PATH = original_plan
        await lab_client.aclose()

    assert result is not None
    assert result.zap_status == "ok:1"
    assert [finding.check_id for finding in result.findings] == ["zap.10038"]
    assert result.findings[0].owasp_category == "API8:2023"
    async with get_database().session_factory() as session:
        stored = (await session.execute(select(Finding))).scalars().all()
    assert len(stored) == 1
    assert stored[0].check_id == "zap.10038"


async def test_zap_failure_is_recorded_and_does_not_hide_custom_findings(rig, monkeypatch):
    _scanner_app, _lab_app, lab_client = await rig(**ALL_FLAWS)
    settings = get_settings()
    original_key = settings.ZAP_API_KEY
    original_plan = settings.ZAP_PLAN_PATH
    settings.ZAP_API_KEY = "stub-key"
    settings.ZAP_PLAN_PATH = str(REPO_ROOT / "zap" / "automation-plan.yaml")
    _StubZap.should_fail = True
    monkeypatch.setattr("app.scanner.runner.ZapClient", _StubZap)

    try:
        scan_id = await _queue_scan()
        result = await execute_scan(get_database().session_factory, scan_id, client=lab_client)
    finally:
        settings.ZAP_API_KEY = original_key
        settings.ZAP_PLAN_PATH = original_plan
        await lab_client.aclose()

    assert result is not None
    assert result.zap_status.startswith("error:")
    assert [error.check_id for error in result.errors] == ["zap.automation_plan"]
    assert len(result.findings) == 12  # the custom checks are unaffected
