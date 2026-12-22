"""Scan orchestration: seed reset, role logins, checks, de-duplication, storage."""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.models.base import utcnow
from app.models.scan import Evidence, Finding, FindingHistory, Scan
from app.scanner.checks import all_checks
from app.scanner.context import CheckOutcome, RateGovernor, ScanContext
from app.scanner.merge import alert_to_outcome, merge_outcomes
from app.scanner.severity import sort_findings
from app.scanner.zap_client import ZapClient, ZapError, render_plan
from app.scanner.targets import ScanTarget, get_target

logger = logging.getLogger("transactguard.scanner")

SCAN_TIMEOUT_SECONDS = 15 * 60
CHECK_TIMEOUT_SECONDS = 120
LAB_RESET_PATH = "/lab/reset"


@dataclass
class CheckError:
    check_id: str
    message: str


@dataclass
class ScanResult:
    scan_id: uuid.UUID
    target_id: str
    status: str
    findings: list[CheckOutcome] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)
    requests_made: int = 0
    duration_seconds: float = 0.0
    zap_status: str = "not_run"

    def summary(self) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        return {
            "checks_run": len(self.checks_run),
            "checks_errored": len(self.errors),
            "findings": len(self.findings),
            "by_severity": by_severity,
            "errors": [{"check_id": e.check_id, "message": e.message} for e in self.errors],
            "requests": self.requests_made,
            "duration_seconds": round(self.duration_seconds, 2),
            "zap": self.zap_status,
        }


from app.scanner.fingerprint import fingerprint  # noqa: E402  (re-exported)


async def _reset_lab_seed(client: httpx.AsyncClient, base_url: str) -> str:
    """Ask the lab target to reset its own data. Failure is reported, not fatal."""
    token = get_settings().LAB_RESET_TOKEN
    if not token:
        return "skipped"
    try:
        response = await client.post(
            f"{base_url}{LAB_RESET_PATH}", headers={"X-Lab-Token": token}, timeout=60.0
        )
    except httpx.HTTPError as exc:
        return f"error: {type(exc).__name__}"
    return "ok" if response.status_code == 200 else f"error: {response.status_code}"


async def _target_reachable(client: httpx.AsyncClient, base_url: str) -> tuple[bool, str]:
    """A target that is not answering must never be reported as a clean scan."""
    try:
        response = await client.get(f"{base_url}/health", timeout=10.0)
    except httpx.HTTPError as exc:
        return False, f"{type(exc).__name__}: {exc}"[:200]
    if response.status_code >= 500:
        return False, f"health check returned {response.status_code}"
    return True, "ok"


def _credentials() -> dict[str, tuple[str, str]]:
    settings = get_settings()
    password = settings.SEED_PASSWORD
    return {
        "merchant_a": ("owner-a@lab.test", password),
        "merchant_b": ("owner-b@lab.test", password),
        "merchant_staff": ("staff-a@lab.test", password),
        "admin": ("admin@lab.test", password),
    }


async def run_checks(
    target: ScanTarget,
    *,
    client: httpx.AsyncClient,
    governor: RateGovernor | None = None,
) -> ScanResult:
    """Run every custom check against the target and return what was found."""
    started = utcnow()
    result = ScanResult(scan_id=uuid.uuid4(), target_id=target.id, status="running")
    context = ScanContext(
        target_id=target.id, base_url=target.base_url, client=client, governor=governor
    )

    reset_state = await _reset_lab_seed(client, target.base_url)
    if reset_state not in ("ok", "skipped"):
        logger.warning("lab seed reset %s", reset_state)

    checks = all_checks()

    reachable, detail = await _target_reachable(client, target.base_url)
    if not reachable:
        logger.error("scan target %s unreachable: %s", target.base_url, detail)
        result.status = "failed"
        result.errors = [
            CheckError(check.id, f"target unreachable: {detail}"[:300]) for check in checks
        ]
        result.zap_status = "skipped_target_unreachable"
        result.requests_made = context.governor.count
        result.duration_seconds = (utcnow() - started).total_seconds()
        return result

    failed_logins: dict[str, str] = {}
    for role, (email, password) in _credentials().items():
        try:
            token = await context.login(role, email, password)
        except httpx.HTTPError as exc:
            failed_logins[role] = f"login for {role} failed: {type(exc).__name__}"
            logger.warning("login for %s failed: %s", role, type(exc).__name__)
            continue
        if token is None:
            failed_logins[role] = f"login for {role} was rejected by the target"
            logger.warning("login for %s was rejected", role)

    for check in checks:
        missing = [role for role in getattr(check, "requires", ()) if role not in context.tokens]
        if missing:
            message = failed_logins.get(missing[0], f"no token for {missing[0]}")
            result.errors.append(CheckError(check.id, message[:300]))
            logger.warning("check %s not run: %s", check.id, message)
            continue
        try:
            outcomes = await asyncio.wait_for(check.run(context), timeout=CHECK_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            result.errors.append(CheckError(check.id, "timeout"))
            logger.warning("check %s timed out", check.id)
            continue
        except Exception as exc:  # a crashing check is an error, never a pass
            result.errors.append(CheckError(check.id, f"{type(exc).__name__}: {exc}"[:300]))
            logger.exception("check %s crashed", check.id)
            continue
        result.checks_run.append(check.id)
        result.findings.extend(outcomes or [])

    # ZAP runs after the custom checks. A ZAP problem is recorded, never hidden.
    settings = get_settings()
    if not settings.ZAP_API_KEY:
        result.zap_status = "not_configured"
    elif not context.tokens.get("merchant_a"):
        result.zap_status = "skipped_no_token"
    else:
        try:
            zap_client = ZapClient(settings.ZAP_URL, settings.ZAP_API_KEY)
            plan = render_plan(settings.ZAP_PLAN_PATH, context.tokens["merchant_a"])
            plan_id = await zap_client.run_plan(plan)
            await zap_client.wait_for_plan(plan_id)
            alerts = await zap_client.alerts()
            result.findings.extend(alert_to_outcome(alert, target.base_url) for alert in alerts)
            result.zap_status = f"ok:{len(alerts)}"
        except (ZapError, OSError) as exc:
            result.zap_status = f"error: {exc}"[:200]
            result.errors.append(CheckError("zap.automation_plan", str(exc)[:300]))
            logger.warning("ZAP step failed: %s", exc)

    # De-duplicate by fingerprint; keep the first occurrence.
    seen: set[str] = set()
    unique: list[CheckOutcome] = []
    for finding in result.findings:
        key = fingerprint(finding.check_id, finding.method, finding.endpoint, finding.parameter)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    result.findings = sort_findings(unique)
    result.requests_made = context.governor.count
    result.duration_seconds = (utcnow() - started).total_seconds()
    result.status = "completed" if result.checks_run else "failed"
    return result


async def persist_scan(
    session: AsyncSession,
    *,
    scan: Scan,
    result: ScanResult,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Store findings and evidence, apply the lifecycle rules, update the scan row."""
    moment = now or utcnow()
    completed_checks = set(result.checks_run)
    detected: set[str] = set()
    counts = {"new": 0, "reopened": 0, "still_open": 0}

    for outcome in result.findings:
        key = fingerprint(outcome.check_id, outcome.method, outcome.endpoint, outcome.parameter)
        detected.add(key)
        finding = (
            await session.execute(
                select(Finding).where(
                    Finding.target_id == result.target_id, Finding.fingerprint == key
                )
            )
        ).scalar_one_or_none()

        if finding is None:
            finding = Finding(
                fingerprint=key,
                target_id=result.target_id,
                check_id=outcome.check_id,
                title=outcome.title,
                description=outcome.description,
                remediation=outcome.remediation,
                severity=outcome.severity,
                cvss_vector=outcome.cvss_vector,
                owasp_category=outcome.owasp_category,
                endpoint=outcome.endpoint,
                method=outcome.method,
                status="open",
                first_seen=moment,
                last_seen=moment,
                last_scan_id=scan.id,
            )
            session.add(finding)
            await session.flush()
            session.add(
                FindingHistory(
                    finding_id=finding.id,
                    from_status=None,
                    to_status="open",
                    actor_id=scan.requested_by,
                    note=f"detected by scan {scan.id}",
                )
            )
            counts["new"] += 1
        else:
            finding.last_seen = moment
            finding.last_scan_id = scan.id
            if finding.status in ("fixed", "verified"):
                # Seen again: reopen. A check error never does this.
                previous = finding.status
                finding.status = "open"
                session.add(
                    FindingHistory(
                        finding_id=finding.id,
                        from_status=previous,
                        to_status="open",
                        actor_id=scan.requested_by,
                        note=f"seen again by scan {scan.id}",
                    )
                )
                counts["reopened"] += 1
            else:
                counts["still_open"] += 1
            await session.flush()

        # Evidence is per (finding, scan): replace on re-run.
        await session.execute(
            delete(Evidence).where(Evidence.finding_id == finding.id, Evidence.scan_id == scan.id)
        )
        session.add(
            Evidence(
                finding_id=finding.id,
                scan_id=scan.id,
                request=outcome.request,
                response=outcome.response,
                steps=outcome.steps or [],
                expected=outcome.expected,
                actual=outcome.actual,
                curl=outcome.curl,
            )
        )

    # Only a later scan, and only a check that completed, moves fixed to verified.
    verified = 0
    candidates = (
        await session.execute(
            select(Finding).where(Finding.target_id == result.target_id, Finding.status == "fixed")
        )
    ).scalars().all()
    for finding in candidates:
        if finding.check_id not in completed_checks:
            continue
        key = fingerprint(finding.check_id, finding.method, finding.endpoint, None)
        if any(
            fingerprint(item.check_id, item.method, item.endpoint, item.parameter) == key
            for item in result.findings
        ):
            continue
        finding.status = "verified"
        session.add(
            FindingHistory(
                finding_id=finding.id,
                from_status="fixed",
                to_status="verified",
                actor_id=scan.requested_by,
                note=f"check {finding.check_id} completed without the finding in scan {scan.id}",
            )
        )
        verified += 1

    summary = result.summary()
    summary.update(counts)
    summary["verified"] = verified
    # Never claim a completed scan when the target never answered.
    scan.status = result.status
    scan.finished_at = moment
    scan.summary = summary
    await session.flush()
    return summary


async def execute_scan(
    session_factory: async_sessionmaker[AsyncSession],
    scan_id: uuid.UUID,
    *,
    client: httpx.AsyncClient | None = None,
) -> ScanResult | None:
    """Run a queued scan end to end. Returns None if it is not runnable."""
    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None or scan.status not in ("queued", "running"):
            return None
        target = get_target(scan.target_id)
        if target is None:
            scan.status = "failed"
            scan.error = "target_not_allowlisted"
            scan.finished_at = utcnow()
            await session.commit()
            return None
        scan.status = "running"
        scan.started_at = utcnow()
        await session.commit()

    owned = client is None
    http_client = client or httpx.AsyncClient(
        timeout=15.0, follow_redirects=False
    )
    try:
        result = await asyncio.wait_for(
            run_checks(target, client=http_client), timeout=SCAN_TIMEOUT_SECONDS
        )
    except asyncio.TimeoutError:
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.error = "scan_timeout"
                scan.finished_at = utcnow()
                await session.commit()
        return None
    except Exception as exc:
        logger.exception("scan %s failed", scan_id)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.error = f"{type(exc).__name__}: {exc}"[:500]
                scan.finished_at = utcnow()
                await session.commit()
        return None
    finally:
        if owned:
            await http_client.aclose()

    result.scan_id = scan_id
    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return result
        if scan.status == "cancelled":
            # A cancel that landed while the checks ran wins.
            return result
        await persist_scan(session, scan=scan, result=result)
        await session.commit()
    return result
