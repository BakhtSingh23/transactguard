"""Scan and finding routes: the allowlist, one-at-a-time, and triage rules."""

from __future__ import annotations

import uuid

from sqlalchemy import select

from app.models.scan import Evidence, Finding, FindingHistory, Scan
from tests.smoke.conftest import auth, database_session


async def _seed_finding(app, *, status="open") -> uuid.UUID:
    async with database_session(app) as session:
        scan = Scan(target_id="lab-gateway", profile="full", status="completed")
        session.add(scan)
        await session.flush()
        finding = Finding(
            fingerprint="a" * 64,
            target_id="lab-gateway",
            check_id="bola.cross_merchant_payment",
            title="BOLA on payments",
            description="description",
            remediation="scope by merchant",
            severity="critical",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
            owasp_category="API1:2023",
            endpoint="/api/v1/payments/{payment_id}",
            method="GET",
            status=status,
        )
        session.add(finding)
        await session.flush()
        session.add(
            Evidence(
                finding_id=finding.id,
                scan_id=scan.id,
                request="GET /api/v1/payments/x",
                response="200 OK",
                steps=["step one", "step two"],
                expected="404",
                actual="200",
                curl="curl -X GET 'http://lab/api/v1/payments/x'",
            )
        )
        await session.commit()
        return finding.id


async def test_scan_targets_are_a_fixed_list(client, make_platform_user):
    token = await make_platform_user("analyst@targets.test", "analyst")
    response = await client.get("/api/v1/scan-targets", headers=auth(token))
    assert response.status_code == 200
    targets = response.json()
    assert [target["id"] for target in targets] == ["lab-gateway"]
    assert targets[0]["base_url"].startswith("http")


async def test_scan_can_only_target_the_allowlist(client, make_platform_user):
    token = await make_platform_user("analyst@allow.test", "analyst")
    allowed = await client.post("/api/v1/scans", headers=auth(token), json={"target_id": "lab-gateway"})
    assert allowed.status_code == 202
    assert allowed.json()["status"] == "queued"

    blocked = await client.post(
        "/api/v1/scans",
        headers=auth(token),
        json={"target_id": "http://169.254.169.254/latest/meta-data"},
    )
    assert blocked.status_code == 422
    assert blocked.json()["error"]["code"] == "target_not_allowed"


async def test_one_scan_per_target_at_a_time(client, make_platform_user):
    token = await make_platform_user("analyst@once.test", "analyst")
    first = await client.post("/api/v1/scans", headers=auth(token), json={"target_id": "lab-gateway"})
    assert first.status_code == 202
    second = await client.post("/api/v1/scans", headers=auth(token), json={"target_id": "lab-gateway"})
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "scan_already_running"


async def test_cancel_a_queued_scan(client, make_platform_user):
    token = await make_platform_user("analyst@cancel.test", "analyst")
    scan = await client.post("/api/v1/scans", headers=auth(token), json={"target_id": "lab-gateway"})
    scan_id = scan.json()["id"]
    cancelled = await client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth(token))
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    again = await client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth(token))
    assert again.status_code == 409


async def test_auditor_reads_scans_but_cannot_start_them(client, make_platform_user):
    auditor = await make_platform_user("auditor@scans.test", "auditor")
    assert (await client.get("/api/v1/scans", headers=auth(auditor))).status_code == 200
    denied = await client.post(
        "/api/v1/scans", headers=auth(auditor), json={"target_id": "lab-gateway"}
    )
    assert denied.status_code == 403


async def test_findings_list_and_detail(client, app, make_platform_user):
    finding_id = await _seed_finding(app)
    token = await make_platform_user("analyst@findings.test", "analyst")

    listing = await client.get("/api/v1/findings?severity=critical", headers=auth(token))
    assert listing.status_code == 200
    assert listing.json()["data"][0]["id"] == str(finding_id)

    empty = await client.get("/api/v1/findings?severity=low", headers=auth(token))
    assert empty.json()["data"] == []

    detail = await client.get(f"/api/v1/findings/{finding_id}", headers=auth(token))
    assert detail.status_code == 200
    body = detail.json()
    assert body["remediation"] == "scope by merchant"
    assert body["evidence"][0]["steps"] == ["step one", "step two"]
    assert body["history"] == []


async def test_finding_triage_rules(client, app, make_platform_user):
    finding_id = await _seed_finding(app)
    token = await make_platform_user("analyst@triage.test", "analyst")

    started = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "in_progress"}
    )
    assert started.status_code == 200
    assert started.json()["status"] == "in_progress"

    fixed = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "fixed"}
    )
    assert fixed.status_code == 200

    # Only a later scan may verify.
    manual = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "verified"}
    )
    assert manual.status_code == 422
    assert manual.json()["error"]["code"] == "verification_requires_scan"

    # A fixed finding does not jump to accepted_risk: reopen it first.
    jump = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "accepted_risk"}
    )
    assert jump.status_code == 409

    reopened = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "open"}
    )
    assert reopened.status_code == 200

    # accepted_risk needs a written reason.
    no_reason = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "accepted_risk"}
    )
    assert no_reason.status_code == 422
    assert no_reason.json()["error"]["code"] == "reason_required"

    with_reason = await client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=auth(token),
        json={"status": "accepted_risk", "note": "internal only, accepted for the lab"},
    )
    assert with_reason.status_code == 200
    history = with_reason.json()["history"]
    assert [row["to_status"] for row in history] == [
        "in_progress",
        "fixed",
        "open",
        "accepted_risk",
    ]
    assert history[-1]["note"].startswith("internal only")


async def test_invalid_finding_transition_is_409(client, app, make_platform_user):
    finding_id = await _seed_finding(app, status="verified")
    token = await make_platform_user("analyst@transition.test", "analyst")
    response = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(token), json={"status": "fixed"}
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "invalid_status_transition"


async def test_auditor_cannot_change_findings(client, app, make_platform_user):
    finding_id = await _seed_finding(app)
    auditor = await make_platform_user("auditor@triage.test", "auditor")
    response = await client.patch(
        f"/api/v1/findings/{finding_id}", headers=auth(auditor), json={"status": "in_progress"}
    )
    assert response.status_code == 403


async def test_finding_changes_are_audited_and_recorded(client, app, make_platform_user):
    from app.models.audit import AuditLog

    finding_id = await _seed_finding(app)
    token = await make_platform_user("analyst@audit-finding.test", "analyst")
    await client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=auth(token),
        json={"status": "in_progress", "note": "looking into it"},
    )
    async with database_session(app) as session:
        actions = {
            row.action for row in (await session.execute(select(AuditLog))).scalars().all()
        }
        history = (
            await session.execute(
                select(FindingHistory).where(FindingHistory.finding_id == finding_id)
            )
        ).scalars().all()
    assert "finding.status_changed" in actions
    assert len(history) == 1
    assert history[0].note == "looking into it"
