"""The report export endpoint."""

from __future__ import annotations

import uuid

from app.models.scan import Evidence, Finding, Scan
from tests.smoke.conftest import auth, database_session


async def _seed(app, *, title="BOLA on payments", status="completed"):
    async with database_session(app) as session:
        scan = Scan(target_id="lab-gateway", profile="full", status=status)
        session.add(scan)
        await session.flush()
        finding = Finding(
            fingerprint="b" * 64,
            target_id="lab-gateway",
            check_id="bola.cross_merchant_payment",
            title=title,
            description="Another merchant's payment was readable.",
            remediation="Scope every query by merchant id.",
            severity="critical",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
            owasp_category="API1:2023",
            endpoint="/api/v1/payments/{payment_id}",
            method="GET",
            status="open",
            last_scan_id=scan.id,
        )
        session.add(finding)
        await session.flush()
        session.add(
            Evidence(
                finding_id=finding.id,
                scan_id=scan.id,
                request="GET /api/v1/payments/abc",
                response="200 OK",
                steps=["sign in as A", "read as B"],
                expected="404",
                actual="200",
                curl="curl -X GET 'http://lab/api/v1/payments/abc'",
            )
        )
        await session.commit()
        return scan.id


async def test_json_report(client, app, make_platform_user):
    scan_id = await _seed(app)
    token = await make_platform_user("analyst@report.test", "analyst")
    response = await client.get(
        f"/api/v1/scans/{scan_id}/report?format=json", headers=auth(token)
    )
    assert response.status_code == 200
    assert "attachment" in response.headers["content-disposition"]
    body = response.json()
    assert body["scan"]["id"] == str(scan_id)
    assert body["scan"]["target_label"] == "TransactGuard lab gateway"
    assert body["counts"]["critical"] == 1
    assert body["findings"][0]["evidence"][0]["steps"] == ["sign in as A", "read as B"]


async def test_html_report_escapes_output(client, app, make_platform_user):
    scan_id = await _seed(app, title="<script>alert(1)</script>")
    token = await make_platform_user("analyst@reporthtml.test", "analyst")
    response = await client.get(
        f"/api/v1/scans/{scan_id}/report?format=html", headers=auth(token)
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text
    assert "Reproduce" in response.text


async def test_report_is_404_for_an_unknown_scan(client, make_platform_user):
    token = await make_platform_user("analyst@missing.test", "analyst")
    response = await client.get(
        f"/api/v1/scans/{uuid.uuid4()}/report", headers=auth(token)
    )
    assert response.status_code == 404


async def test_report_requires_the_report_permission(client, app):
    scan_id = await _seed(app)
    owner = await client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Report Co",
            "email": "owner@reportperm.test",
            "password": "correct-horse-battery",
        },
    )
    response = await client.get(
        f"/api/v1/scans/{scan_id}/report", headers=auth(owner.json()["access_token"])
    )
    assert response.status_code == 403


async def test_report_format_is_validated(client, app, make_platform_user):
    scan_id = await _seed(app)
    token = await make_platform_user("analyst@format.test", "analyst")
    response = await client.get(
        f"/api/v1/scans/{scan_id}/report?format=pdf", headers=auth(token)
    )
    assert response.status_code == 422
