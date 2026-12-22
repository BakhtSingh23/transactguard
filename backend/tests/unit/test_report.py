"""Report building and the escaping that makes the HTML safe."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from app.scanner.report import (
    build_json_report,
    dumps,
    render_html_report,
    report_filename,
)

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def _scan(**overrides):
    values = dict(
        id=uuid.UUID(int=1),
        target_id="lab-gateway",
        profile="full",
        status="completed",
        started_at=NOW,
        finished_at=NOW,
        created_at=NOW,
        summary={"checks_run": 12, "findings": 1},
        error=None,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def _finding(**overrides):
    values = dict(
        id=uuid.UUID(int=2),
        fingerprint="f" * 64,
        check_id="bola.cross_merchant_payment",
        title="BOLA on payments",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
        owasp_category="API1:2023",
        endpoint="/api/v1/payments/{id}",
        method="GET",
        status="open",
        description="desc",
        remediation="fix it",
        first_seen=NOW,
        last_seen=NOW,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def _evidence(**overrides):
    values = dict(
        scan_id=uuid.UUID(int=1),
        request="GET /api/v1/payments/x",
        response="200 OK",
        steps=["one", "two"],
        expected="404",
        actual="200",
        curl="curl -X GET 'http://lab/api/v1/payments/x'",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_json_report_shape():
    finding = _finding()
    report = build_json_report(
        scan=_scan(),
        findings=[finding],
        evidence_by_finding={str(finding.id): [_evidence()]},
        target_label="Lab gateway",
    )
    assert report["report_version"] == 1
    assert report["scan"]["target_label"] == "Lab gateway"
    assert report["counts"]["critical"] == 1
    assert report["findings"][0]["evidence"][0]["steps"] == ["one", "two"]
    assert json.loads(dumps(report))["findings"][0]["check_id"] == "bola.cross_merchant_payment"


def test_findings_are_ordered_by_severity():
    low = _finding(id=uuid.UUID(int=3), check_id="config.debug_route", severity="low")
    critical = _finding()
    report = build_json_report(
        scan=_scan(), findings=[low, critical], evidence_by_finding={}, target_label="Lab"
    )
    assert [item["severity"] for item in report["findings"]] == ["critical", "low"]


def test_html_escapes_untrusted_scan_output():
    hostile = _finding(
        title="<script>alert('xss')</script>",
        description="<img src=x onerror=alert(1)>",
        remediation="<b>bold</b>",
    )
    report = build_json_report(
        scan=_scan(),
        findings=[hostile],
        evidence_by_finding={str(hostile.id): [_evidence(request="<svg onload=alert(1)>")]},
        target_label="<em>lab</em>",
    )
    page = render_html_report(report)
    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page
    assert "<img src=x" not in page
    assert "&lt;svg onload" in page
    assert "&lt;em&gt;lab&lt;/em&gt;" in page


def test_html_with_no_findings_says_so():
    report = build_json_report(
        scan=_scan(), findings=[], evidence_by_finding={}, target_label="Lab"
    )
    page = render_html_report(report)
    assert "No findings" in page
    assert "Every check ran and reported nothing." in page


def test_html_includes_evidence_and_fix_advice():
    finding = _finding()
    report = build_json_report(
        scan=_scan(),
        findings=[finding],
        evidence_by_finding={str(finding.id): [_evidence()]},
        target_label="Lab",
    )
    page = render_html_report(report)
    assert "Reproduce" in page
    assert "curl -X GET" in page
    assert "fix it" in page
    assert "API1:2023" in page
    assert "critical" in page


def test_filenames():
    assert report_filename("abc", "json") == "transactguard-scan-abc.json"
    assert report_filename("abc", "html") == "transactguard-scan-abc.html"
