"""Mapping ZAP alerts onto the same shape as the custom checks."""

from __future__ import annotations

import pytest

from app.scanner.context import CheckOutcome
from app.scanner.merge import (
    alert_to_outcome,
    cvss_for,
    map_risk,
    merge_outcomes,
    owasp_category,
    path_template,
)
from app.scanner.zap_client import ZapAlert

BASE = "http://lab_api:8000"


def _alert(**overrides) -> ZapAlert:
    values = dict(
        plugin_id="40018",
        name="SQL Injection",
        risk="High",
        confidence="Medium",
        url=f"{BASE}/api/v1/payments/search?q=1",
        method="GET",
        parameter="q",
        evidence="SQL error",
        description="SQL injection may be possible.",
        solution="Use parameterised queries.",
        reference="https://owasp.org/www-community/attacks/SQL_Injection",
        cwe_id="89",
        tags={"OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/"},
    )
    values.update(overrides)
    return ZapAlert(**values)


@pytest.mark.parametrize(
    "risk,expected",
    [
        ("High", "high"),
        ("Medium", "medium"),
        ("Low", "low"),
        ("Informational", "informational"),
        ("High (Medium)", "high"),
        ("", "informational"),
        ("Unknown", "informational"),
    ],
)
def test_risk_mapping(risk, expected):
    assert map_risk(risk) == expected


@pytest.mark.parametrize(
    "name,description,cwe,expected",
    [
        ("SQL Injection", "sql", "89", "API8:2023"),
        ("Broken Access Control", "idor", "", "API1:2023"),
        ("Authentication Bypass", "session token", "", "API2:2023"),
        ("Information Disclosure", "leak", "", "API3:2023"),
        ("Anti-automation", "brute force", "", "API4:2023"),
        ("Server Side Request Forgery", "ssrf", "918", "API7:2023"),
        ("Missing Anti-clickjacking Header", "header", "", "API8:2023"),
        ("Directory Browsing", "listing", "", "API9:2023"),
        ("Something Entirely New", "no keywords here", "", "API8:2023"),
    ],
)
def test_owasp_mapping(name, description, cwe, expected):
    alert = _alert(name=name, description=description, cwe_id=cwe, tags={})
    assert owasp_category(alert) == expected


def test_path_template_normalises_ids():
    assert path_template(f"{BASE}/api/v1/payments/8b1c2d3e-4f5a-4b6c-8d9e-0f1a2b3c4d5e", BASE) == "/api/v1/payments/{id}"
    assert path_template(f"{BASE}/api/v1/payments/42/capture", BASE) == "/api/v1/payments/{id}/capture"
    assert path_template(f"{BASE}/api/v1/payments/search?q=1", BASE) == "/api/v1/payments/search"
    assert path_template(f"{BASE}/health", BASE) == "/health"


def test_alert_becomes_a_finding_with_evidence():
    outcome = alert_to_outcome(_alert(), BASE)
    assert outcome.check_id == "zap.40018"
    assert outcome.severity == "high"
    assert outcome.owasp_category == "API8:2023"
    assert outcome.endpoint == "/api/v1/payments/search"
    assert outcome.method == "GET"
    assert outcome.parameter == "q"
    assert outcome.curl.startswith("curl -X GET")
    assert outcome.steps
    assert outcome.cvss_vector.startswith("CVSS:3.1/")


def test_every_severity_has_a_vector():
    for severity in ("critical", "high", "medium", "low", "informational", "nonsense"):
        assert cvss_for(severity).startswith("CVSS:3.1/")


def test_merge_keeps_custom_and_adds_new_zap_findings():
    custom = [
        CheckOutcome(
            check_id="search.sql_injection",
            title="SQL injection in payment search",
            owasp_category="API8:2023",
            severity="critical",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
            description="d",
            remediation="r",
            endpoint="/api/v1/payments/search",
            method="GET",
        )
    ]
    zap = [
        alert_to_outcome(_alert(), BASE),
        alert_to_outcome(_alert(plugin_id="10038", name="Content Security Policy", risk="Medium", url=f"{BASE}/health"), BASE),
    ]
    merged = merge_outcomes(custom, zap)
    ids = [item.check_id for item in merged]
    assert "search.sql_injection" in ids
    assert "zap.10038" in ids
    assert len(ids) == 3


def test_merge_deduplicates_identical_fingerprints():
    same = alert_to_outcome(_alert(), BASE)
    merged = merge_outcomes([same], [same])
    assert len(merged) == 1
