"""Normalise ZAP alerts into the same shape as the custom checks, then merge.

ZAP speaks the web Top 10. Each alert is mapped onto the closest OWASP API
Security Top 10 (2023) category using its name, tags and CWE, and the mapping is
recorded with the finding so the dashboard can show where it came from.
"""

from __future__ import annotations

import re

from app.scanner.context import CheckOutcome
from app.scanner.fingerprint import fingerprint
from app.scanner.severity import normalise_severity
from app.scanner.zap_client import ZapAlert

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NUMBER_RE = re.compile(r"/\d+(?=/|$)")

# (substrings to look for in name/description/tags, API Top 10 category)
OWASP_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("sql injection", "sqli", "cwe-89", "command injection", "injection"), "API8:2023"),
    (("idor", "insecure direct object", "access control", "authorization", "authorisation"), "API1:2023"),
    (("authentication", "session", "jwt", "bearer"), "API2:2023"),
    (("excessive data", "information disclosure", "information leak", "sensitive information"), "API3:2023"),
    (("rate limit", "brute force", "anti-automation"), "API4:2023"),
    (("missing function level", "privilege escalation"), "API5:2023"),
    (("mass assignment",), "API6:2023"),
    (("server side request forgery", "ssrf", "cwe-918"), "API7:2023"),
    (("cross site scripting", "xss", "header", "cors", "misconfiguration", "content security policy"), "API8:2023"),
    (("debug", "undocumented", "directory browsing"), "API9:2023"),
    (("webhook", "signature"), "API10:2023"),
)
DEFAULT_CATEGORY = "API8:2023"


def map_risk(risk: str) -> str:
    """ZAP writes risk as 'High', 'Medium', 'Low', 'Informational' or 'High (Medium)'."""
    head = (risk or "").split("(")[0].strip().lower()
    return normalise_severity(head)


def owasp_category(alert: ZapAlert) -> str:
    haystack = " ".join(
        [
            alert.name.lower(),
            alert.description.lower(),
            alert.cwe_id.lower(),
            " ".join(f"{key} {value}" for key, value in alert.tags.items()).lower(),
        ]
    )
    for needles, category in OWASP_RULES:
        if any(needle in haystack for needle in needles):
            return category
    return DEFAULT_CATEGORY


def path_template(url: str, base_url: str) -> str:
    path = url.split(base_url.rstrip("/"), 1)[-1] if base_url else url
    path = path.split("?", 1)[0]
    path = UUID_RE.sub("{id}", path)
    path = NUMBER_RE.sub("/{id}", path)
    return path or "/"


def alert_to_outcome(alert: ZapAlert, base_url: str) -> CheckOutcome:
    template = path_template(alert.url, base_url)
    severity = map_risk(alert.risk)
    return CheckOutcome(
        check_id=f"zap.{alert.plugin_id or 'alert'}",
        title=alert.name[:300],
        owasp_category=owasp_category(alert),
        severity=severity,
        cvss_vector=cvss_for(severity),
        description=alert.description or alert.name,
        remediation=alert.solution or "See the ZAP alert reference.",
        endpoint=template,
        method=alert.method or None,
        parameter=alert.parameter or None,
        request=f"{alert.method} {template}" + (f"\nparameter: {alert.parameter}" if alert.parameter else ""),
        response=alert.evidence or "(no response evidence captured)",
        steps=[
            "Run the ZAP Automation Framework plan against the lab target.",
            f"ZAP raised {alert.name} ({alert.risk}, confidence {alert.confidence or 'unknown'}).",
        ],
        expected="The endpoint behaves as the specification requires.",
        actual=f"ZAP reported: {alert.name}.",
        curl=f"curl -X {alert.method or 'GET'} '{base_url}{template}'",
    )


def cvss_for(severity: str) -> str:
    """A representative vector per severity, so every finding carries one."""
    return {
        "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "high": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "low": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "informational": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    }.get(severity, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def merge_outcomes(custom: list[CheckOutcome], zap: list[CheckOutcome]) -> list[CheckOutcome]:
    """Custom findings win on a fingerprint collision; ZAP adds what is new."""
    merged: list[CheckOutcome] = []
    seen: set[str] = set()
    for outcome in custom:
        key = fingerprint(outcome.check_id, outcome.method, outcome.endpoint, outcome.parameter)
        if key in seen:
            continue
        seen.add(key)
        merged.append(outcome)
    for outcome in zap:
        key = fingerprint(outcome.check_id, outcome.method, outcome.endpoint, outcome.parameter)
        if key in seen:
            continue
        seen.add(key)
        merged.append(outcome)
    return merged
