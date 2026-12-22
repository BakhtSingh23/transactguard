"""JSON and HTML reports for a finished scan.

The HTML report is generated server-side and every value that came from a scan
is escaped. Scan output is untrusted input.
"""

from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Any

from app.scanner.severity import SEVERITY_ORDER, severity_rank

REPORT_VERSION = 1


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def build_json_report(
    *,
    scan: Any,
    findings: list[Any],
    evidence_by_finding: dict[str, list[Any]],
    target_label: str,
) -> dict[str, Any]:
    ordered = sorted(findings, key=lambda item: (severity_rank(item.severity), item.check_id))
    counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in ordered:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    return {
        "report_version": REPORT_VERSION,
        "generated_at": _iso(scan.finished_at or scan.created_at),
        "scan": {
            "id": str(scan.id),
            "target_id": scan.target_id,
            "target_label": target_label,
            "profile": scan.profile,
            "status": scan.status,
            "started_at": _iso(scan.started_at),
            "finished_at": _iso(scan.finished_at),
            "summary": scan.summary or {},
            "error": scan.error,
        },
        "counts": counts,
        "findings": [
            {
                "id": str(finding.id),
                "fingerprint": finding.fingerprint,
                "check_id": finding.check_id,
                "title": finding.title,
                "severity": finding.severity,
                "cvss_vector": finding.cvss_vector,
                "owasp_category": finding.owasp_category,
                "endpoint": finding.endpoint,
                "method": finding.method,
                "status": finding.status,
                "description": finding.description,
                "remediation": finding.remediation,
                "first_seen": _iso(finding.first_seen),
                "last_seen": _iso(finding.last_seen),
                "evidence": [
                    {
                        "scan_id": str(row.scan_id),
                        "request": row.request,
                        "response": row.response,
                        "steps": row.steps,
                        "expected": row.expected,
                        "actual": row.actual,
                        "curl": row.curl,
                    }
                    for row in evidence_by_finding.get(str(finding.id), [])
                ],
            }
            for finding in ordered
        ],
    }


SEVERITY_COLOURS = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#0369a1",
    "informational": "#374151",
}

HTML_STYLE = """
:root { color-scheme: light; }
body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       margin: 0; padding: 32px; color: #111827; background: #f9fafb; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 32px 0 12px; }
.meta { color: #6b7280; font-size: 13px; margin-bottom: 24px; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 8px; }
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px 18px; min-width: 120px; }
.card .n { font-size: 24px; font-weight: 600; }
.card .l { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #6b7280; }
.finding { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 18px; margin-bottom: 14px; }
.finding h3 { margin: 0 0 6px; font-size: 16px; }
.badge { display: inline-block; color: #fff; border-radius: 999px; padding: 2px 10px; font-size: 11px;
         text-transform: uppercase; letter-spacing: .04em; }
.row { font-size: 13px; color: #374151; margin: 3px 0; }
.row b { color: #111827; }
pre { background: #0b1020; color: #e5e7eb; padding: 12px; border-radius: 8px; overflow-x: auto;
      font-size: 12px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
ol { margin: 6px 0 6px 18px; font-size: 13px; }
details { margin-top: 10px; }
summary { cursor: pointer; font-size: 13px; color: #1d4ed8; }
footer { color: #6b7280; font-size: 12px; margin-top: 32px; }
"""


def render_html_report(report: dict[str, Any]) -> str:
    """Self-contained HTML. Every dynamic value is escaped."""
    esc = html.escape
    scan = report["scan"]
    counts = report["counts"]

    cards = "".join(
        f'<div class="card"><div class="n">{esc(str(counts.get(level, 0)))}</div>'
        f'<div class="l">{esc(level)}</div></div>'
        for level in SEVERITY_ORDER
    )

    blocks = []
    for finding in report["findings"]:
        colour = SEVERITY_COLOURS.get(finding["severity"], "#374151")
        evidence_html = ""
        for item in finding["evidence"]:
            steps = "".join(f"<li>{esc(step)}</li>" for step in (item.get("steps") or []))
            evidence_html += f"""
            <details>
              <summary>Evidence</summary>
              <ol>{steps}</ol>
              <div class="row"><b>Expected</b> {esc(item.get('expected') or '')}</div>
              <div class="row"><b>Actual</b> {esc(item.get('actual') or '')}</div>
              <div class="row"><b>Request</b></div>
              <pre>{esc(item.get('request') or '')}</pre>
              <div class="row"><b>Response</b></div>
              <pre>{esc(item.get('response') or '')}</pre>
              <div class="row"><b>Reproduce</b></div>
              <pre>{esc(item.get('curl') or '')}</pre>
            </details>"""
        blocks.append(
            f"""
        <div class="finding">
          <h3>{esc(finding['title'])}</h3>
          <span class="badge" style="background:{colour}">{esc(finding['severity'])}</span>
          <span class="row">{esc(finding['owasp_category'])} &middot; {esc(finding['check_id'])}</span>
          <div class="row"><b>Endpoint</b> {esc(finding.get('method') or '')} {esc(finding.get('endpoint') or '')}</div>
          <div class="row"><b>Status</b> {esc(finding['status'])}</div>
          <div class="row"><b>CVSS</b> {esc(finding['cvss_vector'])}</div>
          <div class="row">{esc(finding.get('description') or '')}</div>
          <div class="row"><b>Fix</b> {esc(finding.get('remediation') or '')}</div>
          {evidence_html}
        </div>"""
        )

    if not blocks:
        blocks.append('<div class="finding"><h3>No findings</h3><div class="row">Every check ran and reported nothing.</div></div>')

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TransactGuard scan report</title>
<style>{HTML_STYLE}</style>
</head>
<body>
  <h1>TransactGuard scan report</h1>
  <div class="meta">
    {esc(scan['target_label'])} &middot; target <code>{esc(scan['target_id'])}</code><br>
    Scan <code>{esc(scan['id'])}</code> &middot; status {esc(scan['status'])}
    &middot; finished {esc(scan['finished_at'] or 'not yet')}
  </div>
  <div class="cards">{cards}</div>
  <h2>Findings</h2>
  {''.join(blocks)}
  <footer>Generated by TransactGuard. Report version {REPORT_VERSION}. Values are escaped; scan output is untrusted.</footer>
</body>
</html>
"""


def report_filename(scan_id: str, fmt: str) -> str:
    return f"transactguard-scan-{scan_id}.{ 'html' if fmt == 'html' else 'json' }"


def dumps(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)
