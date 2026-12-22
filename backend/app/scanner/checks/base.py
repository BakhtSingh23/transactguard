"""The check interface.

Each check is one class with id, title, owasp_category, severity, remediation and
async run(context) -> list[CheckOutcome]. A check that raises is recorded as an
error by the runner, never as a pass.
"""

from __future__ import annotations

import abc
from typing import Any

from app.scanner.context import CheckOutcome, ScanContext


class Check(abc.ABC):
    id: str = ""
    title: str = ""
    owasp_category: str = ""
    severity: str = ""
    cvss_vector: str = ""
    description: str = ""
    remediation: str = ""
    # Roles this check needs a token for. If that login failed the check is
    # recorded as an error, never as a silent pass.
    requires: tuple[str, ...] = ()

    @abc.abstractmethod
    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        """Return one outcome per finding. An empty list means the check passed."""

    def outcome(self, context: ScanContext, **fields: Any) -> CheckOutcome:
        values = {
            "check_id": self.id,
            "title": self.title,
            "owasp_category": self.owasp_category,
            "severity": self.severity,
            "cvss_vector": self.cvss_vector,
            "description": self.description,
            "remediation": self.remediation,
        }
        values.update({key: value for key, value in fields.items() if value is not None})
        return CheckOutcome(**values)

    def last_exchange(self, context: ScanContext):
        return context.exchanges[-1] if context.exchanges else None
