from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.models.scan import FINDING_STATUSES
from app.schemas.common import ResponseModel, StrictModel


class ScanTargetResponse(ResponseModel):
    id: str
    label: str
    description: str
    base_url: str


class ScanCreate(StrictModel):
    target_id: str = Field(min_length=1, max_length=64)
    profile: str = Field(default="full", max_length=32)

    @field_validator("profile")
    @classmethod
    def _profile(cls, value: str) -> str:
        if value not in ("full", "custom"):
            raise ValueError("profile must be 'full' or 'custom'")
        return value


class ScanResponse(ResponseModel):
    id: uuid.UUID
    target_id: str
    profile: str
    status: str
    started_at: datetime | None = None
    finished_at: datetime | None = None
    requested_by: uuid.UUID | None = None
    summary: dict[str, Any] | None = None
    error: str | None = None
    created_at: datetime


class ScanListResponse(ResponseModel):
    data: list[ScanResponse]
    next_cursor: str | None = None
    has_more: bool = False


class EvidenceResponse(ResponseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    request: str | None = None
    response: str | None = None
    steps: list[str] | None = None
    expected: str | None = None
    actual: str | None = None
    curl: str | None = None


class FindingHistoryResponse(ResponseModel):
    id: uuid.UUID
    from_status: str | None
    to_status: str
    actor_id: uuid.UUID | None
    note: str | None = None
    created_at: datetime


class FindingResponse(ResponseModel):
    id: uuid.UUID
    fingerprint: str
    target_id: str
    check_id: str
    title: str
    severity: str
    cvss_vector: str
    owasp_category: str
    endpoint: str | None = None
    method: str | None = None
    status: str
    assignee_id: uuid.UUID | None = None
    first_seen: datetime
    last_seen: datetime


class FindingDetailResponse(FindingResponse):
    description: str | None = None
    remediation: str | None = None
    evidence: list[EvidenceResponse] = []
    history: list[FindingHistoryResponse] = []


class FindingListResponse(ResponseModel):
    data: list[FindingResponse]
    next_cursor: str | None = None
    has_more: bool = False


class FindingUpdate(StrictModel):
    status: str | None = None
    assignee_id: uuid.UUID | None = None
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("status")
    @classmethod
    def _status(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value not in FINDING_STATUSES:
            raise ValueError(f"status must be one of {', '.join(FINDING_STATUSES)}")
        return value
