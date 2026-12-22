"""Scan and finding routes."""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    Cursor,
    encode_cursor,
    pagination,
    request_meta,
    require_permission,
)
from app.core.db import get_session
from app.core.errors import AppError, NotFoundError
from app.models.base import utcnow
from app.models.scan import Evidence, Finding, FindingHistory, Scan
from app.models.user import User
from app.schemas.scan import (
    EvidenceResponse,
    FindingDetailResponse,
    FindingHistoryResponse,
    FindingListResponse,
    FindingResponse,
    FindingUpdate,
    ScanCreate,
    ScanListResponse,
    ScanResponse,
    ScanTargetResponse,
)
from app.scanner.report import build_json_report, dumps, render_html_report, report_filename
from app.scanner.targets import get_target, list_targets
from app.services.audit import AuditService

router = APIRouter(tags=["scanner"])

# Status changes a person may make. "verified" is deliberately absent: only a
# later scan can verify a fix.
MANUAL_TRANSITIONS = {
    "open": {"in_progress", "fixed", "accepted_risk", "false_positive"},
    "in_progress": {"open", "fixed", "accepted_risk", "false_positive"},
    "fixed": {"open", "in_progress"},
    "verified": {"open"},
    "accepted_risk": {"open", "in_progress"},
    "false_positive": {"open", "in_progress"},
}
REASON_REQUIRED = {"accepted_risk", "false_positive"}


@router.get("/scan-targets", response_model=list[ScanTargetResponse])
async def scan_targets(
    _actor: User = Depends(require_permission("scan_targets:read")),
) -> list[ScanTargetResponse]:
    return [ScanTargetResponse.model_validate(target.__dict__) for target in list_targets()]


@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreate,
    request: Request,
    actor: User = Depends(require_permission("scans:create")),
    session: AsyncSession = Depends(get_session),
) -> ScanResponse:
    target = get_target(payload.target_id)
    if target is None:
        # A target id that is not on the fixed list is refused, never resolved.
        raise AppError("target_not_allowed", "That scan target is not available.", 422)

    active = (
        await session.execute(
            select(Scan).where(
                Scan.target_id == payload.target_id, Scan.status.in_(("queued", "running"))
            )
        )
    ).scalars().first()
    if active is not None:
        raise AppError(
            "scan_already_running",
            "A scan is already queued or running for this target.",
            409,
        )

    scan = Scan(
        target_id=payload.target_id,
        profile=payload.profile,
        status="queued",
        requested_by=actor.id,
    )
    session.add(scan)
    await session.flush()
    meta = request_meta(request)
    await AuditService(session).append(
        action="scan.requested",
        resource_type="scan",
        resource_id=scan.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"target_id": scan.target_id, "profile": scan.profile},
    )
    await session.commit()
    return ScanResponse.model_validate(scan)


@router.get("/scans", response_model=ScanListResponse)
async def list_scans(
    target_id: str | None = Query(default=None),
    scan_status: str | None = Query(default=None, alias="status"),
    page: tuple[int, Cursor | None] = Depends(pagination),
    _actor: User = Depends(require_permission("scans:read")),
    session: AsyncSession = Depends(get_session),
) -> ScanListResponse:
    limit, cursor = page
    stmt = select(Scan)
    if target_id:
        stmt = stmt.where(Scan.target_id == target_id)
    if scan_status:
        stmt = stmt.where(Scan.status == scan_status)
    if cursor is not None:
        stmt = stmt.where(
            or_(
                Scan.created_at < cursor.created_at,
                and_(Scan.created_at == cursor.created_at, Scan.id < cursor.id),
            )
        )
    stmt = stmt.order_by(Scan.created_at.desc(), Scan.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return ScanListResponse(
        data=[ScanResponse.model_validate(row) for row in rows],
        next_cursor=encode_cursor(rows[-1].created_at, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: uuid.UUID,
    _actor: User = Depends(require_permission("scans:read")),
    session: AsyncSession = Depends(get_session),
) -> ScanResponse:
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError("Scan not found.")
    return ScanResponse.model_validate(scan)


@router.post("/scans/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(
    scan_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("scans:cancel")),
    session: AsyncSession = Depends(get_session),
) -> ScanResponse:
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError("Scan not found.")
    if scan.status not in ("queued", "running"):
        raise AppError("scan_not_cancellable", "Only a queued or running scan can be cancelled.", 409)
    scan.status = "cancelled"
    scan.finished_at = utcnow()
    meta = request_meta(request)
    await AuditService(session).append(
        action="scan.cancelled",
        resource_type="scan",
        resource_id=scan.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"target_id": scan.target_id},
    )
    await session.commit()
    return ScanResponse.model_validate(scan)


@router.get("/scans/{scan_id}/findings", response_model=list[FindingResponse])
async def scan_findings(
    scan_id: uuid.UUID,
    _actor: User = Depends(require_permission("findings:read")),
    session: AsyncSession = Depends(get_session),
) -> list[FindingResponse]:
    """The findings this scan actually detected, for scan comparison."""
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError("Scan not found.")
    rows = (
        await session.execute(
            select(Finding)
            .join(Evidence, Evidence.finding_id == Finding.id)
            .where(Evidence.scan_id == scan.id)
            .order_by(Finding.severity, Finding.check_id)
        )
    ).scalars().unique().all()
    return [FindingResponse.model_validate(row) for row in rows]


@router.get("/scans/{scan_id}/report", summary="Export a scan report")
async def scan_report(
    scan_id: uuid.UUID,
    format: str = Query(default="json", pattern="^(json|html)$"),
    _actor: User = Depends(require_permission("reports:read")),
    session: AsyncSession = Depends(get_session),
):
    from fastapi.responses import HTMLResponse, JSONResponse

    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError("Scan not found.")
    findings = (
        await session.execute(select(Finding).where(Finding.last_scan_id == scan.id))
    ).scalars().all()
    evidence_rows = (
        await session.execute(select(Evidence).where(Evidence.scan_id == scan.id))
    ).scalars().all()
    evidence_by_finding: dict[str, list[Evidence]] = {}
    for row in evidence_rows:
        evidence_by_finding.setdefault(str(row.finding_id), []).append(row)

    target = get_target(scan.target_id)
    report = build_json_report(
        scan=scan,
        findings=list(findings),
        evidence_by_finding=evidence_by_finding,
        target_label=target.label if target else scan.target_id,
    )
    filename = report_filename(str(scan.id), format)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if format == "html":
        return HTMLResponse(content=render_html_report(report), headers=headers)
    return JSONResponse(content=json.loads(dumps(report)), headers=headers)


@router.get("/findings", response_model=FindingListResponse)
async def list_findings(
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    owasp_category: str | None = Query(default=None),
    target_id: str | None = Query(default=None),
    check_id: str | None = Query(default=None),
    page: tuple[int, Cursor | None] = Depends(pagination),
    _actor: User = Depends(require_permission("findings:read")),
    session: AsyncSession = Depends(get_session),
) -> FindingListResponse:
    limit, cursor = page
    stmt = select(Finding)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if finding_status:
        stmt = stmt.where(Finding.status == finding_status)
    if owasp_category:
        stmt = stmt.where(Finding.owasp_category == owasp_category)
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    if check_id:
        stmt = stmt.where(Finding.check_id == check_id)
    if cursor is not None:
        stmt = stmt.where(
            or_(
                Finding.first_seen < cursor.created_at,
                and_(Finding.first_seen == cursor.created_at, Finding.id < cursor.id),
            )
        )
    stmt = stmt.order_by(Finding.first_seen.desc(), Finding.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return FindingListResponse(
        data=[FindingResponse.model_validate(row) for row in rows],
        next_cursor=encode_cursor(rows[-1].first_seen, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetailResponse)
async def get_finding(
    finding_id: uuid.UUID,
    _actor: User = Depends(require_permission("findings:read")),
    session: AsyncSession = Depends(get_session),
) -> FindingDetailResponse:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise NotFoundError("Finding not found.")
    evidence = (
        await session.execute(
            select(Evidence).where(Evidence.finding_id == finding.id).order_by(Evidence.created_at.desc())
        )
    ).scalars().all()
    history = (
        await session.execute(
            select(FindingHistory)
            .where(FindingHistory.finding_id == finding.id)
            .order_by(FindingHistory.created_at)
        )
    ).scalars().all()
    detail = {
        **FindingResponse.model_validate(finding).model_dump(),
        "description": finding.description,
        "remediation": finding.remediation,
        "evidence": [EvidenceResponse.model_validate(row) for row in evidence],
        "history": [FindingHistoryResponse.model_validate(row) for row in history],
    }
    return FindingDetailResponse.model_validate(detail)


@router.patch("/findings/{finding_id}", response_model=FindingDetailResponse)
async def update_finding(
    finding_id: uuid.UUID,
    payload: FindingUpdate,
    request: Request,
    actor: User = Depends(require_permission("findings:write")),
    session: AsyncSession = Depends(get_session),
) -> FindingDetailResponse:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise NotFoundError("Finding not found.")

    if payload.status is not None and payload.status != finding.status:
        if payload.status == "verified":
            raise AppError(
                "verification_requires_scan",
                "Only a later scan can verify a fix.",
                422,
            )
        allowed = MANUAL_TRANSITIONS.get(finding.status, set())
        if payload.status not in allowed:
            raise AppError(
                "invalid_status_transition",
                f"Cannot move a finding from {finding.status} to {payload.status}.",
                409,
            )
        if payload.status in REASON_REQUIRED and not (payload.note or "").strip():
            raise AppError(
                "reason_required",
                f"Moving a finding to {payload.status} needs a written reason.",
                422,
            )
        previous = finding.status
        finding.status = payload.status
        session.add(
            FindingHistory(
                finding_id=finding.id,
                from_status=previous,
                to_status=payload.status,
                actor_id=actor.id,
                note=payload.note,
            )
        )
        meta = request_meta(request)
        await AuditService(session).append(
            action="finding.status_changed",
            resource_type="finding",
            resource_id=finding.id,
            actor_id=actor.id,
            ip=meta.ip,
            request_id=meta.request_id,
            metadata={"from": previous, "to": payload.status},
        )

    if payload.assignee_id is not None:
        assignee = await session.get(User, payload.assignee_id)
        if assignee is None:
            raise NotFoundError("Assignee not found.")
        finding.assignee_id = assignee.id

    await session.flush()
    await session.commit()

    evidence = (
        await session.execute(select(Evidence).where(Evidence.finding_id == finding.id))
    ).scalars().all()
    history = (
        await session.execute(
            select(FindingHistory)
            .where(FindingHistory.finding_id == finding.id)
            .order_by(FindingHistory.created_at)
        )
    ).scalars().all()
    detail = {
        **FindingResponse.model_validate(finding).model_dump(),
        "description": finding.description,
        "remediation": finding.remediation,
        "evidence": [EvidenceResponse.model_validate(row) for row in evidence],
        "history": [FindingHistoryResponse.model_validate(row) for row in history],
    }
    return FindingDetailResponse.model_validate(detail)
