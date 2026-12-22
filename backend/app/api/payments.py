from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, status
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    Cursor,
    encode_cursor,
    merchant_scope,
    pagination,
    request_meta,
    require_merchant_actor,
    require_permission,
)
from app.core.db import get_session
from app.core.rate_limit import enforce, limits, merchant_write_key
from app.models.payment import Payment, PaymentEvent, Refund
from app.models.user import User
from app.schemas.payments import (
    PaymentCreate,
    PaymentDetailResponse,
    PaymentEventResponse,
    PaymentListResponse,
    PaymentResponse,
    RefundCreate,
    RefundResponse,
)
from app.services import payments as payment_service
from app.services.payments import RequestMeta
from app.api.idempotency import run_idempotent

router = APIRouter(prefix="/payments", tags=["payments"])


def _event_dict(event: PaymentEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "from_status": event.from_status,
        "to_status": event.to_status,
        "actor_id": event.actor_id,
        "created_at": event.created_at,
        "metadata": event.metadata_ or {},
    }


def _payment_dict(payment: Payment) -> dict[str, Any]:
    return {
        "id": payment.id,
        "merchant_id": payment.merchant_id,
        "method_id": payment.method_id,
        "amount": payment.amount,
        "currency": payment.currency,
        "status": payment.status,
        "captured_amount": payment.captured_amount,
        "refunded_amount": payment.refunded_amount,
        "version": payment.version,
        "description": payment.description,
        "failure_code": payment.failure_code,
        "created_at": payment.created_at,
        "captured_at": payment.captured_at,
        "voided_at": payment.voided_at,
    }


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create and authorise a payment")
async def create_payment(
    payload: PaymentCreate,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: User = Depends(require_permission("payments:create")),
    session: AsyncSession = Depends(get_session),
) -> Any:
    merchant_id = require_merchant_actor(actor)
    await enforce(merchant_write_key(merchant_id), limits()["payment_write"])
    meta = request_meta(request)

    async def work() -> tuple[int, dict[str, Any]]:
        payment = await payment_service.authorize_payment(
            session,
            merchant_id=merchant_id,
            method_id=payload.payment_method_id,
            amount=payload.amount,
            currency=payload.currency,
            description=payload.description,
            meta=meta,
        )
        await session.flush()
        return status.HTTP_201_CREATED, PaymentResponse.model_validate(
            _payment_dict(payment)
        ).model_dump(mode="json")

    return await run_idempotent(
        request=request,
        session=session,
        merchant_id=merchant_id,
        idempotency_key=idempotency_key,
        body=payload.model_dump(mode="json"),
        work=work,
    )


@router.get("", response_model=PaymentListResponse, summary="List payments")
async def list_payments(
    status_filter: str | None = Query(default=None, alias="status"),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    min_amount: int | None = Query(default=None, ge=0),
    max_amount: int | None = Query(default=None, ge=0),
    currency: str | None = Query(default=None, min_length=3, max_length=3),
    page: tuple[int, Cursor | None] = Depends(pagination),
    actor: User = Depends(require_permission("payments:read")),
    session: AsyncSession = Depends(get_session),
) -> PaymentListResponse:
    limit, cursor = page
    stmt = select(Payment)
    scope = merchant_scope(actor)
    if scope is not None:
        stmt = stmt.where(Payment.merchant_id == scope)
    if status_filter:
        stmt = stmt.where(Payment.status == status_filter)
    if created_from is not None:
        stmt = stmt.where(Payment.created_at >= created_from)
    if created_to is not None:
        stmt = stmt.where(Payment.created_at <= created_to)
    if min_amount is not None:
        stmt = stmt.where(Payment.amount >= min_amount)
    if max_amount is not None:
        stmt = stmt.where(Payment.amount <= max_amount)
    if currency:
        stmt = stmt.where(Payment.currency == currency.upper())
    if cursor is not None:
        stmt = stmt.where(
            or_(
                Payment.created_at < cursor.created_at,
                and_(Payment.created_at == cursor.created_at, Payment.id < cursor.id),
            )
        )
    stmt = stmt.order_by(Payment.created_at.desc(), Payment.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return PaymentListResponse(
        data=[PaymentResponse.model_validate(_payment_dict(row)) for row in rows],
        next_cursor=encode_cursor(rows[-1].created_at, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.get("/{payment_id}", response_model=PaymentDetailResponse, summary="Read a payment")
async def get_payment(
    payment_id: uuid.UUID,
    actor: User = Depends(require_permission("payments:read")),
    session: AsyncSession = Depends(get_session),
) -> PaymentDetailResponse:
    payment = await payment_service.get_payment(session, payment_id, merchant_scope(actor))
    events = (
        await session.execute(
            select(PaymentEvent)
            .where(PaymentEvent.payment_id == payment.id)
            .order_by(PaymentEvent.created_at, PaymentEvent.id)
        )
    ).scalars().all()
    refunds = (
        await session.execute(
            select(Refund).where(Refund.payment_id == payment.id).order_by(Refund.created_at)
        )
    ).scalars().all()
    detail = _payment_dict(payment)
    detail["events"] = [PaymentEventResponse.model_validate(_event_dict(e)) for e in events]
    detail["refunds"] = [RefundResponse.model_validate(r, from_attributes=True) for r in refunds]
    return PaymentDetailResponse.model_validate(detail)


async def _state_change(
    *,
    request: Request,
    session: AsyncSession,
    actor: User,
    payment_id: uuid.UUID,
    idempotency_key: str | None,
    body: dict[str, Any],
    action,
    success_status: int = status.HTTP_200_OK,
) -> Any:
    merchant_id = require_merchant_actor(actor)
    await enforce(merchant_write_key(merchant_id), limits()["payment_write"])
    meta = request_meta(request)

    async def work() -> tuple[int, dict[str, Any]]:
        result = await action(meta)
        payment = result[0] if isinstance(result, tuple) else result
        payload = PaymentResponse.model_validate(_payment_dict(payment)).model_dump(mode="json")
        if isinstance(result, tuple) and len(result) > 1:
            payload["refund"] = RefundResponse.model_validate(
                result[1], from_attributes=True
            ).model_dump(mode="json")
        return success_status, payload

    return await run_idempotent(
        request=request,
        session=session,
        merchant_id=merchant_id,
        idempotency_key=idempotency_key,
        body=body,
        work=work,
    )


@router.post("/{payment_id}/capture", summary="Capture an authorised payment")
async def capture_payment(
    payment_id: uuid.UUID,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: User = Depends(require_permission("payments:capture")),
    session: AsyncSession = Depends(get_session),
) -> Any:
    merchant_id = require_merchant_actor(actor)
    return await _state_change(
        request=request,
        session=session,
        actor=actor,
        payment_id=payment_id,
        idempotency_key=idempotency_key,
        body={"payment_id": str(payment_id), "action": "capture"},
        action=lambda meta: payment_service.capture_payment(
            session, payment_id=payment_id, merchant_id=merchant_id, meta=meta
        ),
    )


@router.post("/{payment_id}/void", summary="Void an authorised payment")
async def void_payment(
    payment_id: uuid.UUID,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: User = Depends(require_permission("payments:void")),
    session: AsyncSession = Depends(get_session),
) -> Any:
    merchant_id = require_merchant_actor(actor)
    return await _state_change(
        request=request,
        session=session,
        actor=actor,
        payment_id=payment_id,
        idempotency_key=idempotency_key,
        body={"payment_id": str(payment_id), "action": "void"},
        action=lambda meta: payment_service.void_payment(
            session, payment_id=payment_id, merchant_id=merchant_id, meta=meta
        ),
    )


@router.post("/{payment_id}/refunds", status_code=status.HTTP_201_CREATED, summary="Refund")
async def refund_payment(
    payment_id: uuid.UUID,
    request: Request,
    payload: RefundCreate | None = None,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: User = Depends(require_permission("payments:refund")),
    session: AsyncSession = Depends(get_session),
) -> Any:
    merchant_id = require_merchant_actor(actor)
    body = {"payment_id": str(payment_id), "action": "refund", **(payload.model_dump(mode="json") if payload else {})}
    return await _state_change(
        request=request,
        session=session,
        actor=actor,
        payment_id=payment_id,
        idempotency_key=idempotency_key,
        body=body,
        action=lambda meta: payment_service.refund_payment(
            session,
            payment_id=payment_id,
            merchant_id=merchant_id,
            amount=payload.amount if payload else None,
            reason=payload.reason if payload else None,
            meta=meta,
        ),
        success_status=status.HTTP_201_CREATED,
    )
