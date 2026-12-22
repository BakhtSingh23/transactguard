from __future__ import annotations

import secrets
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
    require_merchant_actor,
    require_permission,
)
from app.core.config import get_settings
from app.core.db import get_session
from app.core.errors import AppError, NotFoundError
from app.core.flawstate import get_flaws
from app.core.ssrf import SsrfError, validate_webhook_url
from app.models.base import utcnow
from app.models.user import User
from app.models.webhook import WebhookDelivery, WebhookEndpoint
from app.schemas.webhook import (
    WebhookDeliveryListResponse,
    WebhookDeliveryResponse,
    WebhookEndpointCreatedResponse,
    WebhookEndpointCreate,
    WebhookEndpointResponse,
)
from app.services.audit import AuditService
from app.services.encryption import get_cipher

router = APIRouter(tags=["webhooks"])


@router.get("/webhook-endpoints", response_model=list[WebhookEndpointResponse])
async def list_endpoints(
    actor: User = Depends(require_permission("webhooks:read")),
    session: AsyncSession = Depends(get_session),
) -> list[WebhookEndpointResponse]:
    merchant_id = require_merchant_actor(actor)
    rows = (
        await session.execute(
            select(WebhookEndpoint)
            .where(WebhookEndpoint.merchant_id == merchant_id)
            .order_by(WebhookEndpoint.created_at.desc())
        )
    ).scalars().all()
    return [WebhookEndpointResponse.model_validate(row) for row in rows]


@router.post(
    "/webhook-endpoints",
    response_model=WebhookEndpointCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_endpoint(
    payload: WebhookEndpointCreate,
    request: Request,
    actor: User = Depends(require_permission("webhooks:manage")),
    session: AsyncSession = Depends(get_session),
) -> WebhookEndpointCreatedResponse:
    merchant_id = require_merchant_actor(actor)
    settings = get_settings()
    if not get_flaws().enabled("FLAW_SSRF"):
        try:
            # Validated at creation and again before every send.
            validate_webhook_url(payload.url, settings.webhook_allowed_hosts)
        except SsrfError as exc:
            raise AppError("webhook_url_not_allowed", str(exc), 422) from exc

    existing = (
        await session.execute(
            select(WebhookEndpoint).where(
                WebhookEndpoint.merchant_id == merchant_id,
                WebhookEndpoint.url == payload.url,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError("webhook_endpoint_exists", "That URL is already registered.", 409)

    endpoint_id = uuid.uuid4()
    secret = f"whsec_{secrets.token_urlsafe(32)}"
    encrypted = get_cipher().encrypt(secret, endpoint_id)
    endpoint = WebhookEndpoint(
        id=endpoint_id,
        merchant_id=merchant_id,
        url=payload.url,
        secret_enc=encrypted.ciphertext,
        secret_key_version=encrypted.key_version,
        events=payload.events,
        active=True,
        description=payload.description,
    )
    session.add(endpoint)
    await session.flush()

    meta = request_meta(request)
    await AuditService(session).append(
        action="webhook_endpoint.created",
        resource_type="webhook_endpoint",
        resource_id=endpoint.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"url": endpoint.url, "events": endpoint.events},
    )
    await session.commit()
    response = WebhookEndpointCreatedResponse.model_validate(
        {
            "id": endpoint.id,
            "url": endpoint.url,
            "events": endpoint.events,
            "active": endpoint.active,
            "description": endpoint.description,
            "created_at": endpoint.created_at,
            "secret": secret,
        }
    )
    return response


@router.delete(
    "/webhook-endpoints/{endpoint_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
)
async def delete_endpoint(
    endpoint_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("webhooks:manage")),
    session: AsyncSession = Depends(get_session),
) -> None:
    merchant_id = require_merchant_actor(actor)
    endpoint = await session.get(WebhookEndpoint, endpoint_id)
    if endpoint is None or endpoint.merchant_id != merchant_id:
        raise NotFoundError("Webhook endpoint not found.")
    endpoint.active = False
    meta = request_meta(request)
    await AuditService(session).append(
        action="webhook_endpoint.disabled",
        resource_type="webhook_endpoint",
        resource_id=endpoint.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"url": endpoint.url},
    )
    await session.commit()


@router.get("/webhook-deliveries", response_model=WebhookDeliveryListResponse)
async def list_deliveries(
    endpoint_id: uuid.UUID | None = Query(default=None),
    delivery_status: str | None = Query(default=None, alias="status"),
    page: tuple[int, Cursor | None] = Depends(pagination),
    actor: User = Depends(require_permission("webhooks:read")),
    session: AsyncSession = Depends(get_session),
) -> WebhookDeliveryListResponse:
    merchant_id = require_merchant_actor(actor)
    limit, cursor = page
    stmt = (
        select(WebhookDelivery)
        .join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
        .where(WebhookEndpoint.merchant_id == merchant_id)
    )
    if endpoint_id is not None:
        stmt = stmt.where(WebhookDelivery.endpoint_id == endpoint_id)
    if delivery_status:
        stmt = stmt.where(WebhookDelivery.status == delivery_status)
    if cursor is not None:
        stmt = stmt.where(
            or_(
                WebhookDelivery.created_at < cursor.created_at,
                and_(
                    WebhookDelivery.created_at == cursor.created_at,
                    WebhookDelivery.id < cursor.id,
                ),
            )
        )
    stmt = stmt.order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return WebhookDeliveryListResponse(
        data=[WebhookDeliveryResponse.model_validate(row) for row in rows],
        next_cursor=encode_cursor(rows[-1].created_at, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.post(
    "/webhook-deliveries/{delivery_id}/retry",
    response_model=WebhookDeliveryResponse,
)
async def retry_delivery(
    delivery_id: uuid.UUID,
    request: Request,
    actor: User = Depends(require_permission("webhooks:manage")),
    session: AsyncSession = Depends(get_session),
) -> WebhookDeliveryResponse:
    merchant_id = require_merchant_actor(actor)
    row = (
        await session.execute(
            select(WebhookDelivery)
            .join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
            .where(
                WebhookDelivery.id == delivery_id,
                WebhookEndpoint.merchant_id == merchant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFoundError("Webhook delivery not found.")
    if row.status == "delivered":
        raise AppError("already_delivered", "This delivery already succeeded.", 409)

    row.status = "pending"
    row.attempts = 0
    row.next_attempt_at = utcnow()
    row.last_response_body = None
    meta = request_meta(request)
    await AuditService(session).append(
        action="webhook_delivery.retried",
        resource_type="webhook_delivery",
        resource_id=row.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"event_type": row.event_type},
    )
    await session.commit()
    return WebhookDeliveryResponse.model_validate(row)
