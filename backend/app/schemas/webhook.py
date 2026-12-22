from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.models.webhook import WEBHOOK_EVENTS
from app.schemas.common import ResponseModel, StrictModel


class WebhookEndpointCreate(StrictModel):
    url: str = Field(min_length=8, max_length=2048)
    events: list[str] = Field(min_length=1)
    description: str | None = Field(default=None, max_length=200)

    @field_validator("events")
    @classmethod
    def _events(cls, value: list[str]) -> list[str]:
        unknown = [item for item in value if item not in WEBHOOK_EVENTS]
        if unknown:
            raise ValueError(f"unknown event type(s): {', '.join(sorted(set(unknown)))}")
        return sorted(set(value))


class WebhookEndpointResponse(ResponseModel):
    id: uuid.UUID
    url: str
    events: list[str]
    active: bool
    description: str | None = None
    created_at: datetime


class WebhookEndpointCreatedResponse(WebhookEndpointResponse):
    # Returned once, at creation time, and never again.
    secret: str


class WebhookDeliveryResponse(ResponseModel):
    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID
    event_type: str
    payment_id: uuid.UUID | None = None
    attempts: int
    status: str
    next_attempt_at: datetime
    last_response_status: int | None = None
    last_response_body: str | None = None
    last_attempt_at: datetime | None = None
    delivered_at: datetime | None = None
    created_at: datetime
    payload: dict[str, Any] | None = None


class WebhookDeliveryListResponse(ResponseModel):
    data: list[WebhookDeliveryResponse]
    next_cursor: str | None = None
    has_more: bool = False
