from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.schemas.common import ResponseModel, StrictModel


class PaymentMethodCreate(StrictModel):
    card_number: str = Field(min_length=13, max_length=25)
    exp_month: int = Field(ge=1, le=12)
    exp_year: int = Field(ge=2000, le=2100)
    holder: str = Field(min_length=1, max_length=200)
    # Accepted so a real client shape works, validated, then discarded. Never
    # stored, never logged, never echoed back.
    cvv: str | None = Field(default=None, max_length=4)

    @field_validator("cvv")
    @classmethod
    def _cvv(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.isdigit() or not (3 <= len(value) <= 4):
            raise ValueError("CVV must be 3 or 4 digits.")
        return value


class PaymentMethodResponse(ResponseModel):
    id: uuid.UUID
    token: str
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    created_at: datetime


class PaymentCreate(StrictModel):
    amount: int = Field(gt=0)
    currency: str = Field(min_length=3, max_length=3)
    payment_method_id: uuid.UUID
    description: str | None = Field(default=None, max_length=300)

    @field_validator("currency")
    @classmethod
    def _currency(cls, value: str) -> str:
        upper = value.upper()
        if not upper.isalpha():
            raise ValueError("currency must be a 3-letter ISO 4217 code")
        return upper


class PaymentEventResponse(ResponseModel):
    id: uuid.UUID
    from_status: str | None
    to_status: str
    actor_id: uuid.UUID | None
    created_at: datetime
    metadata: dict[str, Any] | None = None


class RefundCreate(StrictModel):
    amount: int | None = Field(default=None, gt=0)
    reason: str | None = Field(default=None, max_length=300)


class RefundResponse(ResponseModel):
    id: uuid.UUID
    payment_id: uuid.UUID
    amount: int
    reason: str | None
    status: str
    created_at: datetime


class PaymentResponse(ResponseModel):
    id: uuid.UUID
    merchant_id: uuid.UUID
    method_id: uuid.UUID
    amount: int
    currency: str
    status: str
    captured_amount: int
    refunded_amount: int
    version: int
    description: str | None
    failure_code: str | None
    created_at: datetime
    captured_at: datetime | None = None
    voided_at: datetime | None = None


class PaymentDetailResponse(PaymentResponse):
    events: list[PaymentEventResponse] = []
    refunds: list[RefundResponse] = []


class PaymentListResponse(ResponseModel):
    data: list[PaymentResponse]
    next_cursor: str | None = None
    has_more: bool = False
