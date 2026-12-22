from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import Field, field_validator

from app.core.security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH
from app.schemas.common import ResponseModel, StrictModel, normalise_email

Password = Annotated[str, Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)]


class RegisterRequest(StrictModel):
    """Self-registration.

    role and merchant_id are declared only so the API can reject them with a
    clear message; the server sets both. Under the lab flaw FLAW_MASS_ASSIGN
    they are honoured instead.
    """

    merchant_name: str = Field(min_length=2, max_length=200)
    email: str
    password: Password
    role: str | None = None
    merchant_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return normalise_email(value)


class LoginRequest(StrictModel):
    email: str
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return normalise_email(value)


class UserSummary(ResponseModel):
    id: uuid.UUID
    email: str
    role: str
    merchant_id: uuid.UUID | None
    is_active: bool
    created_at: datetime


class TokenResponse(ResponseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserSummary


class MeResponse(ResponseModel):
    user: UserSummary
    permissions: list[str]


class LoginResponse(TokenResponse):
    pass
