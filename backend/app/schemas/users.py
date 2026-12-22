from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field, field_validator

from app.core.permissions import ALL_ROLES
from app.core.security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH
from app.schemas.common import ResponseModel, StrictModel, normalise_email


class UserCreate(StrictModel):
    email: str
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)
    role: str
    merchant_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return normalise_email(value)

    @field_validator("role")
    @classmethod
    def _role(cls, value: str) -> str:
        if value not in ALL_ROLES:
            raise ValueError(f"role must be one of {', '.join(ALL_ROLES)}")
        return value


class UserUpdate(StrictModel):
    role: str | None = None
    is_active: bool | None = None

    @field_validator("role")
    @classmethod
    def _role(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value not in ALL_ROLES:
            raise ValueError(f"role must be one of {', '.join(ALL_ROLES)}")
        return value


class UserResponse(ResponseModel):
    id: uuid.UUID
    email: str
    role: str
    merchant_id: uuid.UUID | None
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class UserListResponse(ResponseModel):
    data: list[UserResponse]
    next_cursor: str | None = None
    has_more: bool = False
