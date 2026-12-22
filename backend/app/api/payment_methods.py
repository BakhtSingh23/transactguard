from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import request_meta, require_merchant_actor, require_permission
from app.core.config import get_settings
from app.core.db import get_session
from app.core.flawstate import get_flaws
from app.core.rate_limit import enforce, limits, merchant_write_key
from app.models.user import User
from app.schemas.payments import PaymentMethodCreate, PaymentMethodResponse
from app.services.encryption import get_cipher
from app.services.payments import create_payment_method

router = APIRouter(prefix="/payment-methods", tags=["payment-methods"])


@router.post(
    "",
    response_model=PaymentMethodResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Tokenise a test card",
)
async def tokenise(
    payload: PaymentMethodCreate,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: User = Depends(require_permission("payment_methods:create")),
    session: AsyncSession = Depends(get_session),
) -> PaymentMethodResponse:
    settings = get_settings()
    merchant_id = require_merchant_actor(actor)
    await enforce(merchant_write_key(merchant_id), limits()["payment_write"])
    meta = request_meta(request)
    method = await create_payment_method(
        session,
        merchant_id=merchant_id,
        card_number=payload.card_number,
        exp_month=payload.exp_month,
        exp_year=payload.exp_year,
        holder=payload.holder,
        cipher=get_cipher(),
        meta=meta,
    )
    await session.commit()
    # The CVV was validated by the schema and is never stored or echoed.
    if get_flaws().enabled("FLAW_DATA_EXPOSURE"):
        # Lab flaw: more data than the client needs, including the decrypted holder.
        from fastapi.responses import JSONResponse

        from app.services.payments import decrypt_holder

        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={
                **PaymentMethodResponse.model_validate(method).model_dump(mode="json"),
                "holder": decrypt_holder(method, get_cipher()),
                "holder_key_version": method.holder_key_version,
                "merchant_id": str(method.merchant_id),
            },
        )
    return PaymentMethodResponse.model_validate(method)
