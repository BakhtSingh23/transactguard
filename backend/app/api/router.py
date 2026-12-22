from __future__ import annotations

from fastapi import APIRouter

from app.api import audit, auth, health, payment_methods, payments, scans, users, webhooks

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(audit.router)
api_router.include_router(users.router)
api_router.include_router(payment_methods.router)
api_router.include_router(payments.router)
api_router.include_router(webhooks.router)
api_router.include_router(scans.router)
api_router.include_router(health.router)
