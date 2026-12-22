"""Redaction of secrets, tokens and card numbers before anything is logged."""

from __future__ import annotations

import logging
import re
from typing import Any

REDACTED = "[REDACTED]"
MASKED_CARD = "****"

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "current_password",
        "new_password",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "secret",
        "webhook_secret",
        "secret_enc",
        "api_key",
        "zap_api_key",
        "cvv",
        "cvc",
        "card_number",
        "pan",
        "holder_enc",
        "jwt",
        "jwt_secret",
        "encryption_key",
        "private_key",
    }
)

# 13-19 digits, optionally grouped by single spaces or dashes.
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_KV_RE = re.compile(
    r"(?i)\b(password|passwd|token|secret|authorization|cvv|cvc|card_number|api_key)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&}]+)"
)


def mask_card_number(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) < 13:
        return value
    return f"{MASKED_CARD}{digits[-4:]}"


def redact_text(value: str) -> str:
    if not value:
        return value
    text = _CARD_RE.sub(lambda m: mask_card_number(m.group(0)), value)
    text = _KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    return text


def redact_value(value: Any, key: str | None = None) -> Any:
    if key is not None and key.lower() in SENSITIVE_KEYS:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    return value


class RedactionFilter(logging.Filter):
    """Scrubs the formatted message and any string args."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            # Mapping args carry their own key names, so scrub by key first.
            if isinstance(record.args, dict):
                record.args = {
                    key: (REDACTED if str(key).lower() in SENSITIVE_KEYS else redact_value(value, str(key)))
                    for key, value in record.args.items()
                }
            # Format first, then scrub. Redacting the %-template would leave the
            # argument count mismatched and break the log call itself.
            try:
                message = record.getMessage()
            except Exception:
                message = str(record.msg)
            record.msg = redact_text(message)
            record.args = ()
        except Exception:  # never let logging break a request
            return True
        return True


def install_redaction(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    handler.addFilter(RedactionFilter())
    root.handlers = [handler]
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        logging.getLogger(name).handlers = [handler]
        logging.getLogger(name).propagate = False
