from __future__ import annotations

import logging

from app.core.redaction import REDACTED, RedactionFilter, mask_card_number, redact_text, redact_value


def test_card_numbers_are_masked():
    assert mask_card_number("4242424242424242") == "****4242"
    assert mask_card_number("4242 4242 4242 4242") == "****4242"
    assert "4242424242424242" not in redact_text("card=4242424242424242")


def test_grouped_card_number_is_masked():
    text = redact_text("paying with 4242 4242 4242 4242 now")
    assert "4242 4242" not in text
    assert "****4242" in text


def test_short_numbers_are_left_alone():
    assert redact_text("amount 5000 and last4 4242") == "amount 5000 and last4 4242"


def test_key_value_secrets_are_redacted():
    for text in [
        "password=hunter2hunter2",
        "token: abcdef123456",
        'authorization=Bearer abc.def.ghi',
        "cvv=123",
        "secret='top secret value'",
    ]:
        out = redact_text(text)
        assert REDACTED in out, text


def test_nested_structures_are_redacted():
    payload = {
        "email": "a@b.test",
        "password": "hunter2hunter2",
        "card": {"card_number": "4242424242424242", "cvv": "123"},
        "items": [{"refresh_token": "abc"}],
    }
    cleaned = redact_value(payload)
    assert cleaned["email"] == "a@b.test"
    assert cleaned["password"] == REDACTED
    assert cleaned["card"]["card_number"] == REDACTED
    assert cleaned["card"]["cvv"] == REDACTED
    assert cleaned["items"][0]["refresh_token"] == REDACTED


def test_filter_scrubs_log_records():
    record = logging.LogRecord(
        name="t", level=logging.INFO, pathname=__file__, lineno=1,
        msg="login failed password=%s card=%s",
        args=("hunter2hunter2", "4242424242424242"),
        exc_info=None,
    )
    assert RedactionFilter().filter(record) is True
    rendered = record.getMessage()
    assert "hunter2hunter2" not in rendered
    assert "4242424242424242" not in rendered
    assert REDACTED in rendered


def test_filter_handles_mapping_args():
    record = logging.LogRecord(
        name="t", level=logging.INFO, pathname=__file__, lineno=1,
        msg="auth %(password)s for %(email)s",
        args={"password": "hunter2hunter2", "email": "a@b.test"},
        exc_info=None,
    )
    RedactionFilter().filter(record)
    assert "hunter2hunter2" not in record.getMessage()
