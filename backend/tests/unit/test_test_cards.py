from __future__ import annotations

import pytest

from app.core.errors import AppError
from app.services.test_cards import (
    TEST_CARDS,
    detect_brand,
    lookup_test_card,
    luhn_valid,
    normalise_card_number,
)


@pytest.mark.parametrize(
    "number,outcome",
    [
        ("4242424242424242", "authorized"),
        ("4242 4242 4242 4242", "authorized"),
        ("4000-0000-0000-0002", "declined"),
        ("4000000000009995", "insufficient_funds"),
    ],
)
def test_documented_test_cards_are_accepted(number, outcome):
    assert lookup_test_card(number).outcome == outcome


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111111",  # valid Luhn, still not a documented test card
        "5555555555554444",
        "4242424242424241",
        "1234567890123456",
    ],
)
def test_other_numbers_are_rejected(number):
    with pytest.raises(AppError) as exc:
        lookup_test_card(number)
    assert exc.value.code == "unsupported_card"
    assert exc.value.status_code == 422


@pytest.mark.parametrize("number", ["", "abc", "4242-4242-4242-42", "4" * 30, "4242 4242 4242 424X"])
def test_malformed_input_is_rejected(number):
    with pytest.raises(AppError) as exc:
        lookup_test_card(number)
    assert exc.value.status_code == 422


def test_normalisation_strips_separators():
    assert normalise_card_number(" 4242 4242 4242 4242 ") == "4242424242424242"


def test_brand_detection():
    assert detect_brand("4242424242424242") == "visa"
    assert detect_brand("5555555555554444") == "mastercard"
    assert detect_brand("378282246310005") == "amex"
    assert detect_brand("6011111111111117") == "discover"
    assert detect_brand("9999999999999999") == "unknown"


def test_only_three_cards_exist():
    assert set(TEST_CARDS) == {"4242424242424242", "4000000000000002", "4000000000009995"}


def test_luhn():
    assert luhn_valid("4242424242424242") is True
    assert luhn_valid("4242424242424241") is False
