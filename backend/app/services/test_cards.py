"""The only card numbers the gateway will accept."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.core.errors import AppError

CARD_INPUT_RE = re.compile(r"^[0-9][0-9 \-]*[0-9]$")


@dataclass(frozen=True)
class TestCard:
    number: str
    outcome: str  # "authorized" | "declined" | "insufficient_funds"
    brand: str
    label: str


TEST_CARDS: dict[str, TestCard] = {
    "4242424242424242": TestCard("4242424242424242", "authorized", "visa", "Approved"),
    "4000000000000002": TestCard("4000000000000002", "declined", "visa", "Declined"),
    "4000000000009995": TestCard(
        "4000000000009995", "insufficient_funds", "visa", "Insufficient funds"
    ),
}


def normalise_card_number(raw: str) -> str:
    if not isinstance(raw, str):
        raise AppError("invalid_card", "Card number must be a string.", 422)
    stripped = raw.strip()
    if not CARD_INPUT_RE.match(stripped):
        raise AppError("invalid_card", "Card number format is not valid.", 422)
    digits = re.sub(r"[^0-9]", "", stripped)
    if len(digits) < 13 or len(digits) > 19:
        raise AppError("invalid_card", "Card number length is not valid.", 422)
    return digits


def lookup_test_card(raw: str) -> TestCard:
    """Return the test card, or reject. Non-test numbers are never stored."""
    digits = normalise_card_number(raw)
    card = TEST_CARDS.get(digits)
    if card is None:
        raise AppError(
            "unsupported_card",
            "This gateway accepts only the documented test card numbers.",
            422,
        )
    return card


def detect_brand(digits: str) -> str:
    if digits.startswith("4"):
        return "visa"
    if digits[:2] in {"51", "52", "53", "54", "55"}:
        return "mastercard"
    if digits[:2] in {"34", "37"}:
        return "amex"
    if digits[:4] in {"6011"} or digits[:2] == "65":
        return "discover"
    return "unknown"


def luhn_valid(digits: str) -> bool:
    total = 0
    reverse = digits[::-1]
    for index, char in enumerate(reverse):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0
