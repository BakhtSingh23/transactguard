"""The flaw set for this process.

Set once at startup from settings. Services read it instead of threading a
parameter through every call; it is a lab-only switch, and the startup guard in
app.main refuses to run with any switch on outside APP_MODE=lab.
"""

from __future__ import annotations

from app.core.flaws import DISABLED, FlawSet

_flaws: FlawSet = DISABLED


def set_flaws(flaws: FlawSet | None) -> None:
    global _flaws
    _flaws = flaws or DISABLED


def get_flaws() -> FlawSet:
    return _flaws
