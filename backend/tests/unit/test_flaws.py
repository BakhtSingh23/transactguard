"""The lab flaw registry and the startup guard that keeps it out of the main app."""

from __future__ import annotations

import base64

import pytest

from app.core.config import Settings
from app.core.flaws import FLAWS, FLAW_SWITCHES, FlawSet

# Straight from the specification's flaw table.
EXPECTED = {
    "FLAW_BOLA": ("API1:2023", "critical"),
    "FLAW_JWT": ("API2:2023", "critical"),
    "FLAW_MASS_ASSIGN": ("API3:2023", "high"),
    "FLAW_DATA_EXPOSURE": ("API3:2023", "high"),
    "FLAW_NO_RATE_LIMIT": ("API4:2023", "medium"),
    "FLAW_BFLA": ("API5:2023", "critical"),
    "FLAW_NO_IDEMPOTENCY": ("API6:2023", "high"),
    "FLAW_SSRF": ("API7:2023", "high"),
    "FLAW_SQLI": ("API8:2023", "critical"),
    "FLAW_MISCONFIG": ("API8:2023", "medium"),
    "FLAW_DEBUG_ROUTE": ("API9:2023", "low"),
    "FLAW_WEBHOOK_UNSIGNED": ("API10:2023", "high"),
}


def _settings(**overrides) -> Settings:
    values = {
        "APP_MODE": "development",
        "JWT_SECRET": "a-test-secret-value-0123456789abcdefgh",
        "ENCRYPTION_KEY": base64.b64encode(b"k" * 32).decode(),
    }
    values.update(overrides)
    return Settings(**values)


def test_twelve_flaws():
    assert len(FLAWS) == 12
    assert len(set(FLAW_SWITCHES)) == 12


def test_every_flaw_matches_the_specification_table():
    by_switch = {flaw.switch: flaw for flaw in FLAWS}
    assert set(by_switch) == set(EXPECTED)
    for switch, (category, severity) in EXPECTED.items():
        flaw = by_switch[switch]
        assert flaw.owasp_category == category, switch
        assert flaw.severity == severity, switch


def test_check_ids_are_unique_and_stable():
    ids = [flaw.check_id for flaw in FLAWS]
    assert len(set(ids)) == 12
    assert all("." in check_id for check_id in ids)


def test_every_flaw_has_remediation_and_a_cvss_vector():
    for flaw in FLAWS:
        assert flaw.remediation.strip()
        assert flaw.description.strip()
        assert flaw.cvss_vector.startswith("CVSS:3.1/")
        assert len(flaw.title) <= 300


def test_flaw_set_reads_settings():
    flaws = FlawSet.from_settings(_settings(FLAW_BOLA=True, FLAW_SQLI=True))
    assert flaws.enabled("FLAW_BOLA")
    assert flaws.enabled("FLAW_SQLI")
    assert not flaws.enabled("FLAW_JWT")
    assert flaws.any_enabled()
    assert flaws.enabled_switches == ("FLAW_BOLA", "FLAW_SQLI")


def test_flaw_set_is_empty_by_default():
    flaws = FlawSet.from_settings(_settings())
    assert flaws.any_enabled() is False
    assert flaws.enabled_switches == ()


def test_unknown_switch_is_refused():
    with pytest.raises(ValueError):
        FlawSet({"FLAW_NOT_REAL"})


def test_main_app_refuses_to_start_with_a_flaw_on():
    from app.main import create_app

    with pytest.raises(SystemExit) as exc:
        create_app(_settings(FLAW_BOLA=True))
    message = str(exc.value)
    assert "FLAW_BOLA" in message
    assert "APP_MODE=lab" in message


def test_production_refuses_too():
    from app.main import create_app

    with pytest.raises(SystemExit):
        create_app(_settings(APP_MODE="production", COOKIE_SECURE=True, FLAW_SQLI=True))


def test_lab_mode_allows_a_flaw():
    from app.main import create_app

    app = create_app(_settings(APP_MODE="lab", FLAW_SQLI=True))
    assert app.state.flaws.enabled("FLAW_SQLI")


def test_lab_mode_without_flaws_is_clean():
    from app.main import create_app

    app = create_app(_settings(APP_MODE="lab"))
    assert app.state.flaws.any_enabled() is False
