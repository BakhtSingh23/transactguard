"""The webhook URL policy: allowlist first, then address checks."""

from __future__ import annotations

import pytest

from app.core.ssrf import SsrfError, validate_webhook_url

ALLOWED = ["merchant_mock", "hooks.example.com"]


def resolver(mapping):
    def _resolve(host: str, port: int) -> tuple[str, ...]:
        if host not in mapping:
            raise SsrfError(f"host {host!r} does not resolve")
        return mapping[host]

    return _resolve


def test_allowed_internal_host_is_accepted():
    result = validate_webhook_url(
        "http://merchant_mock:9000/webhooks/demo",
        ALLOWED,
        resolver=resolver({"merchant_mock": ("172.18.0.7",)}),
    )
    assert result.host == "merchant_mock"
    assert result.port == 9000


def test_allowed_public_host_is_accepted():
    result = validate_webhook_url(
        "https://hooks.example.com/tg",
        ALLOWED,
        resolver=resolver({"hooks.example.com": ("93.184.216.34",)}),
    )
    assert result.scheme == "https"
    assert result.port == 443


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/hook",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5/internal",
        "http://merchant_mock.evil.test/hook",
        "http://merchant-mock/hook",
    ],
)
def test_hosts_outside_the_allowlist_are_refused(url):
    with pytest.raises(SsrfError):
        validate_webhook_url(url, ALLOWED, resolver=resolver({"merchant_mock": ("172.18.0.7",)}))


def test_ip_literal_is_refused_even_if_listed():
    with pytest.raises(SsrfError) as exc:
        validate_webhook_url("http://172.18.0.7:9000/hook", ["172.18.0.7"], resolver=resolver({}))
    assert "hostname" in str(exc.value)


def test_loopback_resolution_is_refused():
    with pytest.raises(SsrfError):
        validate_webhook_url(
            "http://merchant_mock:9000/hook",
            ALLOWED,
            resolver=resolver({"merchant_mock": ("127.0.0.1",)}),
        )


def test_metadata_address_is_refused():
    with pytest.raises(SsrfError):
        validate_webhook_url(
            "http://merchant_mock:9000/hook",
            ALLOWED,
            resolver=resolver({"merchant_mock": ("169.254.169.254",)}),
        )


def test_mixed_resolution_with_one_bad_address_is_refused():
    with pytest.raises(SsrfError):
        validate_webhook_url(
            "https://hooks.example.com/tg",
            ALLOWED,
            resolver=resolver({"hooks.example.com": ("93.184.216.34", "127.0.0.1")}),
        )


@pytest.mark.parametrize(
    "url",
    [
        "ftp://hooks.example.com/x",
        "file:///etc/passwd",
        "gopher://hooks.example.com/",
        "https://user:pass@hooks.example.com/x",
        "https://hooks.example.com/x#fragment",
        "",
        "not a url",
    ],
)
def test_bad_urls_are_refused(url):
    with pytest.raises(SsrfError):
        validate_webhook_url(url, ALLOWED, resolver=resolver({"hooks.example.com": ("93.184.216.34",)}))


def test_unresolvable_host_is_refused():
    with pytest.raises(SsrfError):
        validate_webhook_url("https://hooks.example.com/x", ALLOWED, resolver=resolver({}))


def test_allowlist_is_case_insensitive():
    result = validate_webhook_url(
        "https://HOOKS.EXAMPLE.COM/tg",
        ["hooks.example.com"],
        resolver=resolver({"hooks.example.com": ("93.184.216.34",)}),
    )
    assert result.host == "hooks.example.com"
