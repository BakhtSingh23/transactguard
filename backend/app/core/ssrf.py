"""Webhook URL validation.

Rules, in order:
  1. http or https only, no userinfo, a real hostname.
  2. The hostname must be on the configured allowlist. A raw IP literal is
     always refused, even if it is written on the allowlist, because a literal
     cannot be re-resolved and so cannot be re-checked at send time.
  3. The hostname is resolved right before every send. Loopback, link-local
     (169.254.0.0/16, the metadata range), multicast, reserved and unspecified
     addresses are refused outright. Private ranges are allowed only because the
     hostname itself is allowlisted: that is the one internal host, merchant_mock.
  4. Redirects are never followed by the client; a 3xx is a failed delivery.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


class SsrfError(ValueError):
    """The URL is not allowed to be called."""


@dataclass(frozen=True)
class ValidatedUrl:
    url: str
    host: str
    scheme: str
    port: int
    resolved_ips: tuple[str, ...]


FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
)


def _is_forbidden(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in FORBIDDEN_NETWORKS)


def resolve_host(host: str, port: int) -> tuple[str, ...]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SsrfError(f"host {host!r} does not resolve") from exc
    addresses = tuple(dict.fromkeys(info[4][0] for info in infos))
    if not addresses:
        raise SsrfError(f"host {host!r} does not resolve")
    return addresses


def validate_webhook_url(
    url: str, allowed_hosts: list[str], *, resolver=None
) -> ValidatedUrl:
    # Resolved through the module attribute, not a bound default, so tests and
    # operators can substitute a resolver without monkeypatching call sites.
    if not isinstance(url, str) or not url.strip():
        raise SsrfError("url is required")
    candidate = url.strip()
    if len(candidate) > 2048:
        raise SsrfError("url is too long")

    parts = urlsplit(candidate)
    if parts.scheme not in ("http", "https"):
        raise SsrfError("url scheme must be http or https")
    if parts.username or parts.password:
        raise SsrfError("url must not contain credentials")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise SsrfError("url must include a host")
    if parts.fragment:
        raise SsrfError("url must not contain a fragment")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise SsrfError("url must use a hostname, not an IP address")

    allowlist = {item.strip().lower().rstrip(".") for item in allowed_hosts if item.strip()}
    if host not in allowlist:
        raise SsrfError(f"host {host!r} is not on the webhook allowlist")

    port = parts.port or (443 if parts.scheme == "https" else 80)
    addresses = (resolver or resolve_host)(host, port)
    for address in addresses:
        parsed = ipaddress.ip_address(address)
        if _is_forbidden(parsed):
            raise SsrfError(f"host {host!r} resolves to a blocked address")

    return ValidatedUrl(url=candidate, host=host, scheme=parts.scheme, port=port, resolved_ips=addresses)
