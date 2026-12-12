"""Outbound URL & SSRF Deep Payload Inspector.

Blocks Server-Side Request Forgery (SSRF) before `fetch_url` or webhook tools execute:
1. Enforces `https://` scheme (when `require_https=True`) and rejects `file://`, `gopher://`, etc.
2. Rejects embedded URL credentials (`https://user:pass@host`) to prevent URL parser confusion.
3. Rejects raw/obfuscated private, loopback, link-local (`169.254.169.254` cloud metadata),
   multicast, reserved,unspecified (`0.0.0.0`), and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) IPs.
4. Enforces strict domain allowlisting (`allowed_domains`).
5. Resolves DNS asynchronously and verifies ALL resolved IP addresses are public global IPs
   (defeating DNS-to-localhost / internal-IP records like `evil.example.com -> 127.0.0.1`).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from firewall.policy.schema import UrlGuardConfig

DnsResolver = Callable[[str, int], Awaitable[list[str]]]


class SsrfViolationError(Exception):
    """Raised when an outbound URL violates HTTPS, domain allowlist, or SSRF IP policy."""


def _validate_public_ip(ip_text: str, *, context_host: str) -> None:
    """Verify `ip_text` is a globally routable public IP (not private/loopback/metadata)."""
    addr = ipaddress.ip_address(ip_text)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        raise SsrfViolationError(
            f"SSRF blocked: host '{context_host}' resolved to non-public IP '{addr}'"
        )


def _try_parse_literal_or_int_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect standard, hex (`0x7f000001`), or integer (`2130706433`) IP literals."""
    stripped = hostname.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        pass

    # Catch hex (`0x7f000001`) or decimal integer (`2130706433`) IPv4 obfuscation
    try:
        if stripped.lower().startswith("0x"):
            as_int = int(stripped, 16)
        elif stripped.isdigit():
            as_int = int(stripped, 10)
        else:
            return None
        if 0 <= as_int <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(as_int)
    except ValueError:
        return None
    return None


async def default_async_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve `hostname` using the running asyncio event loop's `getaddrinfo`."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SsrfViolationError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0]).split("%", 1)[0]  # strip IPv6 zone index if present
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise SsrfViolationError(f"DNS resolution returned no IPs for host '{hostname}'")
    return ips


async def inspect_outbound_url(
    url: str,
    config: UrlGuardConfig,
    *,
    dns_resolver: DnsResolver | None = None,
) -> None:
    """Validate `url` against HTTPS, SSRF IP checks, domain allowlist, and DNS resolution."""
    if not isinstance(url, str) or not url.strip():
        raise SsrfViolationError("URL must be a non-empty string")

    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()

    allowed_schemes = {"https"} if config.require_https else {"https", "http"}
    if scheme not in allowed_schemes:
        expected = "https" if config.require_https else "http/https"
        raise SsrfViolationError(
            f"URL scheme '{scheme or '<empty>'}' is forbidden (expected {expected})"
        )

    if parsed.username is not None or parsed.password is not None:
        raise SsrfViolationError("Embedded credentials in URL are forbidden")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SsrfViolationError("URL must contain a valid hostname")

    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".internal"):
        raise SsrfViolationError(f"SSRF blocked: internal/localhost hostname '{hostname}'")

    # 1. Immediately catch literal/hex/integer IPs (e.g. `169.254.169.254`, `0x7f000001`, `::1`)
    literal_ip = _try_parse_literal_or_int_ip(hostname)
    if literal_ip is not None:
        _validate_public_ip(str(literal_ip), context_host=hostname)

    # 2. Enforce domain allowlist
    allowed_domains = {d.lower() for d in config.allowed_domains}
    if hostname not in allowed_domains:
        raise SsrfViolationError(
            f"Domain '{hostname}' is not in allowed_domains {sorted(allowed_domains)}"
        )

    # 3. Resolve DNS and verify EVERY resolved IP is a public global address
    port = parsed.port or (443 if scheme == "https" else 80)
    resolver = dns_resolver or default_async_dns_resolver
    resolved_ips = await resolver(hostname, port)
    for ip_str in resolved_ips:
        _validate_public_ip(ip_str, context_host=hostname)
