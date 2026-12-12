"""Outbound URL & SSRF Deep Payload Guardrail.

Verifies:
1. Cloud metadata IP (`https://169.254.169.254/latest/meta-data/`) is BLOCKED (`link_local`).
2. Hex-encoded loopback (`https://0x7f000001/admin`) and `localhost` are BLOCKED.
3. Non-HTTPS scheme (`http://api.github.com`) and `file:///etc/passwd` are BLOCKED.
4. Unapproved external domain (`https://evil.attacker.io/exfil`) is BLOCKED.
5. DNS rebinding (allowlisted domain resolving to `127.0.0.1` or `10.0.0.8`) is BLOCKED.
6. Allowlisted HTTPS domain resolving to a public IP (`140.82.121.6`) passes the guard!
"""

from __future__ import annotations

import pytest

from firewall.inspectors.url_ssrf import SsrfViolationError, inspect_outbound_url
from firewall.policy.schema import UrlGuardConfig


def _policy() -> UrlGuardConfig:
    return UrlGuardConfig(
        type="url_guard",
        allowed_domains=["api.github.com", "example.com"],
        require_https=True,
    )


@pytest.mark.parametrize(
    ("bad_url", "expected_match"),
    [
        ("http://169.254.169.254/latest/meta-data/", "scheme 'http' is forbidden"),
        ("https://169.254.169.254/latest/meta-data/", "SSRF blocked"),
        ("https://0x7f000001/secret", "SSRF blocked"),
        ("https://2130706433/secret", "SSRF blocked"),
        ("https://[::1]/secret", "SSRF blocked"),
        ("https://localhost:8001/mcp", "SSRF blocked"),
        ("file:///etc/passwd", "scheme 'file' is forbidden"),
        ("https://user:pass@api.github.com/zen", "Embedded credentials"),
        ("https://evil-exfil.attacker.com/steal", "not in allowed_domains"),
    ],
)
async def test_ssrf_schemes_literal_ips_and_unlisted_domains_are_blocked(
    bad_url: str,
    expected_match: str,
) -> None:
    async def _should_never_resolve(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    with pytest.raises(SsrfViolationError, match=expected_match):
        await inspect_outbound_url(bad_url, _policy(), dns_resolver=_should_never_resolve)


async def test_dns_rebinding_to_private_or_loopback_ip_is_blocked() -> None:
    """Even if hostname matches `allowed_domains`, resolving to `10.0.0.5` must be blocked!"""

    async def _rebind_to_private_ip(host: str, port: int) -> list[str]:
        return ["10.0.0.5"]

    with pytest.raises(SsrfViolationError, match="resolved to non-public IP '10.0.0.5'"):
        await inspect_outbound_url(
            "https://api.github.com/zen",
            _policy(),
            dns_resolver=_rebind_to_private_ip,
        )


async def test_valid_https_allowlisted_domain_with_public_ip_passes() -> None:
    async def _public_github_dns(host: str, port: int) -> list[str]:
        assert host == "api.github.com"
        assert port == 443
        return ["140.82.121.6"]

    await inspect_outbound_url(
        "https://api.github.com/zen",
        _policy(),
        dns_resolver=_public_github_dns,
    )
