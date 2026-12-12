"""Short-Lived Scoped Just-In-Time (JIT) Downstream Capability Tokens.

Implements Zero Standing Privileges (ZSP) & Token Exchange between Proxy and Upstream:
1. The Proxy strips the caller's long-lived (e.g. 1-hour) inbound JWT and mints a
   30-second, single-tool, resource-scoped `X-Firewall-Capability` JWT with a fresh `jti`.
2. The Upstream MCP Server rejects any tool call missing a valid JIT token, verifies
   `allowed_tool == tool_name`, and executes an atomic Redis `SET jti_used:<jti> "1" EX 35 NX`
   so every JIT token can be spent AT MOST ONCE (0ms replay protection!).
"""

from __future__ import annotations

import os
import time
import uuid
from contextvars import ContextVar
from typing import Any

import jwt
from redis.asyncio import Redis
from redis.exceptions import RedisError

from firewall.auth import IdentityContext

JIT_ALGORITHM = "HS256"
JIT_ISSUER = "mcp-zero-trust-firewall"
JIT_AUDIENCE = "mcp-upstream"
JIT_CAPABILITY_HEADER = "x-firewall-capability"
DEFAULT_JIT_TTL_SECONDS = 30
DEFAULT_DEV_JIT_SECRET = "dev-only-jit-downstream-capability-secret-32b!"

current_jit_token_var: ContextVar[str | None] = ContextVar(
    "current_jit_token", default=None
)


class JitTokenError(Exception):
    """Raised by Upstream when a downstream JIT capability token is missing, invalid, or replayed."""


def get_jit_secret(explicit_secret: str | None = None) -> str:
    return explicit_secret or os.environ.get("FIREWALL_JIT_SECRET", DEFAULT_DEV_JIT_SECRET)


def mint_jit_capability_token(
    *,
    identity: IdentityContext,
    tool_name: str,
    allowed_tables: list[str] | None = None,
    allowed_domains: list[str] | None = None,
    ttl_seconds: int = DEFAULT_JIT_TTL_SECONDS,
    jti: str | None = None,
    secret: str | None = None,
) -> str:
    """Mint a short-lived (default 30s), single-use downstream capability JWT."""
    now = int(time.time())
    scope: dict[str, Any] = {}
    if allowed_tables is not None:
        scope["tables"] = list(allowed_tables)
    if allowed_domains is not None:
        scope["domains"] = list(allowed_domains)

    payload: dict[str, Any] = {
        "iss": JIT_ISSUER,
        "aud": JIT_AUDIENCE,
        "sub": identity.user_id,
        "tenant_id": identity.tenant_id,
        "role": identity.role,
        "agent_id": identity.agent_id,
        "allowed_tool": tool_name,
        "scope": scope,
        "jti": jti or f"jit_{uuid.uuid4().hex[:16]}",
        "iat": now,
        "exp": now + max(1, int(ttl_seconds)),
    }
    return jwt.encode(payload, get_jit_secret(secret), algorithm=JIT_ALGORITHM)


async def verify_and_consume_jit_token(
    raw_token: str | None,
    *,
    expected_tool: str,
    redis_client: Redis | None,
    secret: str | None = None,
    replay_ttl_buffer_seconds: int = 5,
) -> dict[str, Any]:
    """Verify JIT token signature/expiry/tool-scope AND atomically burn `jti` via Redis `NX`."""
    if not raw_token or not raw_token.strip():
        raise JitTokenError("Missing X-Firewall-Capability JIT token (direct bypass forbidden)")

    if redis_client is None:
        raise JitTokenError("Upstream replay-protection Redis client is unavailable")

    try:
        payload: dict[str, Any] = jwt.decode(
            raw_token.strip(),
            get_jit_secret(secret),
            algorithms=[JIT_ALGORITHM],
            issuer=JIT_ISSUER,
            audience=JIT_AUDIENCE,
            options={"require": ["sub", "tenant_id", "allowed_tool", "jti", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise JitTokenError("JIT capability token has expired") from exc
    except jwt.InvalidSignatureError as exc:
        raise JitTokenError("Invalid JIT capability token signature") from exc
    except jwt.PyJWTError as exc:
        raise JitTokenError(f"Invalid JIT capability token: {exc}") from exc

    allowed_tool = payload.get("allowed_tool")
    if allowed_tool != expected_tool:
        raise JitTokenError(
            f"JIT scope mismatch: token minted for '{allowed_tool}', cannot run '{expected_tool}'"
        )

    jti = str(payload["jti"]).strip()
    if not jti:
        raise JitTokenError("JIT token missing valid jti")

    now = int(time.time())
    exp = int(payload["exp"])
    burn_ttl = max(1, (exp - now) + replay_ttl_buffer_seconds)

    try:
        # Atomic single-use check & mark: succeeds ONLY on the very first arrival!
        is_first_use = await redis_client.set(
            f"jti_used:{jti}",
            "1",
            ex=burn_ttl,
            nx=True,
        )
    except RedisError as exc:
        raise JitTokenError(f"Upstream Redis replay store unavailable: {exc}") from exc

    if not is_first_use:
        raise JitTokenError(f"Replay detected: JIT token '{jti}' has already been used")

    return payload
