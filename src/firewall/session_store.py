"""Redis Ephemeral Session Cache & Instant Token Revocation (`EX TTL`).

Provides:
1. Short-lived session caching (`SET session:<token_sha256> <json> EX <ttl>`) so repeated
   tool calls skip cryptographic verification / IdP lookups while never outliving `jwt.exp`.
2. Instant token revocation (`SET revoked:<jti> "1" EX <remaining_ttl>`) checked on EVERY
   request (including cache hits) so compromised tokens die in 0ms and self-clean from RAM.
3. Fail-Closed outage handling: any `RedisError` raises `SecurityBackendError`, blocking
   tool execution rather than silently bypassing revocation checks.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import time
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

from firewall.auth import (
    AuthError,
    IdentityContext,
    extract_bearer_token,
    verify_access_token,
)

DEFAULT_SESSION_TTL_SECONDS = 60
DEFAULT_REVOCATION_TTL_SECONDS = 3600


class SecurityBackendError(Exception):
    """Raised when Redis is unreachable or errors out (triggers Fail-Closed denial)."""


class RedisSessionStore:
    """Manages ephemeral `EX` session caching and instant `jti` revocation in Redis."""

    def __init__(
        self,
        redis_client: Redis,
        *,
        session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
        jwt_secret: str | None = None,
    ) -> None:
        self.redis = redis_client
        self.session_ttl_seconds = max(1, int(session_ttl_seconds))
        self.jwt_secret = jwt_secret
        self.cache_hits = 0
        self.cache_misses = 0

    @staticmethod
    def session_key(raw_token: str) -> str:
        """Bind session cache key to SHA-256 of the exact signed JWT string.

        Why hash the full signed JWT instead of using unverified `jti`?
        If we keyed by `jti` before checking the signature, an attacker could craft an
        unsigned fake JWT with Alice's `jti` and hit Alice's cached session! Hashing the
        exact signed token guarantees any tampered byte produces a cache miss.
        """
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()[:32]
        return f"session:{digest}"

    @staticmethod
    def revoked_key(jti: str) -> str:
        """Key used to mark a specific JWT ID (`jti`) as revoked."""
        return f"revoked:{jti}"

    async def authenticate(
        self,
        authorization_header: str | None,
        *,
        agent_header: str | None = None,
    ) -> IdentityContext:
        """Authenticate a Bearer token using Redis `EX` cache + `revoked:<jti>` check."""
        raw_token = extract_bearer_token(authorization_header)
        cache_key = self.session_key(raw_token)
        now = int(time.time())

        try:
            cached_raw = await self.redis.get(cache_key)
            if cached_raw is not None:
                data: dict[str, Any] = json.loads(cached_raw)
                base_identity = IdentityContext(**data)
                if base_identity.exp <= now:
                    raise AuthError("Token has expired")

                # Always check revocation EVEN on a cache hit so revocation is instant!
                if await self.redis.exists(self.revoked_key(base_identity.jti)):
                    raise AuthError(f"Token '{base_identity.jti}' has been revoked")

                self.cache_hits += 1
            else:
                self.cache_misses += 1
                # Full cryptographic HS256 signature & claim verification
                base_identity = verify_access_token(
                    raw_token,
                    secret=self.jwt_secret,
                    agent_header=None,
                )

                # Check if this `jti` was revoked before caching
                if await self.redis.exists(self.revoked_key(base_identity.jti)):
                    raise AuthError(f"Token '{base_identity.jti}' has been revoked")

                # Never let the Redis cache outlive the JWT's own `exp` timestamp!
                remaining_jwt_life = base_identity.exp - now
                if remaining_jwt_life > 0:
                    effective_ttl = min(self.session_ttl_seconds, remaining_jwt_life)
                    await self.redis.set(
                        cache_key,
                        json.dumps(dataclasses.asdict(base_identity)),
                        ex=effective_ttl,
                    )
        except RedisError as exc:
            raise SecurityBackendError(f"Security backend unavailable: {exc}") from exc

        if agent_header and agent_header.strip():
            return dataclasses.replace(base_identity, agent_id=agent_header.strip())
        return base_identity

    async def revoke_token(
        self,
        jti: str,
        *,
        ttl_seconds: int = DEFAULT_REVOCATION_TTL_SECONDS,
    ) -> int:
        """Mark `jti` as revoked in Redis with `EX` auto-expiration."""
        clean_jti = jti.strip()
        if not clean_jti:
            raise ValueError("jti must be a non-empty string")

        effective_ttl = max(1, int(ttl_seconds))
        try:
            await self.redis.set(self.revoked_key(clean_jti), "1", ex=effective_ttl)
        except RedisError as exc:
            raise SecurityBackendError(f"Security backend unavailable: {exc}") from exc
        return effective_ttl

    async def is_revoked(self, jti: str) -> bool:
        """Check whether `jti` is currently on the Redis revocation list."""
        try:
            return bool(await self.redis.exists(self.revoked_key(jti.strip())))
        except RedisError as exc:
            raise SecurityBackendError(f"Security backend unavailable: {exc}") from exc
