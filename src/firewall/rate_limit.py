"""Atomic Sliding-Window Rate Limiter (Redis `ZSET` + Lua).

Protects upstream MCP tools and databases from runaway / looping AI agents using an
atomic Redis Lua script over a Sorted Set (`ZSET`) keyed by `rl:<tenant_id>:<tool_name>`.

Why Lua + `ZSET`?
1. Zero TOCTOU race conditions: `prune old + count + insert new + set TTL` executes as a
   single atomic operation inside Redis's single-threaded event loop, even if 50 async
   agent coroutines fire at the exact same millisecond.
2. True sliding window: Unlike fixed 1-minute counters (which allow 2x traffic bursts across
   minute boundaries like `12:00:59` and `12:01:01`), a `ZSET` always inspects the exact
   trailing `window_ms` milliseconds.
3. Self-cleaning RAM: `PEXPIRE` auto-evicts idle rate-limit keys after `window_ms`.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import RedisError

from firewall.session_store import SecurityBackendError

DEFAULT_RATE_LIMIT_MAX_REQUESTS = 30
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60.0

# Atomic Redis Lua script:
# KEYS[1] = "rl:<tenant_id>:<tool_name>"
# ARGV[1] = current timestamp in ms (`now_ms`)
# ARGV[2] = sliding window length in ms (`window_ms`)
# ARGV[3] = max allowed requests inside window (`max_requests`)
# ARGV[4] = unique request member (`"<now_ms>:<random_hex>"`)
#
# Returns `{allowed (1|0), current_count, retry_after_ms}`
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_requests = tonumber(ARGV[3])
local member = ARGV[4]

local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)

if current >= max_requests then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after_ms = window_ms
    if #oldest >= 2 then
        retry_after_ms = math.max(1, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    return {0, current, retry_after_ms}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, current + 1, 0}
"""


class RateLimitError(Exception):
    """Raised when a tenant exceeds the sliding-window rate limit for a tool."""

    def __init__(self, message: str, *, retry_after_seconds: float) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of an atomic sliding-window rate-limit check."""

    allowed: bool
    current_count: int
    limit: int
    remaining: int
    retry_after_seconds: float


class RedisSlidingWindowRateLimiter:
    """Per-tenant, per-tool atomic sliding-window rate limiter backed by Redis Lua."""

    def __init__(
        self,
        redis_client: Redis,
        *,
        max_requests: int = DEFAULT_RATE_LIMIT_MAX_REQUESTS,
        window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")

        self.redis = redis_client
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self.window_ms = max(1, int(round(self.window_seconds * 1000)))

    @staticmethod
    def bucket_key(tenant_id: str, tool_name: str) -> str:
        """Build isolated rate-limit key per `(tenant_id, tool_name)`."""
        return f"rl:{tenant_id}:{tool_name}"

    async def check_and_consume(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        max_requests_override: int | None = None,
    ) -> RateLimitDecision:
        """Atomically check quota and record 1 call if under limit.

        Raises `SecurityBackendError` if Redis fails (Fail-Closed).
        """
        limit = (
            int(max_requests_override)
            if max_requests_override is not None
            else self.max_requests
        )
        key = self.bucket_key(tenant_id, tool_name)
        now_ms = int(time.time() * 1000)

        # Unique member ensures two concurrent requests in the exact same millisecond
        # do NOT overwrite each other inside the Redis ZSET!
        unique_member = f"{now_ms}:{uuid.uuid4().hex[:12]}"

        try:
            raw_result = await self.redis.eval(  # type: ignore[misc]
                SLIDING_WINDOW_LUA,
                1,
                key,
                now_ms,
                self.window_ms,
                limit,
                unique_member,
            )
        except RedisError as exc:
            raise SecurityBackendError(f"Security backend unavailable: {exc}") from exc

        allowed_flag, count, retry_ms = (
            int(raw_result[0]),
            int(raw_result[1]),
            int(raw_result[2]),
        )
        allowed = allowed_flag == 1
        remaining = max(0, limit - count) if allowed else 0
        retry_after_seconds = 0.0 if allowed else round(retry_ms / 1000.0, 3)

        return RateLimitDecision(
            allowed=allowed,
            current_count=count,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after_seconds,
        )

    async def enforce(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        max_requests_override: int | None = None,
    ) -> RateLimitDecision:
        """Check rate limit and raise `RateLimitError` when exceeded."""
        decision = await self.check_and_consume(
            tenant_id=tenant_id,
            tool_name=tool_name,
            max_requests_override=max_requests_override,
        )
        if not decision.allowed:
            raise RateLimitError(
                f"Rate limit exceeded for tenant '{tenant_id}' on tool '{tool_name}' "
                f"({decision.limit}/{self.window_seconds:g}s). "
                f"Retry in {decision.retry_after_seconds:.2f}s",
                retry_after_seconds=decision.retry_after_seconds,
            )
        return decision
