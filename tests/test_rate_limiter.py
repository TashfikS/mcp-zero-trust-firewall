"""Atomic Sliding-Window Rate Limiter (Redis `ZSET` + Lua).

Verifies:
1. Zero TOCTOU race conditions: Firing 12 simultaneous `asyncio.gather` calls against a
   `5 req/60s` limit allows EXACTLY 5 and blocks EXACTLY 7 (even in the same millisecond!).
2. Multi-tenant noisy-neighbor isolation: Exhausting `acme`'s quota on `run_sql` has zero
   impact on `globex`'s quota, and blocked calls do NOT bloat the `ZSET`.
3. True sliding window & `PEXPIRE` self-cleaning: After `window_seconds` elapses, old entries
   slide out, idle Redis keys auto-evict, and new calls succeed again.
4. Fail-Closed: If Redis `eval` fails mid-request, `on_call_tool` denies execution.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from redis.exceptions import ConnectionError as RedisConnectionError

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.auth import mint_access_token
from firewall.main import create_app
from firewall.middleware import FirewallMiddleware

TEST_SECRET = "test-rate-limiter-test-secret-key-32bytes!!"


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_company.db"
    init_demo_db(db_file)
    monkeypatch.setenv("DEMO_DB_PATH", str(db_file))
    return db_file


@pytest.fixture()
async def fake_redis() -> fakeredis.aioredis.FakeRedis:
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


def _make_transport(app: FastAPI, bearer_token: str) -> StreamableHttpTransport:
    return StreamableHttpTransport(
        url="http://firewall/mcp",
        headers={"Authorization": f"Bearer {bearer_token}"},
        httpx_client_factory=lambda **kwargs: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kwargs.items() if k != "transport"},
        ),
    )


async def test_atomic_concurrent_burst_has_zero_toctou_leak(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Blast 12 concurrent calls against a `5/60s` limit -> EXACTLY 5 pass, 7 fail."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        rate_limit_max_requests=5,
        rate_limit_window_seconds=60.0,
    )
    fw: FirewallMiddleware = app.state.firewall_middleware
    acme_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="analyst",
        jti="tok_burst",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, acme_token)) as client:
            # Prime tool schema once via `list_tools` so all 12 `call_tool` coroutines
            # hit `on_call_tool` simultaneously.
            await client.list_tools()

            outcomes = await asyncio.gather(
                *[
                    client.call_tool("run_sql", {"query": "SELECT 1"})
                    for _ in range(12)
                ],
                return_exceptions=True,
            )

    successes = [o for o in outcomes if not isinstance(o, BaseException)]
    failures = [o for o in outcomes if isinstance(o, ToolError)]

    assert len(successes) == 5
    assert len(failures) == 7
    assert all("Rate limit exceeded for tenant 'acme'" in str(err) for err in failures)

    # Rejected calls must NOT be added to the ZSET (count stays capped at 5)
    assert await fake_redis.zcard("rl:acme:run_sql") == 5

    call_records = [r for r in fw.records if r.operation == "tools/call"]
    assert sum(1 for r in call_records if r.decision == "ALLOW") == 5
    assert sum(1 for r in call_records if r.decision == "DENY") == 7


async def test_multi_tenant_noisy_neighbor_isolation(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Exhausting `acme`'s quota (`3/60s`) must NOT throttle `globex`."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        rate_limit_max_requests=3,
        rate_limit_window_seconds=60.0,
    )
    acme_token = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )
    globex_token = mint_access_token(
        user_id="bob", tenant_id="globex", role="intern", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, acme_token)) as acme_client:
            for _ in range(3):
                await acme_client.call_tool("run_sql", {"query": "SELECT 1"})

            # 4th call for `acme` is blocked
            with pytest.raises(ToolError, match="Rate limit exceeded for tenant 'acme'"):
                await acme_client.call_tool("run_sql", {"query": "SELECT 1"})

        # Meanwhile, `globex` has its own isolated `rl:globex:run_sql` ZSET and succeeds!
        async with Client(_make_transport(app, globex_token)) as globex_client:
            res = await globex_client.call_tool("run_sql", {"query": "SELECT 1"})
            assert "ok" in res.content[0].text


async def test_sliding_window_recovery_and_pexpire_cleanup(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """After the `0.4s` window slides past old calls, key self-cleans and quota recovers."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        rate_limit_max_requests=2,
        rate_limit_window_seconds=0.4,
    )
    token = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, token)) as client:
            await client.call_tool("run_sql", {"query": "SELECT 1"})
            await client.call_tool("run_sql", {"query": "SELECT 1"})

            with pytest.raises(ToolError, match="Retry in"):
                await client.call_tool("run_sql", {"query": "SELECT 1"})

            # Wait for the 400ms sliding window + PEXPIRE to elapse
            await asyncio.sleep(0.5)
            assert await fake_redis.exists("rl:acme:run_sql") == 0

            # Quota has cleanly recovered!
            await client.call_tool("run_sql", {"query": "SELECT 1"})
            assert await fake_redis.zcard("rl:acme:run_sql") == 1


async def test_rate_limiter_fails_closed_on_redis_eval_failure(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If Redis `eval` errors out during rate-limit check, tool execution must Fail-Closed."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        rate_limit_max_requests=5,
        rate_limit_window_seconds=60.0,
    )
    fw: FirewallMiddleware = app.state.firewall_middleware
    token = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )

    async def broken_eval(*args: object, **kwargs: object) -> object:
        raise RedisConnectionError("Redis connection dropped mid-request")

    monkeypatch.setattr(fake_redis, "eval", broken_eval)

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, token)) as client:
            with pytest.raises(ToolError, match="Security backend unavailable"):
                await client.call_tool("run_sql", {"query": "DROP TABLE orders;"})

    call_records = [r for r in fw.records if r.operation == "tools/call"]
    assert len(call_records) == 1
    assert call_records[0].decision == "DENY"
