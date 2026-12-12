"""Redis Ephemeral Session Cache, Instant `jti` Revocation & Fail-Closed Outage.

Verifies:
1. Cache MISS -> cryptographic verify -> `SET session:<sha256> ... EX <ttl>` -> subsequent
   calls hit Redis cache (`cache_hits` increments) and TTL never outlives `jwt.exp`.
2. Forged/tampered JWT reusing a cached `jti` misses the SHA-256 session key and is blocked.
3. `POST /admin/revoke/{jti}` enforces `role == "admin"` (`403` for non-admins) and kills
   an already-cached active token in `0ms` across `call_tool`, `list_tools`, and `/whoami`.
4. Short `EX` TTL (`1s`) automatically evicts expired session keys from Redis.
5. Fail-Closed: When Redis is unreachable (`ConnectionError` / dead port), valid JWT calls
   are denied (`503` on HTTP, `ToolError` / `MCPError` on MCP) instead of bypassing revocation.
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from redis.exceptions import ConnectionError as RedisConnectionError

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.auth import mint_access_token
from firewall.main import create_app
from firewall.middleware import FirewallMiddleware
from firewall.session_store import RedisSessionStore

TEST_SECRET = "test-redis-session-test-secret-key-32bytes!!"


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


async def test_session_cache_miss_then_hit_and_ttl_clamping(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Call #1 should be a cache miss and clamp `EX` TTL to `min(60, jwt_ttl=25)`.
    Calls #2 and #3 should serve from Redis cache (`cache_hits == 2`).
    """
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        session_ttl_seconds=60,
    )
    # Token expires in 25s, which is shorter than session_ttl_seconds=60!
    alice_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        jti="tok_cache_test",
        ttl_seconds=25,
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        store: RedisSessionStore = app.state.session_store
        async with Client(_make_transport(app, alice_token)) as client:
            # First MCP operation (`tools/list`) -> Cache MISS (runs JWT crypto & caches in Redis)
            await client.list_tools()
            assert (store.cache_misses, store.cache_hits) == (1, 0)

            # Verify Redis `EX` TTL was clamped to <= 25s (never outliving JWT `exp`!)
            key = RedisSessionStore.session_key(alice_token)
            ttl = await fake_redis.ttl(key)
            assert 1 <= ttl <= 25

            # Subsequent tool calls hit Redis in <1ms without re-running JWT crypto
            await client.call_tool("run_sql", {"query": "SELECT count(*) FROM orders"})
            await client.call_tool("run_sql", {"query": "SELECT count(*) FROM orders"})
            assert (store.cache_misses, store.cache_hits) == (1, 2)


async def test_tampered_jwt_sharing_cached_jti_cannot_hijack_cache(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Prove SHA-256 session keys stop an attacker from reusing a cached `jti` with edited claims."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
    )
    alice_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        jti="tok_shared_jti",
        secret=TEST_SECRET,
    )

    # Build a tampered JWT that keeps `jti="tok_shared_jti"` but changes `role` -> `"admin"`
    h, p, s = alice_token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    claims["role"] = "admin"
    tampered_p = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    tampered_token = f"{h}.{tampered_p}.{s}"

    async with app.router.lifespan_context(app):
        # Warm cache with Alice's honest token
        async with Client(_make_transport(app, alice_token)) as honest_client:
            await honest_client.call_tool("run_sql", {"query": "SELECT 1"})

        # Attacker sends tampered token with same `jti` -> cache miss -> signature rejected!
        async with Client(_make_transport(app, tampered_token)) as attacker_client:
            with pytest.raises(ToolError, match="Invalid token signature"):
                await attacker_client.call_tool("run_sql", {"query": "SELECT 1"})


async def test_admin_revoke_kills_cached_token_instantly_and_blocks_non_admin(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Revoking `tok_99` must block non-admins (403) and kill `tok_99` immediately on next call."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        session_ttl_seconds=60,
    )
    alice_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        jti="tok_99",
        secret=TEST_SECRET,
    )
    admin_token = mint_access_token(
        user_id="sec_admin",
        tenant_id="acme",
        role="admin",
        jti="tok_admin_1",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        # 1. Alice uses `tok_99` successfully (session is now cached in Redis for 60s)
        async with Client(_make_transport(app, alice_token)) as alice_client:
            await alice_client.call_tool("run_sql", {"query": "SELECT 1"})

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://firewall",
            ) as http_client:
                # 2. Intern trying to revoke a token -> 403 Forbidden!
                forbidden = await http_client.post(
                    "/admin/revoke/tok_99",
                    headers={"Authorization": f"Bearer {alice_token}"},
                )
                assert forbidden.status_code == 403

                # 3. Admin revokes `tok_99` with EX TTL = 120s -> 200 OK!
                revoked = await http_client.post(
                    "/admin/revoke/tok_99?ttl_seconds=120",
                    headers={"Authorization": f"Bearer {admin_token}"},
                )
                assert revoked.status_code == 200
                assert revoked.json()["status"] == "revoked"
                assert 1 <= await fake_redis.ttl("revoked:tok_99") <= 120

                # 4. `/whoami` with `tok_99` is immediately 401 Unauthorized!
                whoami_resp = await http_client.get(
                    "/whoami",
                    headers={"Authorization": f"Bearer {alice_token}"},
                )
                assert whoami_resp.status_code == 401
                assert "revoked" in whoami_resp.json()["detail"]

            # 5. Alice's next `call_tool` AND `list_tools` fail immediately (0ms delay)!
            with pytest.raises(ToolError, match="Token 'tok_99' has been revoked"):
                await alice_client.call_tool("run_sql", {"query": "SELECT 1"})

            with pytest.raises(MCPError, match="Token 'tok_99' has been revoked"):
                await alice_client.list_tools()


async def test_short_ex_ttl_auto_evicts_cached_session(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Verify `EX 1` auto-deletes `session:<hash>` from Redis after 1 second."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=fake_redis,
        session_ttl_seconds=1,
    )
    token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        jti="tok_short_ttl",
        ttl_seconds=300,
        secret=TEST_SECRET,
    )
    key = RedisSessionStore.session_key(token)

    async with app.router.lifespan_context(app):
        store: RedisSessionStore = app.state.session_store
        async with Client(_make_transport(app, token)) as client:
            await client.call_tool("run_sql", {"query": "SELECT 1"})
            assert await fake_redis.get(key) is not None
            assert store.cache_misses == 1

            # Wait for Redis `EX 1` TTL to expire naturally
            await asyncio.sleep(1.15)
            assert await fake_redis.get(key) is None

            # Token itself is still valid (300s), so next call re-verifies & re-caches
            await client.call_tool("run_sql", {"query": "SELECT 1"})
            assert store.cache_misses == 2


async def test_redis_outage_fails_closed(isolated_db: Path) -> None:
    """When Redis is down/unreachable, the firewall MUST Fail-Closed (never bypass checks)."""

    class BrokenRedis:
        async def get(self, *args: object, **kwargs: object) -> None:
            raise RedisConnectionError("Connection refused: Redis is down")

        async def exists(self, *args: object, **kwargs: object) -> int:
            raise RedisConnectionError("Connection refused: Redis is down")

    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_policy=False,
        redis_client=BrokenRedis(),  # type: ignore[arg-type]
    )
    fw: FirewallMiddleware = app.state.firewall_middleware
    valid_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="admin",
        jti="tok_outage",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        # 1. HTTP REST endpoint returns 503 Service Unavailable
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
        ) as http_client:
            resp = await http_client.get(
                "/whoami",
                headers={"Authorization": f"Bearer {valid_token}"},
            )
            assert resp.status_code == 503
            assert "Security backend unavailable" in resp.json()["detail"]

        # 2. MCP `call_tool` and `list_tools` Fail-Closed and record DENY
        async with Client(_make_transport(app, valid_token)) as mcp_client:
            with pytest.raises(ToolError, match="Security backend unavailable"):
                await mcp_client.call_tool("run_sql", {"query": "DROP TABLE orders;"})

            with pytest.raises(MCPError, match="Security backend unavailable"):
                await mcp_client.list_tools()

    assert len(fw.records) == 2
    assert all(r.decision == "DENY" for r in fw.records)
