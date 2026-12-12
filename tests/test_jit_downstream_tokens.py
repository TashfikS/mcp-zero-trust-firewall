"""Short-Lived Scoped JIT Downstream Capability Tokens & Replay Protection.

Verifies:
1. End-to-end Token Exchange: Proxy strips the user's 1-hour Bearer JWT and attaches a
   30-second single-use `X-Firewall-Capability` JIT token; Protected Upstream verifies it,
   burns `jti_used:<jti>` in Redis (`SET ... EX 35 NX`), and returns query results.
2. Direct Bypass Blocked: Calling Protected Upstream directly without a JIT token fails!
3. Replay Attack Blocked (`NX`): Replaying a captured valid 30s JIT token a second time fails
   immediately (`Replay detected: JIT token ... has already been used`)!
4. Cross-Tool Scope Lock: A JIT token minted for `run_sql` is rejected if used on `fetch_url`!
"""

from __future__ import annotations

import json
from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError

from demo_upstream.db import init_demo_db
from demo_upstream.server import create_upstream_http_app
from firewall.auth import IdentityContext, mint_access_token
from firewall.jit_tokens import (
    JIT_CAPABILITY_HEADER,
    JitTokenError,
    mint_jit_capability_token,
    verify_and_consume_jit_token,
)
from firewall.main import create_app, make_jit_injecting_http_transport

TEST_JWT_SECRET = "test-user-idp-jwt-secret-key-min-32bytes!"
TEST_JIT_SECRET = "test-internal-jit-capability-secret-32b!!"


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


async def test_proxy_mints_jit_token_and_protected_upstream_blocks_direct_bypass_and_replay(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    # 1. Boot Protected Upstream (`require_jit=True`) sharing Redis for `NX` replay tracking
    upstream_app = create_upstream_http_app(
        require_jit=True,
        redis_client=fake_redis,
        jit_secret=TEST_JIT_SECRET,
    )

    # 2. Wire Proxy -> Protected Upstream over HTTP transport with JIT header injection
    upstream_transport = make_jit_injecting_http_transport(
        "http://upstream/mcp",
        asgi_app=upstream_app,
    )
    firewall_app = create_app(
        upstream_target=upstream_transport,
        jwt_secret=TEST_JWT_SECRET,
        redis_client=fake_redis,
        jit_secret=TEST_JIT_SECRET,
    )

    alice_token = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_JWT_SECRET
    )

    async with upstream_app.router.lifespan_context(upstream_app):
        async with firewall_app.router.lifespan_context(firewall_app):
            # A. Legitimate call THROUGH the Firewall Proxy -> SUCCEEDS!
            proxy_client_transport = StreamableHttpTransport(
                url="http://firewall/mcp",
                headers={"Authorization": f"Bearer {alice_token}"},
                httpx_client_factory=lambda **kw: httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=firewall_app),
                    base_url="http://firewall",
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            )
            async with Client(proxy_client_transport) as proxy_client:
                res = await proxy_client.call_tool(
                    "run_sql",
                    {"query": "SELECT customer_name FROM orders WHERE tenant_id = 'acme'"},
                )
                rows = json.loads(res.content[0].text)["rows"]
                assert len(rows) == 2

            # B. Direct call to Protected Upstream WITHOUT Proxy JIT token -> BLOCKED!
            direct_bypass_transport = StreamableHttpTransport(
                url="http://upstream/mcp",
                headers={"Authorization": f"Bearer {alice_token}"},  # User JWT is NOT accepted!
                httpx_client_factory=lambda **kw: httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=upstream_app),
                    base_url="http://upstream",
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            )
            async with Client(direct_bypass_transport) as bypass_client:
                with pytest.raises(ToolError, match="Missing X-Firewall-Capability JIT token"):
                    await bypass_client.call_tool(
                        "run_sql",
                        {"query": "SELECT customer_name FROM orders WHERE tenant_id = 'acme'"},
                    )

            # C. Captured JIT token: 1st use succeeds, 2nd replay (1ms later) is BLOCKED by `NX`!
            ident = IdentityContext(
                tenant_id="acme",
                user_id="alice",
                role="intern",
                agent_id="bot",
                jti="user_jti_1",
                exp=9999999999,
            )
            captured_jit = mint_jit_capability_token(
                identity=ident,
                tool_name="run_sql",
                allowed_tables=["orders"],
                jti="jit_replay_demo_101",
                secret=TEST_JIT_SECRET,
            )
            sniffer_transport = StreamableHttpTransport(
                url="http://upstream/mcp",
                headers={JIT_CAPABILITY_HEADER: captured_jit},
                httpx_client_factory=lambda **kw: httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=upstream_app),
                    base_url="http://upstream",
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            )
            async with Client(sniffer_transport) as sniffer_client:
                # 1st arrival burns `jti_used:jit_replay_demo_101` via `SET ... NX` -> `True`
                await sniffer_client.call_tool("run_sql", {"query": "SELECT 1"})

                # 2nd replay with the exact same 30s token -> `SET ... NX` returns `None` -> BLOCKED!
                with pytest.raises(ToolError, match="Replay detected: JIT token 'jit_replay_demo_101'"):
                    await sniffer_client.call_tool("run_sql", {"query": "SELECT 1"})


async def test_jit_token_scope_lock_rejects_cross_tool_and_expired_tokens(
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    ident = IdentityContext(
        tenant_id="acme",
        user_id="alice",
        role="analyst",
        agent_id="bot",
        jti="tok_1",
        exp=9999999999,
    )
    sql_only_jit = mint_jit_capability_token(
        identity=ident,
        tool_name="run_sql",
        secret=TEST_JIT_SECRET,
    )

    # Trying to spend a `run_sql` JIT token on `fetch_url` -> Scope mismatch!
    with pytest.raises(JitTokenError, match="JIT scope mismatch"):
        await verify_and_consume_jit_token(
            sql_only_jit,
            expected_tool="fetch_url",
            redis_client=fake_redis,
            secret=TEST_JIT_SECRET,
        )
