"""Agent-to-Agent (A2A) Permission Intersection (`user ∩ agent`).

Verifies Confused-Deputy Escalation Prevention:
1. Low-privilege human (`intern`, tools=`{"run_sql"}`) invokes a high-privilege orchestrator
   agent (`X-Agent-Role: admin`, tools=`{"run_sql", "fetch_url"}`):
   - `tools/list` returns ONLY `["run_sql"]` (`intern ∩ admin`).
   - `tools/call fetch_url` is BLOCKED (cannot borrow agent's higher privileges!).
   - `tools/call run_sql` ALSO enforces the intersection of parameter rules: `intern`'s
     `denied_columns: ["credit_card"]` & `require_tenant_filter: true` remain enforced even
     though `admin` has no column or tenant restrictions!
2. High-privilege human (`admin`) invokes a restricted sub-agent (`X-Agent-Role: intern`):
   - Sub-agent is still capped at `admin ∩ intern = {"run_sql"}` (`fetch_url` blocked via A2A!).
"""

from __future__ import annotations

import json
from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.auth import mint_access_token
from firewall.main import create_app

TEST_SECRET = "test-a2a-permission-intersection-32bytes!"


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


def _transport(app: FastAPI, token: str, *, agent_role: str) -> StreamableHttpTransport:
    return StreamableHttpTransport(
        url="http://firewall/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Agent-Role": agent_role,
        },
        httpx_client_factory=lambda **kw: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kw.items() if k != "transport"},
        ),
    )


async def test_intern_cannot_escalate_privileges_via_admin_agent(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
    )
    intern_tok = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        # Human = `intern`, Acting Agent = `admin` -> Effective = `intern ∩ admin`
        async with Client(_transport(app, intern_tok, agent_role="admin")) as client:
            tools = await client.list_tools()
            assert [t.name for t in tools] == ["run_sql"]

            # 1. Calling `fetch_url` (allowed for `admin`, denied for `intern`) -> BLOCKED!
            with pytest.raises(ToolError, match="role 'intern' is not authorized"):
                await client.call_tool("fetch_url", {"url": "https://api.github.com/zen"})

            # 2. Querying `credit_card` (allowed for `admin`, denied for `intern`) -> BLOCKED!
            with pytest.raises(ToolError, match="Column 'credit_card' is restricted"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT credit_card FROM orders WHERE tenant_id = 'acme'"},
                )

            # 3. Safe query within `intern ∩ admin` scope -> ALLOWED!
            res = await client.call_tool(
                "run_sql",
                {"query": "SELECT customer_name, total FROM orders WHERE tenant_id = 'acme'"},
            )
            assert len(json.loads(res.content[0].text)["rows"]) == 2


async def test_admin_delegating_to_intern_subagent_is_narrowed_to_subagent_scope(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
    )
    admin_tok = mint_access_token(
        user_id="root", tenant_id="acme", role="admin", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        # Human = `admin`, Acting Sub-Agent = `intern` -> Effective = `admin ∩ intern`
        async with Client(_transport(app, admin_tok, agent_role="intern")) as client:
            tools = await client.list_tools()
            assert [t.name for t in tools] == ["run_sql"]

            with pytest.raises(
                ToolError,
                match="delegated agent role 'intern' is not authorized for tool 'fetch_url'",
            ):
                await client.call_tool("fetch_url", {"url": "https://api.github.com/zen"})
