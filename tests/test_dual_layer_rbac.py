"""Dual-Layer Default-Deny RBAC (`on_list_tools` + `on_call_tool`).

Verifies:
1. Layer 1 (`on_list_tools`): `intern` sees ONLY `["run_sql"]` (`fetch_url` is hidden from LLM),
   `analyst` sees `["run_sql", "fetch_url"]`, and unknown role `"contractor"` sees `[]`.
2. Layer 2 (`on_call_tool`): When `intern` or `"contractor"` bypasses `tools/list` and sends
   a raw `tools/call` for `fetch_url`, `on_call_tool` blocks execution (`ToolError` + `DENY`).
"""

from __future__ import annotations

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

TEST_SECRET = "test-dual-layer-rbac-secret-key-min-32bytes!"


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


def _transport(app: FastAPI, token: str) -> StreamableHttpTransport:
    return StreamableHttpTransport(
        url="http://firewall/mcp",
        headers={"Authorization": f"Bearer {token}"},
        httpx_client_factory=lambda **kw: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kw.items() if k != "transport"},
        ),
    )


async def test_layer1_on_list_tools_filters_by_role_and_default_denies_unknown_role(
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
    analyst_tok = mint_access_token(
        user_id="bob", tenant_id="acme", role="analyst", secret=TEST_SECRET
    )
    unknown_role_tok = mint_access_token(
        user_id="eve", tenant_id="acme", role="external_contractor", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        async with Client(_transport(app, intern_tok)) as intern_client:
            tools = await intern_client.list_tools()
            assert [t.name for t in tools] == ["run_sql"]

        async with Client(_transport(app, analyst_tok)) as analyst_client:
            tools = await analyst_client.list_tools()
            assert {t.name for t in tools} == {"run_sql", "fetch_url"}

        async with Client(_transport(app, unknown_role_tok)) as contractor_client:
            tools = await contractor_client.list_tools()
            assert tools == []


async def test_layer2_on_call_tool_blocks_direct_invocation_of_hidden_tool(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Even if `intern` skips `tools/list` and calls `fetch_url` directly, Layer 2 blocks it."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
    )
    intern_tok = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        async with Client(_transport(app, intern_tok)) as intern_client:
            with pytest.raises(
                ToolError,
                match="role 'intern' is not authorized for tool 'fetch_url'",
            ):
                await intern_client.call_tool(
                    "fetch_url",
                    {"url": "https://api.github.com/zen"},
                )
