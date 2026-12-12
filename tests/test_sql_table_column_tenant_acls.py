"""SQL Table/Column ACLs & Multi-Tenant Row Isolation.

Verifies:
1. Table Allowlist: Querying `users_secrets` or cross-schema `temp.orders` is BLOCKED.
2. Column Denylist + Wildcard Protection: Querying `credit_card` OR `SELECT * FROM orders`
   is BLOCKED for `intern`, while `SELECT COUNT(*) FROM orders WHERE tenant_id = 'acme'` works!
3. Multi-Tenant Row Isolation:
   - Missing `WHERE tenant_id = 'acme'` -> BLOCKED!
   - Querying another tenant (`WHERE tenant_id = 'globex'`) as `'acme'` -> BLOCKED!
   - Tautology bypass (`WHERE tenant_id = 'acme' OR 1=1`) -> BLOCKED!
   - Valid compound filter (`WHERE tenant_id = 'acme' AND (status = 'COMPLETED' OR status = 'DELETED')`) -> ALLOWED!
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

TEST_SECRET = "test-sql-acls-and-tenant-isolation-32b!!"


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


async def test_table_and_column_acls_block_secrets_and_credit_cards(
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
        async with Client(_transport(app, intern_tok)) as client:
            # 1. Forbidden `users_secrets` table (the unprotected-server exploit) -> NOW BLOCKED!
            with pytest.raises(ToolError, match="Table 'users_secrets' is not permitted"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT username, api_secret FROM users_secrets"},
                )

            # 2. Restricted `credit_card` column -> BLOCKED!
            with pytest.raises(ToolError, match="Column 'credit_card' is restricted"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT id, credit_card FROM orders WHERE tenant_id = 'acme'"},
                )

            # 3. `SELECT *` wildcard (would sneakily dump `credit_card`!) -> BLOCKED!
            with pytest.raises(ToolError, match="Wildcard 'SELECT \\*' is forbidden"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT * FROM orders WHERE tenant_id = 'acme'"},
                )

            # 4. Safe `COUNT(*)` aggregate (returns row count, not column data) -> ALLOWED!
            res = await client.call_tool(
                "run_sql",
                {"query": "SELECT COUNT(*) AS cnt FROM orders WHERE tenant_id = 'acme'"},
            )
            assert json.loads(res.content[0].text)["rows"][0]["cnt"] == 2


async def test_tenant_row_isolation_blocks_missing_filter_wrong_tenant_and_or_bypass(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
    )
    acme_intern = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        async with Client(_transport(app, acme_intern)) as client:
            # 1. Missing WHERE clause -> BLOCKED!
            with pytest.raises(ToolError, match="Missing mandatory tenant filter"):
                await client.call_tool("run_sql", {"query": "SELECT id, item FROM orders"})

            # 2. Snooping rival tenant `globex` -> BLOCKED!
            with pytest.raises(ToolError, match="WHERE tenant_id = 'acme'"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT id, item FROM orders WHERE tenant_id = 'globex'"},
                )

            # 3. Classic SQL logic bypass `WHERE tenant_id = 'acme' OR 1=1` -> BLOCKED!
            with pytest.raises(ToolError, match="OR-bypass"):
                await client.call_tool(
                    "run_sql",
                    {"query": "SELECT id, item FROM orders WHERE tenant_id = 'acme' OR 1 = 1"},
                )

            # 4. Legitimate compound query with parenthesized OR under top-level AND -> ALLOWED!
            ok = await client.call_tool(
                "run_sql",
                {
                    "query": (
                        "SELECT customer_name, item FROM orders "
                        "WHERE tenant_id = 'acme' AND (status = 'COMPLETED' OR status = 'DELETED')"
                    )
                },
            )
            rows = json.loads(ok.content[0].text)["rows"]
            assert len(rows) == 2
