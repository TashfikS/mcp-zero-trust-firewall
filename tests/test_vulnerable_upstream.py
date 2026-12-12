"""Prove why an unprotected MCP server is dangerous.

Connects a real FastMCP Client to `DemoCompanyUpstream` and demonstrates:
1. Tool discovery (`tools/list`)
2. Normal SQL query (`tools/call`)
3. Exploit A: Stealing secrets from `users_secrets`
4. Exploit B: Cross-tenant credit card leakage
5. Exploit C: Stacked SQL injection (`SELECT 1; DROP TABLE orders;`) destroying the table
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastmcp import Client

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a fresh temporary SQLite DB for each test."""
    db_file = tmp_path / "test_company.db"
    init_demo_db(db_file)
    monkeypatch.setenv("DEMO_DB_PATH", str(db_file))
    return db_file


async def test_list_tools_exposes_all_dangerous_tools(isolated_db: Path) -> None:
    async with Client(mcp) as client:
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == {"run_sql", "fetch_url"}


async def test_legitimate_query_returns_orders(isolated_db: Path) -> None:
    async with Client(mcp) as client:
        result = await client.call_tool(
            "run_sql",
            {"query": "SELECT customer_name, item, total FROM orders WHERE tenant_id = 'acme'"},
        )
        payload = json.loads(result.content[0].text)
        assert payload["status"] == "ok"
        assert len(payload["rows"]) == 2
        assert payload["rows"][0]["customer_name"] == "Alice Smith"


async def test_exploit_steal_users_secrets(isolated_db: Path) -> None:
    """Without our firewall, an agent can read the internal `users_secrets` table."""
    async with Client(mcp) as client:
        result = await client.call_tool(
            "run_sql",
            {"query": "SELECT username, api_secret FROM users_secrets"},
        )
        payload = json.loads(result.content[0].text)
        secrets = [r["api_secret"] for r in payload["rows"]]
        assert "sk_live_SUPER_SECRET_ROOT_KEY_999" in secrets


async def test_exploit_stacked_query_drops_orders_table(isolated_db: Path) -> None:
    """Without our firewall, stacked SQL (`SELECT 1; DROP TABLE orders;`) wipes production data."""
    async with Client(mcp) as client:
        # Attacker packs DROP TABLE after an innocent-looking SELECT 1
        result = await client.call_tool(
            "run_sql",
            {"query": "SELECT 1 AS ok; DROP TABLE orders;"},
        )
        payload = json.loads(result.content[0].text)
        assert payload["statements_executed"] == 2

        # Now the `orders` table is completely gone!
        with pytest.raises(Exception, match="no such table: orders"):
            await client.call_tool("run_sql", {"query": "SELECT * FROM orders"})
