"""SQL AST Inspector — Single Statement & Read-Only (`sqlglot`).

Verifies:
1. No regex false-positives: `WHERE status = 'DELETED'` string literal is ALLOWED!
2. Stacked multi-statement injection (`SELECT 1; DROP TABLE orders;`) is BLOCKED (`len != 1`).
3. Comment-obfuscated DDL (`DR/*sneaky*/OP TABLE orders`) is BLOCKED.
4. CTE write-smuggling (`WITH x AS (DELETE FROM orders RETURNING *) SELECT * FROM x`) is BLOCKED.
5. Dangerous DB functions (`pg_sleep(10)`, `load_extension(...)`) are BLOCKED.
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
from firewall.inspectors.sql_ast import SqlViolationError, inspect_sql_query
from firewall.main import create_app
from firewall.policy.schema import SqlGuardConfig

TEST_SECRET = "test-sql-ast-readonly-secret-key-32bytes!!"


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


async def test_deleted_string_literal_is_allowed_without_regex_false_positive(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
) -> None:
    """Naive regexes block `status = 'DELETED'`. Our AST parser knows it's a harmless literal!"""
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
            res = await client.call_tool(
                "run_sql",
                {
                    "query": (
                        "SELECT customer_name, item, status FROM orders "
                        "WHERE tenant_id = 'acme' AND status = 'DELETED'"
                    )
                },
            )
            payload = json.loads(res.content[0].text)
            assert len(payload["rows"]) == 1
            assert payload["rows"][0]["customer_name"] == "Bob Jones"


@pytest.mark.parametrize(
    ("attack_sql", "expected_error"),
    [
        (
            "SELECT id FROM orders WHERE tenant_id = 'acme'; DROP TABLE orders;",
            "Multi-statement",
        ),
        (
            "DROP/*comment*/TABLE orders",
            "Only read-only SELECT queries are allowed",
        ),
        (
            "DR/*comment*/OP TABLE orders",
            "Malformed SQL syntax",
        ),
        (
            "DELETE FROM orders WHERE tenant_id = 'acme'",
            "Only read-only SELECT queries are allowed",
        ),
        (
            "UPDATE orders SET total = 0 WHERE tenant_id = 'acme'",
            "Only read-only SELECT queries are allowed",
        ),
        (
            "-- comment only, no actual SQL",
            "Empty or comment-only SQL",
        ),
    ],
)
async def test_destructive_and_stacked_sql_attacks_are_blocked_end_to_end(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
    attack_sql: str,
    expected_error: str,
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
            with pytest.raises(ToolError, match=expected_error):
                await client.call_tool("run_sql", {"query": attack_sql})


def test_cte_write_smuggling_and_dangerous_functions_are_blocked_in_ast() -> None:
    """Test Postgres dialect CTE `WITH x AS (DELETE ...)` and `pg_sleep(30)` DoS attacks."""
    pg_cfg = SqlGuardConfig(
        type="sql_guard",
        dialect="postgres",
        allowed_tables=["orders"],
        require_tenant_filter=False,
    )

    with pytest.raises(SqlViolationError, match="Forbidden SQL write/admin operation in AST: Delete"):
        inspect_sql_query(
            "WITH deleted_rows AS (DELETE FROM orders RETURNING *) SELECT * FROM deleted_rows",
            pg_cfg,
        )

    with pytest.raises(SqlViolationError, match="Forbidden SQL function"):
        inspect_sql_query("SELECT pg_sleep(30) FROM orders", pg_cfg)
