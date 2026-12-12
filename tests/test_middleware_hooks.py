"""Test `on_list_tools` & `on_call_tool` hooks and `ContextVar` isolation."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.main import create_app
from firewall.middleware import FirewallMiddleware


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_company.db"
    init_demo_db(db_file)
    monkeypatch.setenv("DEMO_DB_PATH", str(db_file))
    return db_file


def _make_transport_for_user(app: FastAPI, debug_user: str) -> StreamableHttpTransport:
    """Create a Streamable HTTP client transport that attaches `X-Debug-User: <debug_user>`."""
    return StreamableHttpTransport(
        url="http://firewall/mcp",
        headers={"X-Debug-User": debug_user},
        httpx_client_factory=lambda **kwargs: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kwargs.items() if k != "transport"},
        ),
    )


async def test_on_list_tools_hook_intercepts_and_reads_caller_header(isolated_db: Path) -> None:
    """Verify `on_list_tools` intercepts tool discovery and extracts `X-Debug-User` via ContextVar."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    fw_middleware: FirewallMiddleware = app.state.firewall_middleware

    async with app.router.lifespan_context(app):
        async with Client(_make_transport_for_user(app, "alice")) as alice_client:
            tools = await alice_client.list_tools()
            assert {t.name for t in tools} == {"run_sql", "fetch_url"}

    assert len(fw_middleware.records) == 1
    record = fw_middleware.records[0]
    assert record.operation == "tools/list"
    assert record.caller == "alice"
    assert set(record.tools_returned or []) == {"run_sql", "fetch_url"}


async def test_on_call_tool_hook_intercepts_tool_name_and_arguments(isolated_db: Path) -> None:
    """Verify `on_call_tool` captures caller header, tool name, and exact SQL arguments."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    fw_middleware: FirewallMiddleware = app.state.firewall_middleware

    query = "SELECT customer_name FROM orders WHERE tenant_id = 'acme'"
    async with app.router.lifespan_context(app):
        async with Client(_make_transport_for_user(app, "bob")) as bob_client:
            await bob_client.call_tool("run_sql", {"query": query})

    call_records = [r for r in fw_middleware.records if r.operation == "tools/call"]
    assert len(call_records) == 1
    rec = call_records[0]
    assert rec.caller == "bob"
    assert rec.tool_name == "run_sql"
    assert rec.arguments == {"query": query}


async def test_contextvar_isolates_concurrent_alice_and_bob_requests(isolated_db: Path) -> None:
    """Prove `ContextVar` (`get_http_request()`) never mixes Alice's and Bob's headers under concurrency."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    fw_middleware: FirewallMiddleware = app.state.firewall_middleware

    alice_sql = "SELECT customer_name FROM orders WHERE tenant_id = 'acme'"
    bob_sql = "SELECT customer_name FROM orders WHERE tenant_id = 'globex'"

    async with app.router.lifespan_context(app):
        async def run_alice() -> None:
            async with Client(_make_transport_for_user(app, "alice")) as c:
                await c.call_tool("run_sql", {"query": alice_sql})

        async def run_bob() -> None:
            async with Client(_make_transport_for_user(app, "bob")) as c:
                await c.call_tool("run_sql", {"query": bob_sql})

        # Fire Alice and Bob at the exact same millisecond on the single event loop!
        await asyncio.gather(run_alice(), run_bob())

    call_records = {r.caller: r for r in fw_middleware.records if r.operation == "tools/call"}
    assert set(call_records.keys()) == {"alice", "bob"}
    assert call_records["alice"].arguments == {"query": alice_sql}
    assert call_records["bob"].arguments == {"query": bob_sql}
