"""Test the FastAPI + FastMCP Pass-Through Proxy over Streamable HTTP."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server import create_proxy

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.main import create_app


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a fresh temporary SQLite DB for each test."""
    db_file = tmp_path / "test_company.db"
    init_demo_db(db_file)
    monkeypatch.setenv("DEMO_DB_PATH", str(db_file))
    return db_file


def _make_asgi_streamable_transport(app: FastAPI) -> StreamableHttpTransport:
    """Build a StreamableHttpTransport wired directly to a FastAPI ASGI app in-memory."""
    return StreamableHttpTransport(
        url="http://firewall/mcp",
        httpx_client_factory=lambda **kwargs: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kwargs.items() if k != "transport"},
        ),
    )


async def test_health_endpoint_responds(isolated_db: Path) -> None:
    """Verify FastAPI's normal REST `/health` endpoint works alongside the MCP mount."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
        ) as http_client:
            resp = await http_client.get("/health")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ok"
            assert data["service"] == "mcp-zero-trust-firewall"


async def test_proxy_forwards_list_tools_over_streamable_http(isolated_db: Path) -> None:
    """Verify `tools/list` flows: Client -> Streamable HTTP (:8000/mcp) -> Proxy -> Upstream."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    async with app.router.lifespan_context(app):
        transport = _make_asgi_streamable_transport(app)
        async with Client(transport) as mcp_client:
            tools = await mcp_client.list_tools()
            assert {t.name for t in tools} == {"run_sql", "fetch_url"}


async def test_proxy_forwards_call_tool_over_streamable_http(isolated_db: Path) -> None:
    """Verify `tools/call` flows through the proxy and returns the upstream DB rows."""
    app = create_app(
        upstream_target=upstream_mcp,
        require_auth=False,
        require_redis=False,
        require_policy=False,
    )
    async with app.router.lifespan_context(app):
        transport = _make_asgi_streamable_transport(app)
        async with Client(transport) as mcp_client:
            result = await mcp_client.call_tool(
                "run_sql",
                {"query": "SELECT customer_name, item, total FROM orders WHERE tenant_id = 'acme'"},
            )
            payload = json.loads(result.content[0].text)
            assert payload["status"] == "ok"
            assert len(payload["rows"]) == 2
            assert payload["rows"][0]["customer_name"] == "Alice Smith"


async def test_missing_lifespan_crashes_session_manager(isolated_db: Path) -> None:
    """Educational test: Proves WHY passing `mcp_app.lifespan` into FastAPI is mandatory."""
    proxy_mcp = create_proxy(upstream_mcp, name="BrokenProxyWithoutLifespan")
    mcp_app = proxy_mcp.http_app(path="/mcp", transport="streamable-http")

    # Notice: we intentionally do NOT pass `lifespan=mcp_app.lifespan` or enter it!
    broken_app = FastAPI()
    broken_app.mount("/", mcp_app)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=broken_app),
        base_url="http://firewall",
    ) as http_client:
        with pytest.raises(RuntimeError, match="Task group is not initialized"):
            await http_client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
