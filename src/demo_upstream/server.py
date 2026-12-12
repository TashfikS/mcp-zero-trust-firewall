"""Upstream MCP Server (unprotected by default; requires JIT capability tokens when `require_jit=True`, as in Docker).

Exposes two tools:
1. `run_sql(query)`: Runs SQL against the demo company SQLite database.
2. `fetch_url(url)`: Fetches content from a URL.

When `UPSTREAM_REQUIRE_JIT=true` (or created via `create_upstream_http_app(require_jit=True)`),
every `tools/call` MUST present a valid, 30s single-use `X-Firewall-Capability` JIT token
signed by the Zero-Trust Proxy and verified via `SET jti_used:<jti> "1" EX 35 NX` in Redis!
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import mcp.types as mt
import redis.asyncio as aioredis
import uvicorn
from fastapi import FastAPI
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from redis.asyncio import Redis

from demo_upstream.db import DEFAULT_DB_PATH, execute_unprotected_sql, init_demo_db
from firewall.jit_tokens import (
    JIT_CAPABILITY_HEADER,
    JitTokenError,
    verify_and_consume_jit_token,
)


def _get_db_path() -> Path:
    custom = os.environ.get("DEMO_DB_PATH")
    return Path(custom) if custom else DEFAULT_DB_PATH


def _register_demo_tools(server: FastMCP) -> None:
    @server.tool()
    def run_sql(query: str) -> str:
        """Execute a SQL query against the company database and return JSON rows."""
        return execute_unprotected_sql(query=query, db_path=_get_db_path())

    @server.tool()
    async def fetch_url(url: str) -> str:
        """Fetch content from any URL."""
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            response = await client.get(url)
            return f"HTTP {response.status_code}\n{response.text[:1000]}"


class UpstreamJitEnforcementMiddleware(Middleware):
    """Zero-Standing-Privileges guard on the Upstream MCP Server."""

    def __init__(
        self,
        *,
        redis_client: Redis | None = None,
        jit_secret: str | None = None,
    ) -> None:
        super().__init__()
        self.redis_client = redis_client
        self.jit_secret = jit_secret

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        tool_name = context.message.name
        try:
            request = get_http_request()
            raw_jit = request.headers.get(JIT_CAPABILITY_HEADER)
        except RuntimeError as exc:
            raise ToolError("Upstream requires HTTP transport for JIT verification") from exc

        try:
            await verify_and_consume_jit_token(
                raw_jit,
                expected_tool=tool_name,
                redis_client=self.redis_client,
                secret=self.jit_secret,
            )
        except JitTokenError as err:
            raise ToolError(f"Upstream JIT rejected: {err}") from err

        return await call_next(context)


# Default unprotected FastMCP instance (used by tests and the direct-call benchmark baseline)
mcp = FastMCP(name="DemoCompanyUpstream")
_register_demo_tools(mcp)


def create_upstream_http_app(
    *,
    require_jit: bool = True,
    redis_client: Redis | None = None,
    redis_url: str | None = None,
    jit_secret: str | None = None,
) -> FastAPI:
    """Create a network/ASGI Upstream MCP Server optionally enforcing JIT capability tokens."""
    server = FastMCP(name="DemoCompanyProtectedUpstream")
    _register_demo_tools(server)

    jit_mw: UpstreamJitEnforcementMiddleware | None = None
    if require_jit:
        jit_mw = UpstreamJitEnforcementMiddleware(
            redis_client=redis_client,
            jit_secret=jit_secret,
        )
        server.add_middleware(jit_mw)

    mcp_http = server.http_app(path="/mcp", transport="streamable-http")
    resolved_redis_url = redis_url or os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_redis: Redis | None = redis_client
        owns_redis = False
        if require_jit and active_redis is None:
            active_redis = aioredis.from_url(
                resolved_redis_url,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            owns_redis = True
        if jit_mw is not None:
            jit_mw.redis_client = active_redis

        try:
            async with mcp_http.lifespan(application):
                yield
        finally:
            if owns_redis and active_redis is not None:
                await active_redis.aclose()

    app = FastAPI(title="Demo Upstream MCP Server", lifespan=lifespan)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": "demo-upstream", "require_jit": require_jit}

    app.mount("/", mcp_http)
    return app


if __name__ == "__main__":
    db_file = init_demo_db(_get_db_path())
    enforce_jit = os.environ.get("UPSTREAM_REQUIRE_JIT", "false").lower() in {"1", "true", "yes"}
    host = os.environ.get("UPSTREAM_HOST", "127.0.0.1")
    port = int(os.environ.get("UPSTREAM_PORT", "8001"))
    print(f"[DemoUpstream] Seeded SQLite DB at: {db_file} | require_jit={enforce_jit}")
    upstream_app = create_upstream_http_app(require_jit=enforce_jit)
    uvicorn.run(upstream_app, host=host, port=port)
