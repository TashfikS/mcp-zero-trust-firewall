"""FastAPI + FastMCP Zero-Trust Security Proxy & Policy Engine."""

from __future__ import annotations

import dataclasses
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import redis.asyncio as aioredis
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Query, status
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server import create_proxy
from redis.asyncio import Redis

from firewall.audit.worker import AsyncAuditLogger
from firewall.auth import AuthError, IdentityContext, authenticate_bearer_header
from firewall.inspectors.url_ssrf import DnsResolver
from firewall.jit_tokens import (
    DEFAULT_JIT_TTL_SECONDS,
    JIT_CAPABILITY_HEADER,
    current_jit_token_var,
)
from firewall.middleware import FirewallMiddleware
from firewall.policy.engine import (
    DEFAULT_POLICY_PATH,
    PolicyConfigError,
    PolicyEngine,
)
from firewall.rate_limit import (
    DEFAULT_RATE_LIMIT_MAX_REQUESTS,
    DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
    RedisSlidingWindowRateLimiter,
)
from firewall.session_store import (
    DEFAULT_REVOCATION_TTL_SECONDS,
    DEFAULT_SESSION_TTL_SECONDS,
    RedisSessionStore,
    SecurityBackendError,
)

DEFAULT_UPSTREAM_URL = "http://127.0.0.1:8001/mcp"
DEFAULT_REDIS_URL = "redis://127.0.0.1:6379/0"


def make_jit_injecting_http_transport(
    upstream_url: str,
    *,
    asgi_app: Any | None = None,
) -> StreamableHttpTransport:
    """Create an outbound StreamableHttpTransport that strips user Bearer JWTs
    and injects the Proxy's 30-second single-use `X-Firewall-Capability` JIT token.
    """

    async def _on_outbound_request(request: httpx.Request) -> None:
        # Zero Standing Privileges: never leak the end-user's long-lived IdP JWT upstream!
        request.headers.pop("authorization", None)
        jit_token = current_jit_token_var.get()
        if jit_token:
            request.headers[JIT_CAPABILITY_HEADER] = jit_token

    def _client_factory(**kwargs: Any) -> httpx.AsyncClient:
        clean_kwargs = {k: v for k, v in kwargs.items() if k not in {"transport", "event_hooks"}}
        if asgi_app is not None:
            return httpx.AsyncClient(
                transport=httpx.ASGITransport(app=asgi_app),
                event_hooks={"request": [_on_outbound_request]},
                **clean_kwargs,
            )
        return httpx.AsyncClient(
            event_hooks={"request": [_on_outbound_request]},
            **clean_kwargs,
        )

    return StreamableHttpTransport(
        url=upstream_url,
        httpx_client_factory=_client_factory,
    )


def create_app(
    upstream_target: Any | None = None,
    *,
    require_auth: bool = True,
    jwt_secret: str | None = None,
    require_redis: bool = True,
    redis_client: Redis | None = None,
    redis_url: str | None = None,
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    rate_limit_max_requests: int | None = DEFAULT_RATE_LIMIT_MAX_REQUESTS,
    rate_limit_window_seconds: float = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
    require_policy: bool = True,
    policy_path: Path | str | None = None,
    policy_engine: PolicyEngine | None = None,
    audit_logger: AsyncAuditLogger | None = None,
    audit_db_url: str | None = None,
    dns_resolver: DnsResolver | None = None,
    mint_jit_tokens: bool = True,
    jit_secret: str | None = None,
    jit_ttl_seconds: int = DEFAULT_JIT_TTL_SECONDS,
) -> FastAPI:
    """Create the FastAPI application with the mounted Zero-Trust FastMCP Proxy."""
    raw_target = upstream_target or os.environ.get("UPSTREAM_MCP_URL", DEFAULT_UPSTREAM_URL)
    resolved_redis_url = redis_url or os.environ.get("REDIS_URL", DEFAULT_REDIS_URL)
    resolved_policy_path = Path(
        policy_path or os.environ.get("FIREWALL_POLICY_PATH", str(DEFAULT_POLICY_PATH))
    )
    resolved_audit_db_url = audit_db_url or os.environ.get("AUDIT_DATABASE_URL")

    # If `raw_target` is an HTTP URL string, wrap it in our JIT-injecting HTTP transport
    # so outbound requests strip user JWTs and carry `X-Firewall-Capability`.
    if isinstance(raw_target, str) and raw_target.startswith(("http://", "https://")):
        proxy_target: Any = make_jit_injecting_http_transport(raw_target)
    else:
        proxy_target = raw_target

    # Compile declarative YAML policy at startup (crashes loudly on schema errors!)
    active_policy_engine: PolicyEngine | None = policy_engine
    if require_policy and active_policy_engine is None:
        active_policy_engine = PolicyEngine.from_yaml_file(resolved_policy_path)

    # 1. Create the FastMCP Proxy + attach Zero-Trust Middleware
    proxy_mcp = create_proxy(proxy_target, name="ZeroTrustFirewallProxy")
    firewall_middleware = FirewallMiddleware(
        require_auth=require_auth,
        jwt_secret=jwt_secret,
        require_redis=require_redis,
        require_policy=require_policy,
        policy_engine=active_policy_engine,
        dns_resolver=dns_resolver,
        mint_jit_tokens=mint_jit_tokens,
        jit_secret=jit_secret,
        jit_ttl_seconds=jit_ttl_seconds,
    )
    proxy_mcp.add_middleware(firewall_middleware)

    # 2. Build the ASGI Streamable HTTP app at `/mcp`
    mcp_app = proxy_mcp.http_app(path="/mcp", transport="streamable-http")

    # 3. Unified ASGI Lifespan: Redis + Async Audit Worker + FastMCP Session Manager
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_redis: Redis | None = None
        owns_redis = False
        active_audit: AsyncAuditLogger | None = audit_logger

        if require_redis:
            if redis_client is not None:
                active_redis = redis_client
            else:
                active_redis = aioredis.from_url(
                    resolved_redis_url,
                    decode_responses=True,
                    socket_connect_timeout=0.5,
                    socket_timeout=0.5,
                )
                owns_redis = True

            session_store = RedisSessionStore(
                active_redis,
                session_ttl_seconds=session_ttl_seconds,
                jwt_secret=jwt_secret,
            )
            firewall_middleware.session_store = session_store
            application.state.redis = active_redis
            application.state.session_store = session_store

            if rate_limit_max_requests is not None:
                limiter = RedisSlidingWindowRateLimiter(
                    active_redis,
                    max_requests=rate_limit_max_requests,
                    window_seconds=rate_limit_window_seconds,
                )
                firewall_middleware.rate_limiter = limiter
                application.state.rate_limiter = limiter
            else:
                application.state.rate_limiter = None
        else:
            application.state.redis = None
            application.state.session_store = None
            application.state.rate_limiter = None

        if active_audit is None and resolved_audit_db_url:
            active_audit = AsyncAuditLogger.from_url(resolved_audit_db_url)

        if active_audit is not None:
            await active_audit.start()
            firewall_middleware.audit_logger = active_audit
            application.state.audit_logger = active_audit
        else:
            application.state.audit_logger = None

        try:
            async with mcp_app.lifespan(application):
                yield
        finally:
            firewall_middleware.session_store = None
            firewall_middleware.rate_limiter = None
            firewall_middleware.audit_logger = None
            if active_audit is not None:
                await active_audit.stop()
            if owns_redis and active_redis is not None:
                await active_redis.aclose()

    app = FastAPI(
        title="Zero-Trust MCP Security Proxy",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.state.proxy_mcp = proxy_mcp
    app.state.mcp_app = mcp_app
    app.state.firewall_middleware = firewall_middleware
    app.state.policy_engine = active_policy_engine
    app.state.redis = None
    app.state.session_store = None
    app.state.rate_limiter = None
    app.state.audit_logger = None

    async def _authenticate_http_caller(
        authorization: str | None,
        x_agent_id: str | None,
    ) -> IdentityContext:
        try:
            if require_redis:
                store: RedisSessionStore | None = app.state.session_store
                if store is None:
                    raise SecurityBackendError(
                        "Security backend unavailable: Redis session store not initialized"
                    )
                return await store.authenticate(authorization, agent_header=x_agent_id)
            return authenticate_bearer_header(
                authorization,
                secret=jwt_secret,
                agent_header=x_agent_id,
            )
        except AuthError as err:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(err),
                headers={"WWW-Authenticate": "Bearer"},
            ) from err
        except SecurityBackendError as err:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(err),
            ) from err

    # 4. FastAPI Management & Observability Endpoints
    @app.get("/health")
    async def health_check() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "mcp-zero-trust-firewall",
            "upstream": str(raw_target),
            "require_auth": require_auth,
            "require_redis": require_redis,
            "require_policy": require_policy,
        }

    @app.get("/whoami")
    async def whoami(
        authorization: str | None = Header(default=None),
        x_agent_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        identity = await _authenticate_http_caller(authorization, x_agent_id)
        return dataclasses.asdict(identity)

    @app.post("/admin/revoke/{jti}")
    async def revoke_token_endpoint(
        jti: str,
        ttl_seconds: int = Query(default=DEFAULT_REVOCATION_TTL_SECONDS, ge=1),
        authorization: str | None = Header(default=None),
        x_agent_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        identity = await _authenticate_http_caller(authorization, x_agent_id)
        if identity.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required to revoke tokens",
            )
        store: RedisSessionStore | None = app.state.session_store
        if store is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Security backend unavailable: Redis is disabled or not initialized",
            )
        try:
            effective_ttl = await store.revoke_token(jti, ttl_seconds=ttl_seconds)
        except SecurityBackendError as err:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(err),
            ) from err
        return {
            "status": "revoked",
            "jti": jti,
            "ttl_seconds": effective_ttl,
            "revoked_by": identity.user_id,
        }

    @app.post("/admin/policies/reload")
    async def reload_policies_endpoint(
        authorization: str | None = Header(default=None),
        x_agent_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Atomically hot-reload `policies/default.yaml` without restarting (Admin only)."""
        identity = await _authenticate_http_caller(authorization, x_agent_id)
        if identity.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required to reload policies",
            )
        engine: PolicyEngine | None = app.state.policy_engine
        if engine is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Policy engine is disabled on this instance",
            )
        try:
            engine.reload_from_file(resolved_policy_path)
        except PolicyConfigError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(err),
            ) from err
        return {"status": "reloaded", "reloaded_by": identity.user_id}

    @app.get("/audit")
    async def query_audit_logs_endpoint(
        tenant_id: str | None = Query(default=None),
        decision: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        authorization: str | None = Header(default=None),
        x_agent_id: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Query audit trail logs with strict multi-tenant read isolation."""
        identity = await _authenticate_http_caller(authorization, x_agent_id)
        logger_worker: AsyncAuditLogger | None = app.state.audit_logger
        if logger_worker is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Audit logging backend is not configured",
            )

        # Multi-tenant isolation: Non-admins can ONLY query their own tenant's logs!
        if identity.role != "admin":
            if tenant_id is not None and tenant_id != identity.tenant_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot query audit logs belonging to another tenant",
                )
            effective_tenant: str | None = identity.tenant_id
        else:
            effective_tenant = tenant_id

        rows = await logger_worker.query_logs(
            tenant_id=effective_tenant,
            decision=decision,
            limit=limit,
        )
        return {"count": len(rows), "items": rows}

    # 5. Mount the FastMCP ASGI app
    app.mount("/", mcp_app)
    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FIREWALL_HOST", "127.0.0.1")
    port = int(os.environ.get("FIREWALL_PORT", "8000"))
    print(f"[Firewall] Starting Zero-Trust MCP Proxy on http://{host}:{port}/mcp ...")
    uvicorn.run("firewall.main:app", host=host, port=port, reload=False)
