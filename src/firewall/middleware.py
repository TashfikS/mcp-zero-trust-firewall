"""Complete Zero-Trust FastMCP Interception Middleware.

Executes the full Zero-Trust security pipeline on every MCP operation:
1. Multi-Tenant JWT Auth + Redis `EX` Session Cache + Instant `jti` Revocation
2. Dual-Layer Default-Deny RBAC + A2A Permission Intersection `user ∩ agent`
3. Strict Pydantic v2 Argument Validation `extra="forbid", strict=True`
4. Atomic Redis `ZSET` + Lua Sliding-Window Rate Limiter
5. Deep Parameter-Level Inspectors: `sqlglot` SQL AST + Outbound URL/SSRF Guard
6. Short-Lived (30s) Single-Use Scoped JIT Downstream Capability Token Minting
7. Hot-Path Decoupled Async Audit Logging (`DENY` awaited immediately, `ALLOW` queued)
"""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import mcp.types as mt
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import Tool, ToolResult
from mcp.shared.exceptions import MCPError

from firewall.audit.worker import AsyncAuditLogger, AuditEvent
from firewall.auth import (
    AuthError,
    IdentityContext,
    authenticate_bearer_header,
    current_identity_var,
)
from firewall.inspectors.sql_ast import SqlViolationError, inspect_sql_query
from firewall.inspectors.url_ssrf import (
    DnsResolver,
    SsrfViolationError,
    inspect_outbound_url,
)
from firewall.jit_tokens import (
    DEFAULT_JIT_TTL_SECONDS,
    current_jit_token_var,
    mint_jit_capability_token,
)
from firewall.policy.engine import PolicyEngine, PolicyViolationError
from firewall.policy.schema import SqlGuardConfig, UrlGuardConfig
from firewall.rate_limit import RateLimitError, RedisSlidingWindowRateLimiter
from firewall.session_store import RedisSessionStore, SecurityBackendError

logger = logging.getLogger("firewall.middleware")

JSONRPC_UNAUTHORIZED_CODE = -32001
JSONRPC_BACKEND_UNAVAILABLE_CODE = -32002


@dataclass(frozen=True)
class InterceptionRecord:
    """Snapshot of a single intercepted MCP operation (used for observability & tests)."""

    operation: str  # "tools/list" or "tools/call"
    caller: str
    tool_name: str | None = None
    arguments: dict[str, Any] | None = None
    tools_returned: list[str] | None = None
    decision: str = "ALLOW"  # "ALLOW" or "DENY"
    policy_rule: str | None = None
    reason: str | None = None
    identity: IdentityContext | None = None
    agent_role: str | None = None
    jit_token_minted: bool = False


class FirewallMiddleware(Middleware):
    """Zero-Trust security checkpoint hooking into `on_list_tools` and `on_call_tool`."""

    def __init__(
        self,
        *,
        require_auth: bool = True,
        jwt_secret: str | None = None,
        require_redis: bool = True,
        session_store: RedisSessionStore | None = None,
        rate_limiter: RedisSlidingWindowRateLimiter | None = None,
        require_policy: bool = True,
        policy_engine: PolicyEngine | None = None,
        audit_logger: AsyncAuditLogger | None = None,
        dns_resolver: DnsResolver | None = None,
        mint_jit_tokens: bool = True,
        jit_secret: str | None = None,
        jit_ttl_seconds: int = DEFAULT_JIT_TTL_SECONDS,
    ) -> None:
        super().__init__()
        self.require_auth = require_auth
        self.jwt_secret = jwt_secret
        self.require_redis = require_redis
        self.session_store = session_store
        self.rate_limiter = rate_limiter
        self.require_policy = require_policy
        self.policy_engine = policy_engine
        self.audit_logger = audit_logger
        self.dns_resolver = dns_resolver
        self.mint_jit_tokens = mint_jit_tokens
        self.jit_secret = jit_secret
        self.jit_ttl_seconds = jit_ttl_seconds
        self.records: list[InterceptionRecord] = []

    @staticmethod
    def _extract_debug_caller() -> str:
        """Fallback caller extractor used only when `require_auth=False` (unauthenticated pass-through mode)."""
        try:
            request = get_http_request()
            return request.headers.get("x-debug-user", "anonymous")
        except RuntimeError:
            return "non-http-client"

    @staticmethod
    def _extract_agent_role_header() -> str | None:
        """Extract optional `X-Agent-Role` header for A2A permission intersection."""
        try:
            request = get_http_request()
            raw = request.headers.get("x-agent-role")
            return raw.strip() if raw and raw.strip() else None
        except RuntimeError:
            return None

    async def _authenticate_request(self) -> IdentityContext:
        """Verify `Authorization: Bearer <jwt>` (via Redis SessionStore when enabled)."""
        try:
            request = get_http_request()
        except RuntimeError as exc:
            raise AuthError("No active HTTP request context") from exc

        auth_header = request.headers.get("authorization")
        agent_header = request.headers.get("x-agent-id")

        if self.require_redis:
            if self.session_store is None:
                raise SecurityBackendError(
                    "Security backend unavailable: Redis session store not initialized"
                )
            return await self.session_store.authenticate(
                auth_header,
                agent_header=agent_header,
            )

        return authenticate_bearer_header(
            auth_header,
            secret=self.jwt_secret,
            agent_header=agent_header,
        )

    async def _emit_audit(
        self,
        *,
        operation: str,
        decision: str,
        identity: IdentityContext | None,
        caller: str,
        tool_name: str | None = None,
        arguments: dict[str, Any] | None = None,
        policy_rule: str | None = None,
        reason: str | None = None,
        started_perf: float,
    ) -> None:
        if self.audit_logger is None:
            return
        latency_ms = (time.perf_counter() - started_perf) * 1000.0
        await self.audit_logger.record(
            AuditEvent(
                tenant_id=identity.tenant_id if identity else "unauthenticated",
                user_id=identity.user_id if identity else caller,
                role=identity.role if identity else "none",
                agent_id=identity.agent_id if identity else "unknown",
                operation=operation,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision,
                policy_rule=policy_rule,
                reason=reason,
                latency_ms=latency_ms,
            )
        )

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        """Hook 1 (`tools/list`): Authenticates caller and hides unauthorized RBAC/A2A tools."""
        started = time.perf_counter()
        identity: IdentityContext | None = None
        agent_role = self._extract_agent_role_header()

        if self.require_auth:
            try:
                identity = await self._authenticate_request()
            except AuthError as err:
                reason = str(err)
                self.records.append(
                    InterceptionRecord(
                        operation="tools/list",
                        caller="unauthenticated",
                        decision="DENY",
                        policy_rule="jwt_auth",
                        reason=reason,
                    )
                )
                await self._emit_audit(
                    operation="tools/list",
                    decision="DENY",
                    identity=None,
                    caller="unauthenticated",
                    policy_rule="jwt_auth",
                    reason=reason,
                    started_perf=started,
                )
                raise MCPError(
                    code=JSONRPC_UNAUTHORIZED_CODE,
                    message=f"Unauthorized: {reason}",
                ) from err
            except SecurityBackendError as err:
                reason = str(err)
                self.records.append(
                    InterceptionRecord(
                        operation="tools/list",
                        caller="unauthenticated",
                        decision="DENY",
                        policy_rule="redis_backend",
                        reason=reason,
                    )
                )
                await self._emit_audit(
                    operation="tools/list",
                    decision="DENY",
                    identity=None,
                    caller="unauthenticated",
                    policy_rule="redis_backend",
                    reason=reason,
                    started_perf=started,
                )
                raise MCPError(
                    code=JSONRPC_BACKEND_UNAVAILABLE_CODE,
                    message=reason,
                ) from err
            caller = identity.user_id
        else:
            caller = self._extract_debug_caller()

        if self.require_policy and self.policy_engine is None:
            reason = "Policy engine unavailable (Fail-Closed)"
            self.records.append(
                InterceptionRecord(
                    operation="tools/list",
                    caller=caller,
                    decision="DENY",
                    policy_rule="policy_engine",
                    reason=reason,
                    identity=identity,
                )
            )
            await self._emit_audit(
                operation="tools/list",
                decision="DENY",
                identity=identity,
                caller=caller,
                policy_rule="policy_engine",
                reason=reason,
                started_perf=started,
            )
            raise MCPError(code=JSONRPC_BACKEND_UNAVAILABLE_CODE, message=reason)

        ctx_token = current_identity_var.set(identity)
        try:
            tools = list(await call_next(context))

            # Layer 1 RBAC + A2A Permission Intersection (`user ∩ agent`)
            if self.require_policy and self.policy_engine is not None and identity is not None:
                allowed_names = self.policy_engine.allowed_tools_for(
                    identity.role,
                    agent_role=agent_role,
                )
                tools = [t for t in tools if t.name in allowed_names]

            tool_names = [t.name for t in tools]
            self.records.append(
                InterceptionRecord(
                    operation="tools/list",
                    caller=caller,
                    tools_returned=tool_names,
                    decision="ALLOW",
                    policy_rule="rbac_filter" if self.require_policy else None,
                    identity=identity,
                    agent_role=agent_role,
                )
            )
            await self._emit_audit(
                operation="tools/list",
                decision="ALLOW",
                identity=identity,
                caller=caller,
                policy_rule="rbac_filter" if self.require_policy else None,
                started_perf=started,
            )
            return tools
        finally:
            current_identity_var.reset(ctx_token)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Hook 2 (`tools/call`): Enforces Auth, RBAC, A2A, Rate Limit, Pydantic, AST/SSRF & JIT."""
        started = time.perf_counter()
        tool_name = context.message.name
        arguments = dict(context.message.arguments or {})
        agent_role = self._extract_agent_role_header()

        async def _deny_and_raise(
            reason: str,
            *,
            policy_rule: str,
            prefix: str = "",
            ident: IdentityContext | None = None,
            caller_name: str = "unauthenticated",
        ) -> ToolResult:
            self.records.append(
                InterceptionRecord(
                    operation="tools/call",
                    caller=caller_name,
                    tool_name=tool_name,
                    arguments=arguments,
                    decision="DENY",
                    policy_rule=policy_rule,
                    reason=reason,
                    identity=ident,
                    agent_role=agent_role,
                )
            )
            await self._emit_audit(
                operation="tools/call",
                decision="DENY",
                identity=ident,
                caller=caller_name,
                tool_name=tool_name,
                arguments=arguments,
                policy_rule=policy_rule,
                reason=reason,
                started_perf=started,
            )
            full_msg = f"{prefix}{reason}" if prefix else reason
            logger.warning("[Firewall DENY] tool=%s | rule=%s | %s", tool_name, policy_rule, full_msg)
            raise ToolError(full_msg)

        # 1. Authentication & Revocation
        identity: IdentityContext | None = None
        if self.require_auth:
            try:
                identity = await self._authenticate_request()
            except AuthError as err:
                await _deny_and_raise(str(err), policy_rule="jwt_auth", prefix="Unauthorized: ")
            except SecurityBackendError as err:
                await _deny_and_raise(str(err), policy_rule="redis_backend")
            assert identity is not None
            caller = identity.user_id
        else:
            caller = self._extract_debug_caller()

        ctx_token = current_identity_var.set(identity)
        jit_ctx_token = None
        try:
            rate_override: int | None = None
            applicable_policies = []

            # 2. Layer 2 Default-Deny RBAC + A2A Intersection + Strict Pydantic Schema
            if self.require_policy:
                if self.policy_engine is None:
                    await _deny_and_raise(
                        "Policy engine unavailable (Fail-Closed)",
                        policy_rule="policy_engine",
                        ident=identity,
                        caller_name=caller,
                    )
                assert self.policy_engine is not None
                effective_user_role = identity.role if identity is not None else "anonymous"
                try:
                    primary_policy, applicable_policies = self.policy_engine.authorize_and_validate(
                        user_role=effective_user_role,
                        tool_name=tool_name,
                        arguments=arguments,
                        agent_role=agent_role,
                    )
                    rate_override = primary_policy.config.rate_limit_override
                except PolicyViolationError as err:
                    await _deny_and_raise(
                        str(err),
                        policy_rule=err.rule,
                        ident=identity,
                        caller_name=caller,
                    )

            # 3. Atomic Redis `ZSET` + Lua Sliding-Window Rate Limiter
            if self.require_redis and self.rate_limiter is not None:
                tenant_bucket = identity.tenant_id if identity is not None else caller
                try:
                    await self.rate_limiter.enforce(
                        tenant_id=tenant_bucket,
                        tool_name=tool_name,
                        max_requests_override=rate_override,
                    )
                except RateLimitError as err:
                    await _deny_and_raise(
                        str(err),
                        policy_rule="rate_limit",
                        ident=identity,
                        caller_name=caller,
                    )
                except SecurityBackendError as err:
                    await _deny_and_raise(
                        str(err),
                        policy_rule="redis_backend",
                        ident=identity,
                        caller_name=caller,
                    )

            # 4. Deep Parameter-Level Payload Inspectors
            allowed_tables_scope: list[str] | None = None
            allowed_domains_scope: list[str] | None = None

            for pol in applicable_policies:
                guard = pol.guard
                if isinstance(guard, SqlGuardConfig):
                    try:
                        inspect_sql_query(
                            arguments["query"],
                            guard,
                            tenant_id=identity.tenant_id if identity is not None else None,
                        )
                    except SqlViolationError as err:
                        await _deny_and_raise(
                            str(err),
                            policy_rule="sql_guard",
                            ident=identity,
                            caller_name=caller,
                        )
                    if allowed_tables_scope is None:
                        allowed_tables_scope = list(guard.allowed_tables)
                    else:
                        allowed_tables_scope = [
                            t for t in allowed_tables_scope if t in guard.allowed_tables
                        ]

                elif isinstance(guard, UrlGuardConfig):
                    try:
                        await inspect_outbound_url(
                            arguments["url"],
                            guard,
                            dns_resolver=self.dns_resolver,
                        )
                    except SsrfViolationError as err:
                        await _deny_and_raise(
                            str(err),
                            policy_rule="url_guard",
                            ident=identity,
                            caller_name=caller,
                        )
                    if allowed_domains_scope is None:
                        allowed_domains_scope = list(guard.allowed_domains)
                    else:
                        allowed_domains_scope = [
                            d for d in allowed_domains_scope if d in guard.allowed_domains
                        ]

            # 5. Mint Short-Lived (30s) Single-Use Scoped JIT Downstream Token
            jit_minted = False
            if self.mint_jit_tokens and identity is not None:
                jit_token = mint_jit_capability_token(
                    identity=identity,
                    tool_name=tool_name,
                    allowed_tables=allowed_tables_scope,
                    allowed_domains=allowed_domains_scope,
                    ttl_seconds=self.jit_ttl_seconds,
                    secret=self.jit_secret,
                )
                jit_ctx_token = current_jit_token_var.set(jit_token)
                jit_minted = True

            # 6. Forward Approved Request to Upstream MCP Server
            result = await call_next(context)

            # 7. Record ALLOW & Enqueue Non-Blocking Audit Event
            matched_rule = (
                applicable_policies[0].guard.type
                if applicable_policies
                else "passthrough"
            )
            self.records.append(
                InterceptionRecord(
                    operation="tools/call",
                    caller=caller,
                    tool_name=tool_name,
                    arguments=arguments,
                    decision="ALLOW",
                    policy_rule=matched_rule,
                    identity=identity,
                    agent_role=agent_role,
                    jit_token_minted=jit_minted,
                )
            )
            await self._emit_audit(
                operation="tools/call",
                decision="ALLOW",
                identity=identity,
                caller=caller,
                tool_name=tool_name,
                arguments=arguments,
                policy_rule=matched_rule,
                started_perf=started,
            )
            return result
        finally:
            if jit_ctx_token is not None:
                current_jit_token_var.reset(jit_ctx_token)
            current_identity_var.reset(ctx_token)
