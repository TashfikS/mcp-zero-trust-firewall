"""Multi-Tenant JWT Identity & Fail-Closed Authentication.

Tests every Zero-Trust authentication guarantee:
1. Default Fail-Closed: Missing `Authorization` header is blocked (`401` on `/whoami`,
   `ToolError` on `tools/call`, `MCPError` on `tools/list`, zero upstream execution).
2. Valid signed JWT (`tenant_id`, `sub`, `role`, `agent_id`, `jti`) passes and attaches
   exact `IdentityContext` to middleware records.
3. Tampered JWT payload (`"intern"` edited to `"admin"` keeping original signature) -> Blocked!
4. Wrong signing secret -> Blocked!
5. `alg: "none"` signature-stripping attack -> Blocked!
6. Expired JWT (`ttl_seconds=-10`) -> Blocked!
7. Missing or empty multi-tenant claim (`tenant_id=""`) -> Blocked!
8. Concurrent multi-tenant requests (`acme` vs `globex`) -> Zero `IdentityContext` leakage!
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

import httpx
import jwt
import pytest
from fastapi import FastAPI
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from mcp.shared.exceptions import MCPError

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.auth import mint_access_token
from firewall.main import create_app
from firewall.middleware import FirewallMiddleware

TEST_SECRET = "test-unit-test-super-secret-hs256-key-32bytes!"


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_company.db"
    init_demo_db(db_file)
    monkeypatch.setenv("DEMO_DB_PATH", str(db_file))
    return db_file


def _make_transport(
    app: FastAPI,
    *,
    bearer_token: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> StreamableHttpTransport:
    headers: dict[str, str] = {}
    if bearer_token is not None:
        headers["Authorization"] = f"Bearer {bearer_token}"
    if extra_headers:
        headers.update(extra_headers)

    return StreamableHttpTransport(
        url="http://firewall/mcp",
        headers=headers,
        httpx_client_factory=lambda **kwargs: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
            **{k: v for k, v in kwargs.items() if k != "transport"},
        ),
    )


async def test_whoami_returns_401_without_token_and_200_with_valid_jwt(isolated_db: Path) -> None:
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_redis=False,
        require_policy=False,
    )
    token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        agent_id="cursor-agent",
        jti="tok_whoami_1",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
        ) as http_client:
            # 1. Missing token -> 401 Unauthorized
            unauth = await http_client.get("/whoami")
            assert unauth.status_code == 401
            assert "Missing Authorization header" in unauth.json()["detail"]

            # 2. Valid JWT -> 200 OK with full multi-tenant IdentityContext
            ok = await http_client.get(
                "/whoami",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["tenant_id"] == "acme"
            assert body["user_id"] == "alice"
            assert body["role"] == "intern"
            assert body["agent_id"] == "cursor-agent"
            assert body["jti"] == "tok_whoami_1"


async def test_missing_token_fails_closed_on_list_tools_and_call_tool(isolated_db: Path) -> None:
    """Default `create_app()` must reject unauthenticated `tools/list` and `tools/call`."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_redis=False,
        require_policy=False,
    )
    fw: FirewallMiddleware = app.state.firewall_middleware

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, bearer_token=None)) as anon_client:
            with pytest.raises(MCPError, match="Unauthorized: Missing Authorization header"):
                await anon_client.list_tools()

            with pytest.raises(ToolError, match="Unauthorized: Missing Authorization header"):
                await anon_client.call_tool("run_sql", {"query": "DROP TABLE orders;"})

    # Verify both attempts were recorded as DENY
    assert len(fw.records) == 2
    assert all(r.decision == "DENY" for r in fw.records)

    # Verify `orders` table in upstream DB was NEVER dropped!
    valid_token = mint_access_token(
        user_id="alice", tenant_id="acme", role="analyst", secret=TEST_SECRET
    )
    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, bearer_token=valid_token)) as valid_client:
            res = await valid_client.call_tool("run_sql", {"query": "SELECT count(*) AS n FROM orders"})
            assert json.loads(res.content[0].text)["rows"][0]["n"] == 3


async def test_tampered_jwt_role_escalation_is_blocked(isolated_db: Path) -> None:
    """Attack: Alice decodes her JWT payload, edits `"role": "intern"` -> `"admin"`,
    and reattaches the original signature. HMAC verification must block it!
    """
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_redis=False,
        require_policy=False,
    )
    honest_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        secret=TEST_SECRET,
    )
    header_b64, payload_b64, signature_b64 = honest_token.split(".")

    # Decode payload, tamper role -> "admin", re-encode Base64URL without padding
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    claims["role"] = "admin"
    tampered_payload_b64 = (
        base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    )
    tampered_token = f"{header_b64}.{tampered_payload_b64}.{signature_b64}"

    async with app.router.lifespan_context(app):
        async with Client(_make_transport(app, bearer_token=tampered_token)) as attacker:
            with pytest.raises(ToolError, match="Invalid token signature"):
                await attacker.call_tool("run_sql", {"query": "SELECT 1"})


async def test_alg_none_and_wrong_secret_and_expired_jwt_are_blocked(isolated_db: Path) -> None:
    """Verify `alg: none`, wrong secret, expired JWT, and empty `tenant_id` all fail closed."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_redis=False,
        require_policy=False,
    )

    # 1. Unsigned `alg: none` token
    alg_none_token = jwt.encode(
        {
            "sub": "hacker",
            "tenant_id": "acme",
            "role": "admin",
            "jti": "tok_none",
            "exp": int(time.time()) + 3600,
        },
        key="",
        algorithm="none",
    )

    # 2. Signed with attacker's own secret
    wrong_secret_token = mint_access_token(
        user_id="hacker",
        tenant_id="acme",
        role="admin",
        secret="wrong-attacker-secret-key-at-least-32-bytes!",
    )

    # 3. Already expired token
    expired_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        ttl_seconds=-10,
        secret=TEST_SECRET,
    )

    # 4. Empty tenant_id claim
    empty_tenant_token = mint_access_token(
        user_id="alice",
        tenant_id="   ",
        role="intern",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        for bad_token, expected_msg in [
            (alg_none_token, "Malformed or invalid JWT"),
            (wrong_secret_token, "Invalid token signature"),
            (expired_token, "Token has expired"),
            (empty_tenant_token, "Claim 'tenant_id' must be a non-empty string"),
        ]:
            async with Client(_make_transport(app, bearer_token=bad_token)) as client:
                with pytest.raises(ToolError, match=expected_msg):
                    await client.call_tool("run_sql", {"query": "SELECT 1"})


async def test_concurrent_multi_tenant_jwt_isolation(isolated_db: Path) -> None:
    """Prove `acme` Alice and `globex` Bob firing concurrently get isolated `IdentityContext`s."""
    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        require_redis=False,
        require_policy=False,
    )
    fw: FirewallMiddleware = app.state.firewall_middleware

    alice_token = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        agent_id="acme-bot",
        jti="jti_alice_1",
        secret=TEST_SECRET,
    )
    bob_token = mint_access_token(
        user_id="bob",
        tenant_id="globex",
        role="analyst",
        agent_id="globex-bot",
        jti="jti_bob_2",
        secret=TEST_SECRET,
    )

    async with app.router.lifespan_context(app):
        async def call_as(token: str, tenant: str) -> None:
            async with Client(_make_transport(app, bearer_token=token)) as c:
                await c.call_tool(
                    "run_sql",
                    {"query": f"SELECT item FROM orders WHERE tenant_id = '{tenant}'"},
                )

        await asyncio.gather(
            call_as(alice_token, "acme"),
            call_as(bob_token, "globex"),
        )

    by_user = {r.caller: r for r in fw.records if r.operation == "tools/call"}
    assert set(by_user.keys()) == {"alice", "bob"}

    alice_id = by_user["alice"].identity
    bob_id = by_user["bob"].identity
    assert alice_id is not None and bob_id is not None

    assert (alice_id.tenant_id, alice_id.role, alice_id.jti) == ("acme", "intern", "jti_alice_1")
    assert (bob_id.tenant_id, bob_id.role, bob_id.jti) == ("globex", "analyst", "jti_bob_2")
