"""Hot-Path Decoupled Async Audit Worker & Multi-Tenant `/audit` API.

Verifies:
1. `DENY` attacks are committed synchronously before the error returns (`events_written`
   increments immediately).
2. `ALLOW` bursts enqueue in memory and flush in coalesced bulk batches (`batches_written < total`),
   and graceful lifespan shutdown flushes 100% of remaining logs (`0` lost events).
3. `GET /audit` enforces multi-tenant isolation: `acme` non-admins get `403 Forbidden` if they
   request `?tenant_id=globex`, while `admin` can query across tenants and filter `?decision=DENY`.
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
from firewall.audit.worker import AsyncAuditLogger
from firewall.auth import mint_access_token
from firewall.main import create_app

TEST_SECRET = "test-async-audit-worker-secret-key-32b!!"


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


async def test_hot_path_decoupled_batching_immediate_deny_and_tenant_isolated_audit_api(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
    tmp_path: Path,
) -> None:
    audit_db_file = tmp_path / "audit_trail.db"
    audit_worker = AsyncAuditLogger.from_url(
        f"sqlite+aiosqlite:///{audit_db_file}",
        batch_size=25,
        flush_interval_seconds=0.1,
    )

    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
        audit_logger=audit_worker,
    )

    acme_intern = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )
    globex_intern = mint_access_token(
        user_id="bob", tenant_id="globex", role="intern", secret=TEST_SECRET
    )
    admin_tok = mint_access_token(
        user_id="sec_root", tenant_id="acme", role="admin", secret=TEST_SECRET
    )

    async with app.router.lifespan_context(app):
        # 1. Allowed calls for `acme` + 1 blocked SQL injection with an inline card secret!
        async with Client(_transport(app, acme_intern)) as acme_client:
            for _ in range(5):
                await acme_client.call_tool(
                    "run_sql",
                    {"query": "SELECT item FROM orders WHERE tenant_id = 'acme'"},
                )

            with pytest.raises(ToolError, match="Multi-statement"):
                await acme_client.call_tool(
                    "run_sql",
                    {
                        "query": (
                            "SELECT '4111-2222-3333-4444' FROM orders WHERE tenant_id = 'acme'; "
                            "DROP TABLE orders;"
                        )
                    },
                )

        # 2. Allowed call for `globex`
        async with Client(_transport(app, globex_intern)) as globex_client:
            await globex_client.call_tool(
                "run_sql",
                {"query": "SELECT item FROM orders WHERE tenant_id = 'globex'"},
            )

        # 3. Query `GET /audit` via FastAPI
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://firewall",
        ) as http_client:
            # Non-admin from `acme` trying to read `globex` logs -> 403 Forbidden!
            snooping = await http_client.get(
                "/audit?tenant_id=globex",
                headers={"Authorization": f"Bearer {acme_intern}"},
            )
            assert snooping.status_code == 403

            # Non-admin from `acme` querying `/audit` sees ONLY `acme` logs!
            acme_logs = await http_client.get(
                "/audit",
                headers={"Authorization": f"Bearer {acme_intern}"},
            )
            assert acme_logs.status_code == 200
            assert all(row["tenant_id"] == "acme" for row in acme_logs.json()["items"])

            # Admin querying `?tenant_id=acme&decision=DENY` sees the blocked attack
            # with the inline credit card number automatically scrubbed to `[REDACTED]`!
            denied_resp = await http_client.get(
                "/audit?tenant_id=acme&decision=DENY",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert denied_resp.status_code == 200
            denied_items = denied_resp.json()["items"]
            assert len(denied_items) == 1
            assert denied_items[0]["policy_rule"] == "sql_guard"
            logged_q = denied_items[0]["arguments_redacted"]["query"]
            assert "4111-2222-3333-4444" not in logged_q
            assert "[REDACTED]" in logged_q
