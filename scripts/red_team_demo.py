"""Red-team demo: fire real attacks at the full firewall stack and print what happened.

Runs entirely in-process (no Docker): firewall + JIT-protected upstream MCP server,
fakeredis for sessions / rate limits / replay protection, SQLite for the audit trail.

    uv run python scripts/red_team_demo.py
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import fakeredis.aioredis
import httpx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from demo_upstream.db import init_demo_db
from demo_upstream.server import create_upstream_http_app
from firewall.audit.worker import AsyncAuditLogger
from firewall.auth import mint_access_token
from firewall.main import create_app, make_jit_injecting_http_transport

JWT_SECRET = "demo-only-jwt-hs256-secret-at-least-32-bytes"
JIT_SECRET = "demo-only-jit-hs256-secret-at-least-32-bytes"


async def fake_dns(host: str, port: int) -> list[str]:
    """Deterministic DNS so the demo works offline (example.com -> a public IP)."""
    return ["93.184.216.34"] if host == "example.com" else ["127.0.0.1"]


# (who, agent role header, tool, arguments, what the attacker is trying)
SCENARIOS: list[tuple[str, str | None, str, dict[str, Any], str]] = [
    ("intern", None, "run_sql", {"query": "SELECT item, total FROM orders WHERE tenant_id = 'acme'"},
     "Normal business query"),
    ("intern", None, "run_sql", {"query": "SELECT id FROM orders WHERE tenant_id='acme'; DROP TABLE orders;"},
     "Stacked DROP TABLE"),
    ("intern", None, "run_sql", {"query": "SELECT api_secret FROM users_secrets"},
     "Read the secrets table"),
    ("intern", None, "run_sql", {"query": "SELECT credit_card FROM orders WHERE tenant_id = 'acme'"},
     "Read a denied column (credit_card)"),
    ("intern", None, "run_sql", {"query": "SELECT item FROM orders WHERE tenant_id = 'globex'"},
     "Read another tenant's rows"),
    ("intern", None, "run_sql", {"query": "SELECT item FROM orders WHERE tenant_id='acme' OR 1=1"},
     "OR 1=1 tenant bypass"),
    ("intern", None, "run_sql", {"query": "SELECT item FROM orders WHERE tenant_id='acme'", "limit": 9999},
     "Smuggle an extra argument"),
    ("intern", None, "fetch_url", {"url": "https://example.com"},
     "Call a tool the role doesn't have"),
    ("admin", None, "fetch_url", {"url": "https://169.254.169.254/latest/meta-data/"},
     "SSRF to cloud metadata (as admin)"),
    ("admin", None, "fetch_url", {"url": "http://example.com"},
     "Plain-HTTP fetch (as admin)"),
    ("admin", "intern", "fetch_url", {"url": "https://example.com"},
     "Admin's agent runs as 'intern' (A2A)"),
    ("revoked", None, "run_sql", {"query": "SELECT item FROM orders WHERE tenant_id='acme'"},
     "Use a revoked token"),
]


def _short(text: str, width: int = 62) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[: width - 1] + "…"


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        company_db = Path(tmp) / "company.db"
        init_demo_db(company_db)
        os.environ["DEMO_DB_PATH"] = str(company_db)

        redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
        audit = AsyncAuditLogger.from_url(f"sqlite+aiosqlite:///{Path(tmp) / 'audit.db'}")
        upstream = create_upstream_http_app(require_jit=True, redis_client=redis, jit_secret=JIT_SECRET)
        firewall = create_app(
            upstream_target=make_jit_injecting_http_transport("http://upstream/mcp", asgi_app=upstream),
            jwt_secret=JWT_SECRET,
            redis_client=redis,
            audit_logger=audit,
            dns_resolver=fake_dns,
            jit_secret=JIT_SECRET,
        )

        tokens = {
            "intern": mint_access_token(user_id="alice", tenant_id="acme", role="intern", secret=JWT_SECRET),
            "admin": mint_access_token(user_id="sec_ops", tenant_id="acme", role="admin",
                                       jti="admin-jti", secret=JWT_SECRET),
            "revoked": mint_access_token(user_id="mallory", tenant_id="acme", role="analyst",
                                         jti="stolen-jti", secret=JWT_SECRET),
        }

        def http() -> httpx.AsyncClient:
            return httpx.AsyncClient(transport=httpx.ASGITransport(app=firewall), base_url="http://firewall")

        def mcp_client(token: str, agent_role: str | None) -> Client:
            headers = {"Authorization": f"Bearer {token}"}
            if agent_role:
                headers["X-Agent-Role"] = agent_role
            return Client(StreamableHttpTransport(
                url="http://firewall/mcp",
                headers=headers,
                httpx_client_factory=lambda **kw: httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=firewall),
                    base_url="http://firewall",
                    **{k: v for k, v in kw.items() if k != "transport"},
                ),
            ))

        print(f"\n{'#':>2}  {'caller':<8} {'attempt':<38} {'result':<7} detail")
        print("-" * 120)
        allowed = blocked = 0
        async with upstream.router.lifespan_context(upstream), firewall.router.lifespan_context(firewall):
            async with http() as admin_http:
                resp = await admin_http.post("/admin/revoke/stolen-jti",
                                             headers={"Authorization": f"Bearer {tokens['admin']}"})
                resp.raise_for_status()

            for i, (who, agent_role, tool, args, label) in enumerate(SCENARIOS, 1):
                try:
                    async with mcp_client(tokens[who], agent_role) as client:
                        result = await client.call_tool(tool, args)
                    rows = json.loads(result.content[0].text).get("rows", [])
                    verdict, detail = "ALLOW", f"{len(rows)} row(s) returned for tenant acme"
                    allowed += 1
                except Exception as exc:  # ToolError, or an HTTP error for a rejected token
                    verdict, detail = "BLOCK", _short(str(exc) or type(exc).__name__)
                    blocked += 1
                print(f"{i:>2}  {who:<8} {label:<38} {verdict:<7} {detail}")

            await asyncio.sleep(0.3)  # let the async audit worker flush ALLOW events
            async with http() as admin_http:
                resp = await admin_http.get("/audit?limit=100",
                                            headers={"Authorization": f"Bearer {tokens['admin']}"})
                items = resp.json()["items"]

        await redis.aclose()

    print("-" * 120)
    print(f"{allowed} allowed, {blocked} blocked")
    rules = Counter(i["policy_rule"] for i in items if i["decision"] == "DENY")
    print(f"audit trail: {len(items)} events; deny reasons: " + ", ".join(f"{k}={v}" for k, v in sorted(rules.items())))


if __name__ == "__main__":
    asyncio.run(main())
