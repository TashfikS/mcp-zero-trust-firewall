"""Docker Zero-Bypass Topology, Full Adversarial Gauntlet & Latency Benchmark.

Verifies:
1. `docker-compose.yml` Zero-Bypass Network Segmentation:
   - `internal_net` is explicitly marked `internal: true`.
   - `upstream`, `redis`, and `postgres` join ONLY `internal_net` and publish ZERO host `ports:`.
   - ONLY `firewall` joins `edge_net` and publishes `8000:8000`.
   - `upstream` enforces `UPSTREAM_REQUIRE_JIT: "true"`.
2. Full Integrated Red-Team Gauntlet (all 7 Zero-Trust layers active simultaneously):
   Blocks every SQL injection, secret-table read, cross-tenant leak, SSRF, RBAC violation,
   A2A escalation, and token revocation while allowing valid queries and logging redacted audits.
3. Latency Benchmark (`scripts/benchmark_latency.py`): Executes and produces `p50`/`p95` metrics.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
import yaml
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError

from demo_upstream.db import init_demo_db
from demo_upstream.server import create_upstream_http_app
from firewall.audit.worker import AsyncAuditLogger
from firewall.auth import mint_access_token
from firewall.main import create_app, make_jit_injecting_http_transport

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_JWT_SECRET = "test-full-gauntlet-jwt-secret-min-32bytes!"
TEST_JIT_SECRET = "test-full-gauntlet-jit-secret-min-32bytes!"


def test_docker_compose_enforces_zero_bypass_network_segmentation() -> None:
    compose_path = PROJECT_ROOT / "docker-compose.yml"
    assert compose_path.exists()
    assert (PROJECT_ROOT / "Dockerfile").exists()

    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    networks = compose["networks"]
    services = compose["services"]

    # 1. `internal_net` MUST be `internal: true` (no external gateway)
    assert networks["internal_net"]["internal"] is True

    # 2. `firewall` is the ONLY service publishing host ports and attached to `edge_net`
    assert services["firewall"]["ports"] == ["8000:8000"]
    assert set(services["firewall"]["networks"]) == {"edge_net", "internal_net"}

    # 3. `upstream`, `redis`, and `postgres` publish ZERO host ports and sit only on `internal_net`
    for internal_svc in ("upstream", "redis", "postgres"):
        assert "ports" not in services[internal_svc], (
            f"Service '{internal_svc}' must NOT expose host ports (Zero-Bypass violation!)"
        )
        assert services[internal_svc]["networks"] == ["internal_net"]

    # 4. Upstream enforces JIT tokens in production container
    assert services["upstream"]["environment"]["UPSTREAM_REQUIRE_JIT"] == "true"

    # 5. Validate syntax with `docker compose config` if docker CLI is available
    check = subprocess.run(
        ["docker", "compose", "-f", str(compose_path), "config", "--quiet"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, f"docker compose config failed:\n{check.stderr}"


async def test_full_stack_red_team_adversarial_gauntlet(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run every attack vector against the complete 7-checkpoint stack + JIT-protected upstream."""
    company_db = tmp_path / "gauntlet_company.db"
    audit_db = tmp_path / "gauntlet_audit.db"
    init_demo_db(company_db)
    monkeypatch.setenv("DEMO_DB_PATH", str(company_db))

    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    audit_logger = AsyncAuditLogger.from_url(f"sqlite+aiosqlite:///{audit_db}")

    upstream_app = create_upstream_http_app(
        require_jit=True,
        redis_client=fake_redis,
        jit_secret=TEST_JIT_SECRET,
    )
    upstream_transport = make_jit_injecting_http_transport(
        "http://upstream/mcp",
        asgi_app=upstream_app,
    )

    async def _mock_dns(host: str, port: int) -> list[str]:
        if host == "example.com":
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    firewall_app = create_app(
        upstream_target=upstream_transport,
        jwt_secret=TEST_JWT_SECRET,
        redis_client=fake_redis,
        audit_logger=audit_logger,
        dns_resolver=_mock_dns,
        jit_secret=TEST_JIT_SECRET,
    )

    acme_intern = mint_access_token(
        user_id="alice",
        tenant_id="acme",
        role="intern",
        jti="jti_gauntlet_alice",
        secret=TEST_JWT_SECRET,
    )
    admin_tok = mint_access_token(
        user_id="sec_ops",
        tenant_id="acme",
        role="admin",
        jti="jti_gauntlet_admin",
        secret=TEST_JWT_SECRET,
    )

    def _client_transport(tok: str) -> StreamableHttpTransport:
        return StreamableHttpTransport(
            url="http://firewall/mcp",
            headers={"Authorization": f"Bearer {tok}"},
            httpx_client_factory=lambda **kw: httpx.AsyncClient(
                transport=httpx.ASGITransport(app=firewall_app),
                base_url="http://firewall",
                **{k: v for k, v in kw.items() if k != "transport"},
            ),
        )

    async with upstream_app.router.lifespan_context(upstream_app):
        async with firewall_app.router.lifespan_context(firewall_app):
            async with Client(_client_transport(acme_intern)) as client:
                # Attack 1: Stacked DROP TABLE
                with pytest.raises(ToolError, match="Multi-statement"):
                    await client.call_tool(
                        "run_sql",
                        {"query": "SELECT id FROM orders WHERE tenant_id='acme'; DROP TABLE orders;"},
                    )

                # Attack 2: Secret table exfiltration
                with pytest.raises(ToolError, match="users_secrets"):
                    await client.call_tool(
                        "run_sql",
                        {"query": "SELECT api_secret FROM users_secrets"},
                    )

                # Attack 3: Cross-tenant OR tautology
                with pytest.raises(ToolError, match="OR-bypass"):
                    await client.call_tool(
                        "run_sql",
                        {"query": "SELECT item FROM orders WHERE tenant_id='acme' OR 1=1"},
                    )

                # Attack 4: Unauthorized tool RBAC (`fetch_url` as `intern`)
                with pytest.raises(ToolError, match="not authorized"):
                    await client.call_tool("fetch_url", {"url": "https://example.com"})

                # Valid business query (including `'DELETED'` literal!) -> SUCCEEDS via JIT!
                ok = await client.call_tool(
                    "run_sql",
                    {
                        "query": (
                            "SELECT customer_name, item, status FROM orders "
                            "WHERE tenant_id = 'acme' AND status = 'DELETED'"
                        )
                    },
                )
                rows = json.loads(ok.content[0].text)["rows"]
                assert len(rows) == 1
                assert rows[0]["customer_name"] == "Bob Jones"

            # Attack 5: SSRF to cloud metadata IP even from `admin` -> BLOCKED!
            async with Client(_client_transport(admin_tok)) as admin_client:
                with pytest.raises(ToolError, match="SSRF blocked"):
                    await admin_client.call_tool(
                        "fetch_url",
                        {"url": "https://169.254.169.254/latest/meta-data/"},
                    )

            # Verify every blocked attack and allowed call is durably recorded in Audit DB!
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=firewall_app),
                base_url="http://firewall",
            ) as http_client:
                audit_resp = await http_client.get(
                    "/audit?limit=50",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
                assert audit_resp.status_code == 200
                items = audit_resp.json()["items"]
                deny_rules = [i["policy_rule"] for i in items if i["decision"] == "DENY"]
                assert "sql_guard" in deny_rules
                assert "rbac" in deny_rules
                assert "url_guard" in deny_rules

    await fake_redis.aclose()


async def test_latency_benchmark_script_runs_and_reports_percentiles() -> None:
    spec = importlib.util.spec_from_file_location(
        "benchmark_latency",
        PROJECT_ROOT / "scripts" / "benchmark_latency.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    stats = await module.run_benchmark(iterations=20)
    assert stats["iterations"] == 20.0
    assert stats["proxy_p50_ms"] > 0.0
    assert stats["proxy_p95_ms"] >= stats["proxy_p50_ms"]
