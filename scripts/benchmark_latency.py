"""`p50` / `p95` Proxy Overhead Benchmark.

Measures direct Upstream MCP execution time vs. full Zero-Trust Proxy execution
(JWT + Redis Session Cache + Lua Rate Limit + Strict Pydantic + SQLGlot AST +
30s JIT Token Exchange + Upstream Redis `NX` Burn + Async Decoupled Audit Queue).
"""

from __future__ import annotations

import asyncio
import os
import statistics
import tempfile
import time
from pathlib import Path

import fakeredis.aioredis
import httpx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from demo_upstream.db import init_demo_db
from demo_upstream.server import create_upstream_http_app, mcp as raw_upstream_mcp
from firewall.audit.worker import AsyncAuditLogger
from firewall.auth import mint_access_token
from firewall.main import create_app, make_jit_injecting_http_transport

BENCH_SECRET = "benchmark-hs256-signing-secret-key-min-32b!"
BENCH_JIT_SECRET = "benchmark-jit-downstream-secret-key-32bytes!"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


async def run_benchmark(iterations: int = 60) -> dict[str, float]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        demo_db = tmp_dir / "bench_company.db"
        audit_db = tmp_dir / "bench_audit.db"
        init_demo_db(demo_db)
        os.environ["DEMO_DB_PATH"] = str(demo_db)

        query = "SELECT id, customer_name, item, total FROM orders WHERE tenant_id = 'acme'"

        # 1. Baseline: Direct Unprotected Upstream calls
        direct_latencies_ms: list[float] = []
        async with Client(raw_upstream_mcp) as direct_client:
            await direct_client.list_tools()
            for _ in range(iterations):
                t0 = time.perf_counter()
                await direct_client.call_tool("run_sql", {"query": query})
                direct_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        # 2. Full Zero-Trust Firewall Stack (All 7 Checkpoints + Protected JIT Upstream)
        fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
        audit_logger = AsyncAuditLogger.from_url(f"sqlite+aiosqlite:///{audit_db}")

        upstream_app = create_upstream_http_app(
            require_jit=True,
            redis_client=fake_redis,
            jit_secret=BENCH_JIT_SECRET,
        )
        upstream_transport = make_jit_injecting_http_transport(
            "http://upstream/mcp",
            asgi_app=upstream_app,
        )

        firewall_app = create_app(
            upstream_target=upstream_transport,
            jwt_secret=BENCH_SECRET,
            redis_client=fake_redis,
            rate_limit_max_requests=10_000,
            audit_logger=audit_logger,
            jit_secret=BENCH_JIT_SECRET,
        )
        token = mint_access_token(
            user_id="alice",
            tenant_id="acme",
            role="analyst",
            secret=BENCH_SECRET,
        )

        proxy_latencies_ms: list[float] = []
        async with upstream_app.router.lifespan_context(upstream_app):
            async with firewall_app.router.lifespan_context(firewall_app):
                client_transport = StreamableHttpTransport(
                    url="http://firewall/mcp",
                    headers={"Authorization": f"Bearer {token}"},
                    httpx_client_factory=lambda **kw: httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=firewall_app),
                        base_url="http://firewall",
                        **{k: v for k, v in kw.items() if k != "transport"},
                    ),
                )
                async with Client(client_transport) as proxy_client:
                    # Warm session cache + tool schemas once
                    await proxy_client.list_tools()
                    for _ in range(iterations):
                        t0 = time.perf_counter()
                        await proxy_client.call_tool("run_sql", {"query": query})
                        proxy_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        await fake_redis.aclose()

        direct_sorted = sorted(direct_latencies_ms)
        proxy_sorted = sorted(proxy_latencies_ms)

        direct_p50 = _percentile(direct_sorted, 50)
        direct_p95 = _percentile(direct_sorted, 95)
        proxy_p50 = _percentile(proxy_sorted, 50)
        proxy_p95 = _percentile(proxy_sorted, 95)

        return {
            "iterations": float(iterations),
            "direct_p50_ms": round(direct_p50, 2),
            "direct_p95_ms": round(direct_p95, 2),
            "proxy_p50_ms": round(proxy_p50, 2),
            "proxy_p95_ms": round(proxy_p95, 2),
            "overhead_p50_ms": round(max(0.0, proxy_p50 - direct_p50), 2),
            "overhead_p95_ms": round(max(0.0, proxy_p95 - direct_p95), 2),
            "proxy_mean_ms": round(statistics.mean(proxy_sorted), 2),
        }


if __name__ == "__main__":
    stats = asyncio.run(run_benchmark(iterations=60))
    print("=== Zero-Trust MCP Firewall Latency Benchmark ===")
    for k, v in stats.items():
        print(f"  {k}: {v}")
