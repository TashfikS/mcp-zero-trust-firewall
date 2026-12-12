"""YAML Policy Schema + Strict Pydantic v2 Compiler.

Verifies:
1. Malformed YAML or typo keys (`alowed_tables:`) crash loudly on startup (`PolicyConfigError`).
2. Discriminated Union (`type: sql_guard` vs `url_guard`) rejects unknown guard types.
3. Strict runtime Pydantic argument validator (`extra="forbid", strict=True`) blocks
   parameter smuggling (`{"query": "...", "bypass": True}`) and type coercion (`{"query": 123}`).
4. Atomic hot-reload (`POST /admin/policies/reload`) updates policy live for admins (`403` for
   non-admins) and preserves the working policy if new YAML is invalid (`400`).
"""

from __future__ import annotations

from pathlib import Path

import fakeredis.aioredis
import httpx
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError

from demo_upstream.db import init_demo_db
from demo_upstream.server import mcp as upstream_mcp
from firewall.auth import mint_access_token
from firewall.main import create_app
from firewall.policy.engine import (
    PolicyConfigError,
    PolicyEngine,
    PolicyViolationError,
)

TEST_SECRET = "test-policy-compiler-secret-key-min-32b!!"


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


def test_yaml_typo_crashes_loudly_at_startup() -> None:
    """Typo `alowed_tables` (missing 'l') must fail startup instead of silently ignoring rules."""
    bad_yaml = """
version: "1.0"
roles:
  intern:
    tools:
      run_sql:
        allowed_args:
          query: str
        guard:
          type: sql_guard
          alowed_tables: ["orders"]
"""
    with pytest.raises(PolicyConfigError, match="alowed_tables"):
        PolicyEngine.from_yaml_text(bad_yaml)


def test_unknown_guard_discriminator_fails_at_startup() -> None:
    bad_yaml = """
version: "1.0"
roles:
  intern:
    tools:
      run_sql:
        allowed_args:
          query: str
        guard:
          type: magic_ai_guard
"""
    with pytest.raises(PolicyConfigError):
        PolicyEngine.from_yaml_text(bad_yaml)


def test_strict_pydantic_blocks_parameter_smuggling_and_type_coercion() -> None:
    """`extra='forbid'` blocks smuggled keys; `strict=True` blocks int-to-str coercion."""
    engine = PolicyEngine.from_yaml_file()

    # 1. Parameter smuggling (`bypass: True` extra argument) -> Blocked!
    with pytest.raises(PolicyViolationError, match="Extra inputs are not permitted"):
        engine.authorize_and_validate(
            user_role="intern",
            tool_name="run_sql",
            arguments={"query": "SELECT id FROM orders WHERE tenant_id = 'acme'", "bypass": True},
        )

    # 2. Type coercion trick (`query: 12345` instead of `str`) -> Blocked!
    with pytest.raises(PolicyViolationError, match="Input should be a valid string"):
        engine.authorize_and_validate(
            user_role="intern",
            tool_name="run_sql",
            arguments={"query": 12345},
        )


async def test_atomic_hot_reload_endpoint_and_rollback_safety(
    isolated_db: Path,
    fake_redis: fakeredis.aioredis.FakeRedis,
    tmp_path: Path,
) -> None:
    """Admin can hot-reload YAML live; bad YAML returns 400 and keeps previous policy active."""
    policy_file = tmp_path / "live_policy.yaml"
    policy_file.write_text(
        """
version: "1.0"
roles:
  admin:
    tools:
      run_sql:
        allowed_args: { query: str }
        guard:
          type: sql_guard
          allowed_tables: ["orders"]
          require_tenant_filter: false
  intern:
    tools: {}
""",
        encoding="utf-8",
    )

    app = create_app(
        upstream_target=upstream_mcp,
        jwt_secret=TEST_SECRET,
        redis_client=fake_redis,
        policy_path=policy_file,
    )
    intern_token = mint_access_token(
        user_id="alice", tenant_id="acme", role="intern", secret=TEST_SECRET
    )
    admin_token = mint_access_token(
        user_id="root", tenant_id="acme", role="admin", secret=TEST_SECRET
    )

    def _transport(tok: str) -> StreamableHttpTransport:
        return StreamableHttpTransport(
            url="http://firewall/mcp",
            headers={"Authorization": f"Bearer {tok}"},
            httpx_client_factory=lambda **kw: httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://firewall",
                **{k: v for k, v in kw.items() if k != "transport"},
            ),
        )

    async with app.router.lifespan_context(app):
        # Initially `intern` has zero tools
        async with Client(_transport(intern_token)) as intern_client:
            with pytest.raises(ToolError, match="not authorized"):
                await intern_client.call_tool(
                    "run_sql",
                    {"query": "SELECT item FROM orders WHERE tenant_id = 'acme'"},
                )

        # Grant `intern` access to `run_sql` on disk and hot-reload
        policy_file.write_text(
            """
version: "1.0"
roles:
  admin:
    tools:
      run_sql:
        allowed_args: { query: str }
        guard:
          type: sql_guard
          allowed_tables: ["orders"]
          require_tenant_filter: false
  intern:
    tools:
      run_sql:
        allowed_args: { query: str }
        guard:
          type: sql_guard
          allowed_tables: ["orders"]
          require_tenant_filter: true
""",
            encoding="utf-8",
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://firewall"
        ) as http_client:
            # Non-admin cannot reload (403)
            r_forbidden = await http_client.post(
                "/admin/policies/reload",
                headers={"Authorization": f"Bearer {intern_token}"},
            )
            assert r_forbidden.status_code == 403

            # Admin hot-reloads (200)
            r_ok = await http_client.post(
                "/admin/policies/reload",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert r_ok.status_code == 200

            # Now write broken YAML -> returns 400 AND preserves the working compiled policy!
            policy_file.write_text("roles: { intern: { bad_field: 123 } }", encoding="utf-8")
            r_bad = await http_client.post(
                "/admin/policies/reload",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert r_bad.status_code == 400

        # `intern` still works using the preserved good policy!
        async with Client(_transport(intern_token)) as intern_client:
            res = await intern_client.call_tool(
                "run_sql",
                {"query": "SELECT item FROM orders WHERE tenant_id = 'acme'"},
            )
            assert "Mechanical Keyboard" in res.content[0].text
