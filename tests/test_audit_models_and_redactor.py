"""Audit ORM Models, Alembic Migration & Recursive Secret Redactor.

Verifies:
1. `redact_sensitive_data` scrubs nested secret keys (`api_key`, `password`, `authorization`,
   `credit_card`) AND inline secret patterns (`sk_live_...`, Bearer JWTs, 16-digit cards).
2. Alembic migration `001_create_audit_logs` executes `upgrade head` and `downgrade base`
   cleanly, creating the `audit_logs` table and multi-tenant composite indexes.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import sqlalchemy as sa

from firewall.audit.redactor import REDACTED_PLACEHOLDER, redact_sensitive_data

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_recursive_redactor_scrubs_keys_and_inline_patterns() -> None:
    raw = {
        "query": "SELECT id FROM orders WHERE card = '4111-2222-3333-4444'",
        "api_key": "sk_live_SUPER_SECRET_999999",
        "nested": {
            "user_password": "hunter2",
            "headers": [
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig123",
                "Note with key sk_live_ABCDEF123456 inside prose",
            ],
        },
        "safe_limit": 25,
    }

    scrubbed = redact_sensitive_data(raw)

    # Original dict was not mutated
    assert raw["api_key"] == "sk_live_SUPER_SECRET_999999"

    # Sensitive keys and inline patterns are masked
    assert scrubbed["api_key"] == REDACTED_PLACEHOLDER
    assert scrubbed["nested"]["user_password"] == REDACTED_PLACEHOLDER
    assert "4111-2222-3333-4444" not in scrubbed["query"]
    assert REDACTED_PLACEHOLDER in scrubbed["query"]
    assert "eyJhbGci" not in scrubbed["nested"]["headers"][0]
    assert "sk_live_ABCDEF123456" not in scrubbed["nested"]["headers"][1]
    assert scrubbed["safe_limit"] == 25


def test_alembic_upgrade_head_and_downgrade_base(tmp_path: Path) -> None:
    """Execute real `alembic upgrade head` -> verify schema/indexes -> `alembic downgrade base`."""
    mig_db = tmp_path / "alembic_verify.db"
    env = {
        "PATH": str(Path(sys.executable).parent),
        "AUDIT_DATABASE_URL": f"sqlite+aiosqlite:///{mig_db}",
    }

    # 1. `alembic upgrade head`
    up = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert up.returncode == 0, f"Alembic upgrade failed:\n{up.stderr}"

    sync_engine = sa.create_engine(f"sqlite:///{mig_db}")
    inspector = sa.inspect(sync_engine)
    assert "audit_logs" in inspector.get_table_names()

    col_names = {c["name"] for c in inspector.get_columns("audit_logs")}
    assert {
        "id",
        "created_at",
        "trace_id",
        "tenant_id",
        "user_id",
        "role",
        "agent_id",
        "operation",
        "tool_name",
        "arguments_redacted",
        "decision",
        "policy_rule",
        "reason",
        "latency_ms",
    }.issubset(col_names)

    idx_names = {i["name"] for i in inspector.get_indexes("audit_logs")}
    assert "ix_audit_logs_tenant_created" in idx_names
    assert "ix_audit_logs_decision" in idx_names
    sync_engine.dispose()

    # 2. `alembic downgrade base`
    down = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "base"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert down.returncode == 0, f"Alembic downgrade failed:\n{down.stderr}"

    sync_engine2 = sa.create_engine(f"sqlite:///{mig_db}")
    assert "audit_logs" not in sa.inspect(sync_engine2).get_table_names()
    sync_engine2.dispose()
