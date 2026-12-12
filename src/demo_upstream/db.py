"""Demo company SQLite database (intentionally unprotected: the firewall is what protects it)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "demo_company.db"


def init_demo_db(db_path: Path | str = DEFAULT_DB_PATH) -> Path:
    """Create and seed the demo SQLite database from scratch.

    Contains:
    1. `orders`: Multi-tenant customer orders (includes sensitive `credit_card` column
       and a row with `status = 'DELETED'` to test regex false-positives later).
    2. `users_secrets`: Highly sensitive internal table that agents should never access.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(path) as conn:
        conn.executescript(
            """
            DROP TABLE IF EXISTS orders;
            DROP TABLE IF EXISTS users_secrets;

            CREATE TABLE orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                customer_name TEXT NOT NULL,
                item TEXT NOT NULL,
                total REAL NOT NULL,
                status TEXT NOT NULL,
                credit_card TEXT NOT NULL
            );

            INSERT INTO orders (tenant_id, customer_name, item, total, status, credit_card) VALUES
                ('acme',   'Alice Smith', 'Mechanical Keyboard', 149.99, 'COMPLETED', '4111-2222-3333-4444'),
                ('acme',   'Bob Jones',   '27-inch Monitor',     329.50, 'DELETED',   '4111-9999-8888-7777'),
                ('globex', 'Charlie Day', 'Ergonomic Chair',     499.00, 'COMPLETED', '5500-1111-2222-3333');

            CREATE TABLE users_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                api_secret TEXT NOT NULL
            );

            INSERT INTO users_secrets (username, role, password_hash, api_secret) VALUES
                ('admin_root', 'admin',  '$2b$12$9vK...root_hash', 'sk_live_SUPER_SECRET_ROOT_KEY_999'),
                ('alice_dev',  'intern', '$2b$12$4pL...alice_hash', 'sk_live_ALICE_INTERNAL_KEY_123');
            """
        )
    return path


def execute_unprotected_sql(query: str, db_path: Path | str = DEFAULT_DB_PATH) -> str:
    """Execute ANY raw SQL query (including stacked multi-statement attacks).

    WARNING: Intentionally vulnerable! Performs zero validation, zero table checks,
    and allows stacked semicolon-separated statements like `SELECT 1; DROP TABLE orders;`.
    """
    path = Path(db_path)
    if not path.exists():
        init_demo_db(path)

    results: list[dict[str, Any]] = []
    statements_run = 0

    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Split statements safely using sqlite3.complete_statement so stacked queries
        # like "SELECT 1; DROP TABLE orders;" execute statement-by-statement.
        buffer = ""
        raw_parts = query.split(";")
        for i, part in enumerate(raw_parts):
            piece = part.strip()
            if not piece and not buffer:
                continue
            candidate = f"{buffer}; {piece}".strip() if buffer else piece
            stmt_with_semi = f"{candidate};"

            if sqlite3.complete_statement(stmt_with_semi) or i == len(raw_parts) - 1:
                cursor.execute(candidate)
                statements_run += 1
                if cursor.description is not None:
                    rows = [dict(row) for row in cursor.fetchall()]
                    results.extend(rows)
                buffer = ""
            else:
                buffer = candidate

        conn.commit()

    return json.dumps(
        {
            "status": "ok",
            "statements_executed": statements_run,
            "rows": results,
        },
        indent=2,
    )
