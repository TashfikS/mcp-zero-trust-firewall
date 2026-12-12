"""SQL AST Deep Payload Inspector (`sqlglot`).

Enforces Zero-Trust SQL guardrails by parsing SQL into an Abstract Syntax Tree (AST):
1. Rejects empty, malformed, or stacked multi-statement queries (`len(statements) != 1`).
2. Enforces strict read-only `SELECT` execution across the entire AST (blocks `DROP`,
   `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `PRAGMA`, etc. even inside `WITH` CTEs or comments,
   while never false-positiving on string literals like `WHERE status = 'DELETED'`).
3. Enforces table-level allowlists (`allowed_tables`) and blocks cross-schema hopping.
4. Enforces column-level denylists (`denied_columns`) AND blocks `SELECT *` / `table.*`
   wildcards when column restrictions apply (while still permitting `COUNT(*)`!).
5. Enforces multi-tenant row isolation (`WHERE tenant_id = '<authenticated_tenant>'` as a
   mandatory top-level `AND` predicate, defeating `WHERE tenant_id = 'acme' OR 1=1`!).
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from firewall.policy.schema import SqlGuardConfig

_FORBIDDEN_AST_NODE_NAMES = (
    "Insert",
    "Update",
    "Delete",
    "Drop",
    "Create",
    "Alter",
    "Merge",
    "Command",
    "Pragma",
    "Grant",
    "Revoke",
    "Commit",
    "Rollback",
    "Transaction",
    "Attach",
    "Detach",
    "Analyze",
    "Vacuum",
    "Kill",
    "LoadData",
    "Copy",
)

FORBIDDEN_AST_TYPES: tuple[type[exp.Expression], ...] = tuple(
    cls
    for name in _FORBIDDEN_AST_NODE_NAMES
    if (cls := getattr(exp, name, None)) is not None
)

FORBIDDEN_SQL_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_sleep",
        "sleep",
        "load_extension",
        "readfile",
        "writefile",
        "pg_read_file",
        "pg_read_binary_file",
        "xp_cmdshell",
        "dblink",
        "lo_import",
        "lo_export",
    }
)


class SqlViolationError(Exception):
    """Raised when a SQL query violates AST security policy."""


def _unwrap_parens(node: exp.Expression) -> exp.Expression:
    while isinstance(node, exp.Paren):
        node = node.this
    return node


def _extract_top_level_and_conjuncts(node: exp.Expression) -> list[exp.Expression]:
    """Flatten `A AND B AND (C)` into `[A, B, C]` without descending into `OR` branches."""
    unwrapped = _unwrap_parens(node)
    if isinstance(unwrapped, exp.And):
        return _extract_top_level_and_conjuncts(
            unwrapped.this
        ) + _extract_top_level_and_conjuncts(unwrapped.expression)
    return [unwrapped]


def _is_exact_tenant_equality(
    expr: exp.Expression,
    *,
    tenant_column: str,
    expected_tenant_id: str,
) -> bool:
    """Return True iff `expr` is `<tenant_column> = '<expected_tenant_id>'`."""
    node = _unwrap_parens(expr)
    if not isinstance(node, exp.EQ):
        return False

    left, right = node.this, node.expression
    if isinstance(left, exp.Column) and isinstance(right, exp.Literal) and right.is_string:
        return left.name.lower() == tenant_column.lower() and right.this == expected_tenant_id
    if isinstance(right, exp.Column) and isinstance(left, exp.Literal) and left.is_string:
        return right.name.lower() == tenant_column.lower() and left.this == expected_tenant_id
    return False


def inspect_sql_query(
    query: str,
    config: SqlGuardConfig,
    *,
    tenant_id: str | None = None,
) -> None:
    """Parse `query` into an AST and enforce all SQL guardrails (read-only, single statement, table/column ACLs, tenant row lock).

    Raises `SqlViolationError` on any violation; returns `None` if safe.
    """
    if not isinstance(query, str) or not query.strip():
        raise SqlViolationError("SQL query must be a non-empty string")

    try:
        raw_statements = sqlglot.parse(query, read=config.dialect)
    except SqlglotError as exc:
        raise SqlViolationError(f"Malformed SQL syntax: {exc}") from exc

    statements = [s for s in raw_statements if s is not None]
    if len(statements) == 0:
        raise SqlViolationError("Empty or comment-only SQL query is forbidden")
    if len(statements) > 1:
        raise SqlViolationError(
            f"Multi-statement (stacked) SQL queries are forbidden (found {len(statements)} statements)"
        )

    stmt = statements[0]

    # 1. Root statement allowlist: only `SELECT` (or `UNION` of `SELECT`s)
    if not isinstance(stmt, (exp.Select, exp.Union)):
        raise SqlViolationError(
            f"Only read-only SELECT queries are allowed (got {type(stmt).__name__})"
        )

    # 2. Full AST walk: block any nested DDL/DML (e.g. `WITH x AS (DELETE ...)` CTEs)
    #    and dangerous functions (`pg_sleep`, `load_extension`, etc.)
    for node in stmt.walk():
        if isinstance(node, FORBIDDEN_AST_TYPES):
            raise SqlViolationError(
                f"Forbidden SQL write/admin operation in AST: {type(node).__name__}"
            )
        if isinstance(node, exp.Anonymous) and node.name.lower() in FORBIDDEN_SQL_FUNCTIONS:
            raise SqlViolationError(f"Forbidden SQL function: {node.name}")
        if isinstance(node, exp.Func) and node.sql_name().lower() in FORBIDDEN_SQL_FUNCTIONS:
            raise SqlViolationError(f"Forbidden SQL function: {node.sql_name()}")

    # 3. Table-level allowlist (ignoring local CTE alias names defined in `WITH`)
    cte_aliases = {
        cte.alias_or_name.lower()
        for cte in stmt.find_all(exp.CTE)
        if cte.alias_or_name
    }
    allowed_tables = {t.lower() for t in config.allowed_tables}
    physical_tables_used: list[str] = []

    for table in stmt.find_all(exp.Table):
        tbl_name = table.name.lower()
        if tbl_name in cte_aliases and not table.db and not table.catalog:
            continue
        if table.db or table.catalog:
            raise SqlViolationError(
                f"Cross-schema table reference '{table.sql()}' is forbidden"
            )
        if tbl_name not in allowed_tables:
            raise SqlViolationError(
                f"Table '{table.name}' is not permitted (allowed: {sorted(allowed_tables)})"
            )
        physical_tables_used.append(tbl_name)

    # 4. Column-level denylist + `SELECT *` wildcard protection
    denied_cols = {c.lower() for c in config.denied_columns}
    if denied_cols:
        for star in stmt.find_all(exp.Star):
            # Allow `COUNT(*)` (returns integer count, not row values), block `SELECT *`
            if not isinstance(star.parent, exp.Count):
                raise SqlViolationError(
                    "Wildcard 'SELECT *' is forbidden when column restrictions apply; "
                    "specify allowed columns explicitly"
                )

        for col in stmt.find_all(exp.Column):
            if col.is_star:
                raise SqlViolationError(
                    f"Wildcard '{col.sql()}' is forbidden when column restrictions apply; "
                    "specify allowed columns explicitly"
                )
            if col.name.lower() in denied_cols:
                raise SqlViolationError(
                    f"Column '{col.name}' is restricted by policy"
                )

    # 5. Multi-tenant row isolation (`WHERE tenant_id = '<tenant_id>'`)
    if config.require_tenant_filter and physical_tables_used:
        if not tenant_id or not tenant_id.strip():
            raise SqlViolationError(
                "Authenticated tenant_id is required for tenant-scoped SQL queries"
            )
        expected_tenant = tenant_id.strip()

        # Every SELECT block reading directly from a physical table must carry
        # a mandatory top-level `AND`-connected `tenant_id = '<expected_tenant>'` predicate.
        for select_node in stmt.find_all(exp.Select):
            direct_tables = [
                t
                for t in select_node.find_all(exp.Table)
                if t.find_ancestor(exp.Select) is select_node
                and not (t.name.lower() in cte_aliases and not t.db and not t.catalog)
            ]
            if not direct_tables:
                continue

            where_clause = select_node.args.get("where")
            if where_clause is None or where_clause.this is None:
                raise SqlViolationError(
                    f"Missing mandatory tenant filter: WHERE {config.tenant_column} = '{expected_tenant}'"
                )

            conjuncts = _extract_top_level_and_conjuncts(where_clause.this)
            has_tenant_lock = any(
                _is_exact_tenant_equality(
                    c,
                    tenant_column=config.tenant_column,
                    expected_tenant_id=expected_tenant,
                )
                for c in conjuncts
            )
            if not has_tenant_lock:
                raise SqlViolationError(
                    f"Query must enforce top-level WHERE {config.tenant_column} = '{expected_tenant}' "
                    "(cross-tenant or OR-bypass queries are forbidden)"
                )
