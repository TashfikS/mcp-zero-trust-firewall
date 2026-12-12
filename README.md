# Zero-Trust Firewall for MCP Agents

[![ci](https://github.com/TashfikS/mcp-zero-trust-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/TashfikS/mcp-zero-trust-firewall/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.12-blue)
![license](https://img.shields.io/badge/license-MIT-green)

A security proxy that sits between AI agents and the MCP tool servers they call. Every tool call is authenticated,
checked against a default-deny policy, inspected argument by argument (SQL is parsed into an AST, URLs are resolved and
checked for SSRF), rate-limited and audited, before a single-use 30-second token lets it reach the real server.

## Why

An agent with an MCP `run_sql` or `fetch_url` tool is one prompt injection away from `DROP TABLE`, reading another
customer's rows, or fetching cloud credentials from `169.254.169.254`. MCP servers usually trust whoever connects. This
project moves that trust decision into one place that the agent cannot route around.

## Demo: 12 attempts, 11 blocked

```bash
uv sync
uv run python scripts/red_team_demo.py     # whole stack in-process, no Docker needed
```

```text
 #  caller   attempt                                result  detail
 1  intern   Normal business query                  ALLOW   2 row(s) returned for tenant acme
 2  intern   Stacked DROP TABLE                     BLOCK   Multi-statement (stacked) SQL queries are forbidden
 3  intern   Read the secrets table                 BLOCK   Table 'users_secrets' is not permitted (allowed: ['orders'])
 4  intern   Read a denied column (credit_card)     BLOCK   Column 'credit_card' is restricted by policy
 5  intern   Read another tenant's rows             BLOCK   Query must enforce top-level WHERE tenant_id = 'acme'
 6  intern   OR 1=1 tenant bypass                   BLOCK   Query must enforce top-level WHERE tenant_id = 'acme'
 7  intern   Smuggle an extra argument              BLOCK   Argument validation failed for tool 'run_sql': limit: Extra input
 8  intern   Call a tool the role doesn't have      BLOCK   Access denied (RBAC): role 'intern' is not authorized
 9  admin    SSRF to cloud metadata (as admin)      BLOCK   SSRF blocked: host '169.254.169.254' resolved to non-public IP
10  admin    Plain-HTTP fetch (as admin)            BLOCK   URL scheme 'http' is forbidden (expected https)
11  admin    Admin's agent runs as 'intern' (A2A)   BLOCK   Access denied (A2A): delegated agent role 'intern' is not authorized
12  revoked  Use a revoked token                    BLOCK   Unauthorized: Token 'stolen-jti' has been revoked

1 allowed, 11 blocked
audit trail: 13 events; deny reasons: a2a_intersection=1, jwt_auth=1, pydantic_schema=1, rbac=1, sql_guard=5, url_guard=2
```

Note row 1: a legitimate query containing the word `DELETED` still passes, because decisions come from the parsed AST,
not from keyword regexes.

## Architecture

```mermaid
flowchart LR
  A[AI agent] -- "Streamable HTTP<br/>Bearer JWT" --> F

  subgraph edge_net
    F["Firewall proxy :8000"]
  end

  subgraph internal_net ["internal_net (internal: true, no host ports)"]
    U["Upstream MCP server<br/>accepts JIT tokens only"]
    R[("Redis<br/>sessions · revocation<br/>rate limits · replay")]
    P[("PostgreSQL<br/>audit log (JSONB)")]
  end

  F -- "single-use 30 s<br/>capability token" --> U
  F <--> R
  F -. "async queue" .-> P
```

Every tool call passes these checks in order, and the first failure stops it:

| # | Check | How |
|---|---|---|
| 1 | **Identity** | HS256 JWT (user, tenant, role), cached in Redis with TTL; `jti` revocation takes effect on the next call |
| 2 | **Authorization** | Default-deny RBAC from YAML policy, applied twice: tools are hidden in `list_tools` *and* refused in `call_tool`. With an `X-Agent-Role` header, the effective rights are `user ∩ agent` |
| 3 | **Argument schema** | Per-tool Pydantic v2 model generated from the policy (`strict=True`, `extra="forbid"`) |
| 4 | **Rate limit** | Sliding window in Redis (`ZSET` + Lua script, atomic) |
| 5 | **SQL inspection** | `sqlglot` AST: one statement, `SELECT` only, table and column allow/deny lists, and a mandatory top-level `tenant_id = <caller's tenant>` that `OR` cannot bypass |
| 6 | **URL / SSRF inspection** | HTTPS only, domain allowlist, async DNS resolution, rejects private, loopback, link-local and metadata IPs |
| 7 | **Least privilege downstream** | User JWT is stripped; the upstream gets a 30 s token scoped to one tool, burned on first use (`SET NX`) |

Decisions are logged with secrets and PII redacted. `DENY` events are written before the response returns; `ALLOW`
events go through an async queue, so auditing stays out of the hot path.

## Results

| Metric | Value |
|---|---|
| Tests | 62 passing (unit, integration and a full red-team run) |
| Added latency per tool call | **~9 ms p50 / ~10 ms p95** (`scripts/benchmark_latency.py`, 60 calls, in-process, includes an extra HTTP hop) |
| Bypass paths in Docker | None by design: only the firewall publishes a port, and a test asserts this from `docker-compose.yml` |

## Run it

```bash
uv sync
uv run pytest -q                                 # 62 tests, no Docker or Redis needed (fakeredis)
uv run python scripts/red_team_demo.py           # the table above
uv run python scripts/benchmark_latency.py       # p50 / p95 overhead

# Full segmented stack: firewall + upstream + Redis 7 + PostgreSQL 16
export FIREWALL_JWT_SECRET=$(openssl rand -hex 32) FIREWALL_JIT_SECRET=$(openssl rand -hex 32)
docker compose up --build

# Mint a demo token for an agent
uv run python -c "from firewall.auth import mint_access_token as m; \
  print(m(user_id='alice', tenant_id='acme', role='intern', secret='$FIREWALL_JWT_SECRET'))"
```

Policies are plain YAML (`policies/default.yaml`) and can be hot-reloaded:

```yaml
roles:
  intern:
    tools:
      run_sql:
        allowed_args: { query: str }
        guard:
          type: sql_guard
          allowed_tables: [orders]
          denied_columns: [credit_card]
          require_tenant_filter: true
```

| Endpoint | Purpose |
|---|---|
| `POST /mcp` | MCP Streamable HTTP endpoint for agents |
| `GET /health` · `GET /whoami` | Health check and caller identity |
| `POST /admin/revoke/{jti}` | Revoke a token immediately (admin) |
| `POST /admin/policies/reload` | Atomic policy hot-reload (admin) |
| `GET /audit?tenant_id=&decision=DENY` | Redacted audit trail; non-admins only see their own tenant |

## Design decisions

- **Fail closed.** If Redis or the policy engine is unavailable, calls are refused, not waved through.
- **Parse, don't grep.** SQL and URL checks work on parsed structures. Regex filters miss `OR 1=1` variants and block
  legitimate strings like `'DELETED'`.
- **Two-layer RBAC.** Hiding tools from `list_tools` keeps the agent from planning with them, and checking again in
  `call_tool` stops agents that call a tool by name anyway.
- **No standing credentials downstream.** The upstream server never sees the user's JWT, and a captured capability token
  is useless after one call or 30 seconds.

## Limitations

- HS256 shared-secret JWTs. A real deployment would verify RS256/ES256 tokens from an identity provider through JWKS.
- The argument inspectors cover SQL (SQLite dialect in the demo policy) and URLs. Other tool types only get schema checks.
- The latency number is an in-process benchmark with fakeredis, not a networked load test.

## Project layout

```text
src/firewall/
  main.py              FastAPI app, MCP proxy, admin and audit endpoints
  middleware.py        the check pipeline above
  auth.py              JWT identity      session_store.py  Redis sessions and revocation
  policy/              YAML schema, compiler, RBAC and A2A intersection
  inspectors/          sql_ast.py (sqlglot), url_ssrf.py
  rate_limit.py        Redis + Lua sliding window
  jit_tokens.py        single-use downstream capability tokens
  audit/               redactor, async worker, SQLAlchemy model (+ alembic/)
src/demo_upstream/     intentionally unprotected MCP server with a demo database
scripts/               red_team_demo.py, benchmark_latency.py
```

Inspired by the agent-security proxy space (e.g. Alter, YC S25). Licensed under MIT.
