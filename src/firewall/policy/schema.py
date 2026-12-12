"""Strict Pydantic v2 Policy Schemas & Discriminated Unions.

Enforces `ConfigDict(extra="forbid", strict=True, frozen=True)` across every YAML block:
1. Typos in `policies/default.yaml` (like `alowed_tables:`) crash loudly on startup
   instead of silently disabling a security check.
2. Discriminated Union (`Field(discriminator="type")`) routes `sql_guard`, `url_guard`,
   and `noop_guard` in O(1) without ambiguous fallback parsing.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AllowedArgPrimitive = Literal["str", "int", "float", "bool"]

PRIMITIVE_TYPE_MAP: dict[AllowedArgPrimitive, type] = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
}


class StrictPolicyModel(BaseModel):
    """Base model enforcing strict types, immutability, and zero unknown keys."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class SqlGuardConfig(StrictPolicyModel):
    """AST-level SQL firewall configuration (`type: sql_guard`)."""

    type: Literal["sql_guard"]
    allowed_tables: list[str] = Field(min_length=1)
    denied_columns: list[str] = Field(default_factory=list)
    require_tenant_filter: bool = True
    tenant_column: str = "tenant_id"
    dialect: str = "sqlite"

    @field_validator("allowed_tables")
    @classmethod
    def _validate_non_empty_table_names(cls, tables: list[str]) -> list[str]:
        cleaned = [t.strip() for t in tables if t.strip()]
        if not cleaned:
            raise ValueError("allowed_tables must contain at least one non-empty table name")
        return cleaned


class UrlGuardConfig(StrictPolicyModel):
    """Outbound HTTP/SSRF guardrail configuration (`type: url_guard`)."""

    type: Literal["url_guard"]
    allowed_domains: list[str] = Field(min_length=1)
    require_https: bool = True

    @field_validator("allowed_domains")
    @classmethod
    def _normalize_domains(cls, domains: list[str]) -> list[str]:
        cleaned = [d.strip().lower() for d in domains if d.strip()]
        if not cleaned:
            raise ValueError("allowed_domains must contain at least one non-empty domain")
        return cleaned


class NoopGuardConfig(StrictPolicyModel):
    """Explicit allow guard for tools that only need RBAC + strict argument schema checks."""

    type: Literal["noop_guard"]


GuardConfig = Annotated[
    SqlGuardConfig | UrlGuardConfig | NoopGuardConfig,
    Field(discriminator="type"),
]


class ToolPolicyConfig(StrictPolicyModel):
    """Per-tool argument contract and deep payload guard configuration."""

    allowed_args: dict[str, AllowedArgPrimitive] = Field(default_factory=dict)
    rate_limit_override: int | None = Field(default=None, ge=1)
    guard: GuardConfig


class RolePolicyConfig(StrictPolicyModel):
    """Tools granted to a specific RBAC role (Default-Deny for unlisted tools)."""

    tools: dict[str, ToolPolicyConfig] = Field(default_factory=dict)


class PolicyDocument(StrictPolicyModel):
    """Root schema for `policies/*.yaml`."""

    version: str = "1.0"
    roles: dict[str, RolePolicyConfig] = Field(min_length=1)
