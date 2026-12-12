"""YAML Policy Compiler, O(1) Default-Deny RBAC & A2A Intersection.

Compiles declarative YAML into:
1. An O(1) `(role, tool_name) -> CompiledToolPolicy` lookup dictionary.
2. Pre-built strict Pydantic v2 argument validators (`extra="forbid", strict=True`) per
   `(role, tool_name)` to block parameter smuggling & type-coercion tricks in microseconds.
3. Agent-to-Agent (A2A) permission intersection (`user_tools ∩ agent_tools`) so a low-privilege
   user can never escalate privileges through a high-privilege agent.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, create_model

from firewall.policy.schema import (
    PRIMITIVE_TYPE_MAP,
    GuardConfig,
    PolicyDocument,
    ToolPolicyConfig,
)

DEFAULT_POLICY_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent / "policies" / "default.yaml"
)


class PolicyConfigError(Exception):
    """Raised at startup/reload when a YAML policy file is invalid or malformed."""


class PolicyViolationError(Exception):
    """Raised at runtime when a request violates RBAC, A2A scope, or strict argument schema."""

    def __init__(self, message: str, *, rule: str = "policy") -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True)
class CompiledToolPolicy:
    """Pre-compiled O(1) runtime validator and deep-guard config for `(role, tool_name)`."""

    role: str
    tool_name: str
    config: ToolPolicyConfig
    arg_validator: type[BaseModel]

    @property
    def guard(self) -> GuardConfig:
        return self.config.guard

    def validate_arguments(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Validate tool call arguments against strict Pydantic schema (`extra='forbid'`)."""
        try:
            validated = self.arg_validator.model_validate(arguments)
        except ValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            )
            raise PolicyViolationError(
                f"Argument validation failed for tool '{self.tool_name}': {details}",
                rule="pydantic_schema",
            ) from exc
        return validated.model_dump()


class PolicyEngine:
    """In-memory O(1) Zero-Trust policy evaluator supporting atomic hot-reload."""

    def __init__(self, document: PolicyDocument) -> None:
        self._document = document
        self._table: dict[tuple[str, str], CompiledToolPolicy] = {}
        self._role_tools: dict[str, frozenset[str]] = {}
        self._compile(document)

    def _compile(self, document: PolicyDocument) -> None:
        new_table: dict[tuple[str, str], CompiledToolPolicy] = {}
        new_role_tools: dict[str, frozenset[str]] = {}

        for role_name, role_cfg in document.roles.items():
            new_role_tools[role_name] = frozenset(role_cfg.tools.keys())
            for tool_name, tool_cfg in role_cfg.tools.items():
                field_definitions: dict[str, Any] = {
                    arg_name: (PRIMITIVE_TYPE_MAP[arg_type], ...)
                    for arg_name, arg_type in tool_cfg.allowed_args.items()
                }
                model_name = f"Args_{role_name}_{tool_name}"
                strict_arg_model = create_model(
                    model_name,
                    __config__=ConfigDict(extra="forbid", strict=True, frozen=True),
                    **field_definitions,
                )
                new_table[(role_name, tool_name)] = CompiledToolPolicy(
                    role=role_name,
                    tool_name=tool_name,
                    config=tool_cfg,
                    arg_validator=strict_arg_model,
                )

        # Atomic pointer swap (thread/async-safe hot reload!)
        self._document = document
        self._table = new_table
        self._role_tools = new_role_tools

    @classmethod
    def from_yaml_text(cls, yaml_text: str) -> PolicyEngine:
        """Parse and strictly validate a YAML string into a compiled `PolicyEngine`."""
        try:
            raw_data = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            raise PolicyConfigError(f"Invalid YAML syntax: {exc}") from exc

        if not isinstance(raw_data, dict):
            raise PolicyConfigError("Policy YAML root must be a mapping/object")

        try:
            doc = PolicyDocument.model_validate(raw_data)
        except ValidationError as exc:
            raise PolicyConfigError(f"Policy schema validation failed:\n{exc}") from exc

        return cls(doc)

    @classmethod
    def from_yaml_file(cls, path: Path | str = DEFAULT_POLICY_PATH) -> PolicyEngine:
        """Load and compile a YAML policy file from disk (crashes loudly on bad config)."""
        file_path = Path(path)
        if not file_path.exists():
            raise PolicyConfigError(f"Policy file not found: {file_path}")
        return cls.from_yaml_text(file_path.read_text(encoding="utf-8"))

    def reload_from_file(self, path: Path | str = DEFAULT_POLICY_PATH) -> None:
        """Hot-reload YAML from disk with atomic swap (keeps old policy if new YAML is invalid)."""
        file_path = Path(path)
        if not file_path.exists():
            raise PolicyConfigError(f"Policy file not found: {file_path}")
        raw_data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise PolicyConfigError("Policy YAML root must be a mapping/object")
        try:
            doc = PolicyDocument.model_validate(raw_data)
        except ValidationError as exc:
            raise PolicyConfigError(f"Policy schema validation failed:\n{exc}") from exc
        self._compile(doc)

    def allowed_tools_for(
        self,
        user_role: str,
        *,
        agent_role: str | None = None,
    ) -> frozenset[str]:
        """Return allowed tool names for `user_role` (intersected with `agent_role` if A2A).

        Default-Deny: Unknown roles receive `frozenset()` (zero tools).
        A2A Intersection: `effective = user_tools ∩ agent_tools`.
        """
        user_tools = self._role_tools.get(user_role, frozenset())
        if agent_role is not None and agent_role.strip():
            agent_tools = self._role_tools.get(agent_role.strip(), frozenset())
            return user_tools & agent_tools
        return user_tools

    def authorize_and_validate(
        self,
        *,
        user_role: str,
        tool_name: str,
        arguments: dict[str, Any],
        agent_role: str | None = None,
    ) -> tuple[CompiledToolPolicy, list[CompiledToolPolicy]]:
        """Enforce Default-Deny RBAC, A2A intersection, and strict Pydantic argument schema.

        Returns `(primary_user_policy, all_applicable_policies)`.
        When `agent_role` is present (A2A delegation), BOTH the human user's role policy
        AND the acting agent's role policy must authorize `tool_name` and pass argument
        validation — ensuring effective privilege is strictly `user ∩ agent`!
        """
        user_policy = self._table.get((user_role, tool_name))
        if user_policy is None:
            raise PolicyViolationError(
                f"Access denied (RBAC): role '{user_role}' is not authorized for tool '{tool_name}'",
                rule="rbac",
            )

        policies_to_enforce = [user_policy]

        if agent_role is not None and agent_role.strip():
            clean_agent_role = agent_role.strip()
            agent_policy = self._table.get((clean_agent_role, tool_name))
            if agent_policy is None:
                raise PolicyViolationError(
                    f"Access denied (A2A): delegated agent role '{clean_agent_role}' "
                    f"is not authorized for tool '{tool_name}'",
                    rule="a2a_intersection",
                )
            if clean_agent_role != user_role:
                policies_to_enforce.append(agent_policy)

        for pol in policies_to_enforce:
            pol.validate_arguments(arguments)

        return user_policy, policies_to_enforce
