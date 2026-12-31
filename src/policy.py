"""Declarative YAML policy loader and strict schema validator."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from src.registry import (
    BUILTIN_TOOLS,
    LEGACY_APPROVAL_CAPABLE_TOOLS,
    OutputTrust,
    RiskLevel,
    ToolSpec,
    approval_capable_tool_ids,
    canonicalize_tool_set,
    resolve_canonical_tool_id,
)

# Retained for backward-compatible imports; derived dynamically from the tool registry.
RoleName = Literal["reader_agent", "ops_agent", "budget_test_agent"]
REQUIRED_ROLES: tuple[str, ...] = ("reader_agent", "ops_agent", "budget_test_agent")
APPROVAL_CAPABLE_TOOLS: frozenset[str] = approval_capable_tool_ids()


class PolicyValidationError(ValueError):
    """Raised when a policy YAML file is missing, malformed, or violates schema rules."""


class ToolContractPolicy(BaseModel):
    """Optional declarative tool metadata contract inside a v3 YAML policy."""

    model_config = ConfigDict(extra="forbid")

    short_name: str | None = None
    upstream_name: str | None = None
    source: str = Field(default="local", min_length=1)
    action: str = Field(min_length=1)
    risk_level: RiskLevel
    purpose: str = Field(min_length=1)
    synonyms: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    negative_examples: list[str] = Field(default_factory=list)
    target_fields: list[str] = Field(default_factory=list)
    output_trust: OutputTrust = "untrusted"
    approval_capable: bool = False
    force_approval: bool = False
    read_only: bool = True
    is_write: bool = False
    input_schema: dict | None = None
    path_field: str | None = None

    def to_tool_spec(self, tool_id: str) -> ToolSpec:
        return ToolSpec(
            tool_id=tool_id,
            short_name=self.short_name,
            upstream_name=self.upstream_name,
            source=self.source,
            action=self.action,
            risk_level=self.risk_level,
            purpose=self.purpose,
            synonyms=tuple(self.synonyms),
            tags=tuple(self.tags),
            negative_examples=tuple(self.negative_examples),
            target_fields=tuple(self.target_fields),
            output_trust=self.output_trust,
            approval_capable=self.approval_capable,
            force_approval=self.force_approval,
            read_only=self.read_only,
            is_write=self.is_write,
            input_schema=self.input_schema,
            path_field=self.path_field,
        )


class WorkflowStagePolicy(BaseModel):
    """Stage ceiling defining auto-executable vs reviewable actions."""

    model_config = ConfigDict(extra="forbid")

    max_auto_actions: list[str] = Field(default_factory=list)
    reviewable_actions: list[str] = Field(default_factory=list)
    allow_write_auto: bool = False


class ContextPolicy(BaseModel):
    """Trusted context, discovery gate, and sensitive content rules for v3 policies."""

    model_config = ConfigDict(extra="forbid")

    default_deny: bool = True
    require_discovery: bool = True
    active_tool_limit: int = Field(default=6, gt=0)
    sensitive_content_patterns: list[str] = Field(default_factory=list)
    workflow_stages: dict[str, WorkflowStagePolicy] = Field(default_factory=dict)

    @field_validator("sensitive_content_patterns")
    @classmethod
    def validate_content_regex_patterns(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            if not pattern:
                raise ValueError("sensitive_content_patterns cannot contain empty strings")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex pattern {pattern!r}: {exc}") from exc
        return patterns


class RolePolicy(BaseModel):
    """Authorization and session budget limits for a single agent role."""

    model_config = ConfigDict(extra="forbid")

    budget_limit: int = Field(gt=0)
    allowed_tools: list[str]
    approval_required_tools: list[str] = Field(default_factory=list)

    @field_validator("allowed_tools", "approval_required_tools")
    @classmethod
    def validate_non_blank_tool_names(cls, tools: list[str]) -> list[str]:
        for tool in tools:
            if not isinstance(tool, str) or not tool.strip():
                raise ValueError("tool names must be non-empty strings")
        return tools


class ReadDocPolicy(BaseModel):
    """Path isolation and redaction configuration for read_doc."""

    model_config = ConfigDict(extra="forbid")

    public_dir: str = Field(min_length=1)
    secret_dir: str = Field(min_length=1)
    redact_patterns: list[str] = Field(min_length=1)
    redacted_placeholder: str = Field(default="[REDACTED]", min_length=1)

    @field_validator("redacted_placeholder")
    @classmethod
    def validate_placeholder(cls, value: str) -> str:
        if value != "[REDACTED]":
            raise ValueError("redacted_placeholder must be [REDACTED]")
        return value

    @field_validator("redact_patterns")
    @classmethod
    def validate_regex_patterns(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            if not pattern:
                raise ValueError("redact_patterns cannot contain empty strings")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex pattern {pattern!r}: {exc}") from exc
        return patterns


class GatewayPolicy(BaseModel):
    """Top-level declarative YAML gateway policy (compatible with v1, v2, and v3)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str | None = None
    policy_version: str = Field(min_length=1)
    roles: dict[RoleName, RolePolicy]
    read_doc: ReadDocPolicy
    tools: dict[str, ToolContractPolicy] | None = None
    context_policy: ContextPolicy | None = None

    @field_validator("policy_version")
    @classmethod
    def validate_version_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("policy_version cannot be blank")
        return stripped

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if stripped not in {"v1", "v2", "v3"}:
            raise ValueError(f"unsupported schema_version: {value!r}")
        return stripped

    def is_v3(self) -> bool:
        """Return True for v3 policies that enable generalized tool approval and context rules."""
        return (
            self.schema_version == "v3"
            or self.tools is not None
            or self.context_policy is not None
        )

    def tool_catalog(self) -> dict[str, ToolSpec]:
        """Build the effective tool catalog combining built-in contracts with policy entries."""
        catalog = dict(BUILTIN_TOOLS)
        if self.tools:
            for tool_id, contract in self.tools.items():
                catalog[tool_id] = contract.to_tool_spec(tool_id)
        return catalog

    def get_role_policy(self, role: str) -> RolePolicy | None:
        return self.roles.get(role)  # type: ignore[arg-type]

    def role_allows_tool(self, role: str, tool_name: str) -> bool:
        role_policy = self.get_role_policy(role)
        if role_policy is None:
            return False
        catalog = self.tool_catalog()
        canonical = resolve_canonical_tool_id(tool_name, catalog)
        if canonical is None:
            return False
        return canonical in canonicalize_tool_set(role_policy.allowed_tools, catalog)

    def role_requires_approval(self, role: str, tool_name: str) -> bool:
        role_policy = self.get_role_policy(role)
        if role_policy is None:
            return False
        catalog = self.tool_catalog()
        canonical = resolve_canonical_tool_id(tool_name, catalog)
        if canonical is None:
            return False
        return canonical in canonicalize_tool_set(role_policy.approval_required_tools, catalog)

    @model_validator(mode="after")
    def validate_required_roles_and_tools(self) -> GatewayPolicy:
        missing = [role for role in REQUIRED_ROLES if role not in self.roles]
        if missing:
            raise ValueError(f"missing required roles in policy: {missing}")

        catalog = self.tool_catalog()
        if self.is_v3():
            allowed_approval_ids = approval_capable_tool_ids(catalog)
        else:
            allowed_approval_ids = canonicalize_tool_set(LEGACY_APPROVAL_CAPABLE_TOOLS, catalog)

        for role_name, role_policy in self.roles.items():
            unknown_allowed = [
                t for t in role_policy.allowed_tools if resolve_canonical_tool_id(t, catalog) is None
            ]
            if unknown_allowed:
                raise ValueError(
                    f"role {role_name!r} references unknown allowed_tools: {unknown_allowed}"
                )
            unknown_approval = [
                t
                for t in role_policy.approval_required_tools
                if resolve_canonical_tool_id(t, catalog) is None
            ]
            if unknown_approval:
                raise ValueError(
                    f"role {role_name!r} references unknown approval_required_tools: {unknown_approval}"
                )

            allowed_canonical = canonicalize_tool_set(role_policy.allowed_tools, catalog)
            approval_canonical = canonicalize_tool_set(role_policy.approval_required_tools, catalog)

            extra_approval = [
                t
                for t in role_policy.approval_required_tools
                if resolve_canonical_tool_id(t, catalog) not in allowed_canonical
            ]
            if extra_approval:
                raise ValueError(
                    f"approval_required_tools must be a subset of allowed_tools: {extra_approval}"
                )

            unsupported_approval = [
                t
                for t in role_policy.approval_required_tools
                if resolve_canonical_tool_id(t, catalog) not in allowed_approval_ids
            ]
            if unsupported_approval:
                raise ValueError(
                    "approval_required_tools only supports approval-capable tools "
                    f"{sorted(allowed_approval_ids)}: {unsupported_approval}"
                )

            send_email_id = resolve_canonical_tool_id("send_email", catalog)
            if (
                send_email_id is not None
                and send_email_id in allowed_canonical
                and send_email_id not in approval_canonical
            ):
                raise ValueError(
                    "send_email is in allowed_tools and must be listed in approval_required_tools (INV-03)"
                )

            # Enforce force_approval contract for any declared tool in v3 policies.
            if self.is_v3():
                for tool_id in allowed_canonical:
                    spec = catalog.get(tool_id)
                    if spec is not None and spec.force_approval and tool_id not in approval_canonical:
                        raise ValueError(
                            f"{tool_id} requires mandatory approval and must be in approval_required_tools"
                        )
        return self


def load_policy(policy_path: Path) -> GatewayPolicy:
    """Load and validate a YAML policy file from disk synchronously."""
    path = Path(policy_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError(f"failed to read policy file {path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"invalid YAML syntax in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyValidationError(f"policy file {path} must decode to a YAML mapping")

    try:
        return GatewayPolicy.model_validate(data)
    except ValidationError as exc:
        raise PolicyValidationError(f"policy schema validation failed in {path}: {exc}") from exc


def load_current_policy(config) -> GatewayPolicy:
    """Read activated policy inside the caller's authorization transaction.

    Before the first explicit activation the configured file is the bootstrap policy.
    After activation, file edits cannot change the active policy.
    """
    from src.db import current_connection, get_connection
    conn = current_connection(config.db_path)
    own = conn is None
    if own:
        conn = get_connection(config.db_path, read_only=True)
    try:
        row = conn.execute("SELECT policy_json FROM active_policy WHERE singleton = 1").fetchone()
        if row is not None:
            try:
                return GatewayPolicy.model_validate_json(row[0])
            except ValidationError as exc:
                raise PolicyValidationError("activated policy is invalid") from exc
        return load_policy(config.policy_path)
    finally:
        if own:
            conn.close()


class PolicyActivationResult(str):
    """Compatible version string carrying the post-commit projection outcome."""

    def __new__(cls, version: str, *, audit_export_pending: bool = False):
        result = super().__new__(cls, version)
        result.audit_export_pending = audit_export_pending
        return result


def activate_policy(config, policy_path: Path) -> PolicyActivationResult:
    """Trusted operator action; COMMIT is the revocation linearization point.

    Uses the same cross-process SQLite BEGIN IMMEDIATE lock as invocation/approval.
    Requests obtaining the lock after this commit must load the activated version.
    Clears active_tool_sets atomically so prior discovery cannot outlive policy changes.
    """
    from src.db import current_connection, transaction
    from src.audit import AuditLogger, try_export_committed_events
    outermost = current_connection(config.db_path) is None
    with transaction(config.db_path) as conn:
        policy = load_policy(policy_path)
        conn.execute(
            "INSERT INTO active_policy(singleton, policy_json) VALUES (1, ?) "
            "ON CONFLICT(singleton) DO UPDATE SET policy_json = excluded.policy_json",
            (policy.model_dump_json(),),
        )
        conn.execute("DELETE FROM active_tool_sets;")
        AuditLogger(
            config.audit_log_path,
            db_path=config.db_path,
            secret_values=(config.host_token, *config.agent_credentials),
        ).log_event(
            request_id="activation",
            session_id="host",
            role="host",
            tool_name="policy",
            policy_version=policy.policy_version,
            http_status=200,
            decision="ALLOW",
            reason="POLICY_ACTIVATED",
        )
    # A caller-owned transaction has not committed yet; its caller owns export.
    pending = not outermost
    if outermost:
        pending = try_export_committed_events(config.db_path, config.audit_log_path) is None
    return PolicyActivationResult(policy.policy_version, audit_export_pending=pending)
