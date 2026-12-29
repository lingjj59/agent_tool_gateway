"""Declarative YAML policy loader and strict schema validator."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

ToolName = Literal["read_doc", "query_tickets", "create_ticket", "send_email"]
RoleName = Literal["reader_agent", "ops_agent", "budget_test_agent"]
REQUIRED_ROLES: tuple[str, ...] = ("reader_agent", "ops_agent", "budget_test_agent")
APPROVAL_CAPABLE_TOOLS: frozenset[str] = frozenset({"send_email"})


class PolicyValidationError(ValueError):
    """Raised when a policy YAML file is missing, malformed, or violates schema rules."""


class RolePolicy(BaseModel):
    """Authorization and session budget limits for a single agent role."""

    model_config = ConfigDict(extra="forbid")

    budget_limit: int = Field(gt=0)
    allowed_tools: list[ToolName]
    approval_required_tools: list[ToolName] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_approval_subset(self) -> RolePolicy:
        allowed = set(self.allowed_tools)
        extra_approval = [t for t in self.approval_required_tools if t not in allowed]
        if extra_approval:
            raise ValueError(
                f"approval_required_tools must be a subset of allowed_tools: {extra_approval}"
            )
        unsupported_approval = [
            t for t in self.approval_required_tools if t not in APPROVAL_CAPABLE_TOOLS
        ]
        if unsupported_approval:
            raise ValueError(
                "approval_required_tools only supports approval-capable tools "
                f"{sorted(APPROVAL_CAPABLE_TOOLS)}: {unsupported_approval}"
            )
        if "send_email" in allowed and "send_email" not in self.approval_required_tools:
            raise ValueError(
                "send_email is in allowed_tools and must be listed in approval_required_tools (INV-03)"
            )
        return self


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
    """Top-level declarative YAML gateway policy."""

    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(min_length=1)
    roles: dict[RoleName, RolePolicy]
    read_doc: ReadDocPolicy

    @field_validator("policy_version")
    @classmethod
    def validate_version_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("policy_version cannot be blank")
        return stripped

    @model_validator(mode="after")
    def validate_required_roles_present(self) -> GatewayPolicy:
        missing = [role for role in REQUIRED_ROLES if role not in self.roles]
        if missing:
            raise ValueError(f"missing required roles in policy: {missing}")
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
    """
    from src.db import current_connection, transaction
    from src.audit import AuditLogger, try_export_committed_events
    outermost = current_connection(config.db_path) is None
    with transaction(config.db_path) as conn:
        policy = load_policy(policy_path)
        conn.execute("INSERT INTO active_policy(singleton, policy_json) VALUES (1, ?) "
                     "ON CONFLICT(singleton) DO UPDATE SET policy_json = excluded.policy_json",
                     (policy.model_dump_json(),))
        AuditLogger(config.audit_log_path, db_path=config.db_path,
                    secret_values=(config.host_token, *config.agent_credentials)).log_event(
            request_id="activation", session_id="host", role="host", tool_name="policy",
            policy_version=policy.policy_version, http_status=200,
            decision="ALLOW", reason="POLICY_ACTIVATED")
    # A caller-owned transaction has not committed yet; its caller owns export.
    pending = not outermost
    if outermost:
        pending = try_export_committed_events(config.db_path, config.audit_log_path) is None
    return PolicyActivationResult(policy.policy_version, audit_export_pending=pending)
