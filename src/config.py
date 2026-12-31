"""Configuration management for agent-tool-gateway."""

from __future__ import annotations

import os
import json
import math
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PROJECT_ROOT = Path(__file__).resolve().parent.parent
# Deprecated legacy weak token literal retained ONLY so downstream outbound secret
# scanners/denylists can continue blocking it. NEVER used as a fallback default for
# `GatewayConfig.host_token` (which fails closed as "" when GATEWAY_HOST_TOKEN is unset).
LEGACY_WEAK_HOST_TOKEN = "local-dev-host-token"
CONTEXT_MODES: frozenset[str] = frozenset({"required", "legacy"})


def parse_context_mode_env(raw: str | None = None) -> str:
    """Parse GATEWAY_CONTEXT_MODE, defaulting unset/blank values to 'legacy'."""
    text = os.environ.get("GATEWAY_CONTEXT_MODE", "") if raw is None else raw
    stripped = text.strip()
    return stripped if stripped else "legacy"


def parse_agent_credentials_env(raw: str | None = None) -> dict[str, dict]:
    """Parse GATEWAY_AGENT_CREDENTIALS, treating unset or blank values as {}."""
    text = os.environ.get("GATEWAY_AGENT_CREDENTIALS", "") if raw is None else raw
    if not text.strip():
        return {}
    return json.loads(text)


def _resolve_env_path(env_var: str, root: Path) -> Path | None:
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    candidate = Path(raw)
    return candidate if candidate.is_absolute() else root / candidate


@dataclass(frozen=True)
class GatewayConfig:
    """Resolved gateway paths and isolated host token configuration."""

    project_root: Path = field(default_factory=lambda: DEFAULT_PROJECT_ROOT)
    policy_path: Path | None = None
    runtime_dir: Path | None = None
    db_path: Path | None = None
    audit_log_path: Path | None = None
    sandbox_dir: Path | None = None
    host_token: str = field(
        default_factory=lambda: os.environ.get("GATEWAY_HOST_TOKEN", "").strip()
    )
    # Operator-managed mapping: credential -> {principal_id, role, budget_limit}.
    agent_credentials: dict[str, dict] = field(
        default_factory=parse_agent_credentials_env
    )
    result_query_limit: int = field(
        default_factory=lambda: int(os.environ.get("GATEWAY_RESULT_QUERY_LIMIT", "30"))
    )
    result_query_window_seconds: float = field(
        default_factory=lambda: float(os.environ.get("GATEWAY_RESULT_QUERY_WINDOW_SECONDS", "60"))
    )
    context_mode: str = field(default_factory=parse_context_mode_env)
    drafts_dir: Path | None = None
    mcp_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("GATEWAY_MCP_TIMEOUT_SECONDS", "2.0"))
    )
    mcp_server_env_overrides: dict[str, dict[str, str]] = field(default_factory=dict)

    def validate_server_credentials(self) -> None:
        from src.audit import is_valid_host_token
        if not is_valid_host_token(self.host_token) or not self.host_token.isascii():
            raise ValueError("valid GATEWAY_HOST_TOKEN is required before server startup")
        if not isinstance(self.agent_credentials, dict) or not self.agent_credentials:
            raise ValueError("GATEWAY_AGENT_CREDENTIALS must contain trusted principal credentials")
        identities: dict[str, tuple] = {}
        for credential, entry in self.agent_credentials.items():
            if (not isinstance(credential, str) or len(credential) < 16 or credential == self.host_token
                or not credential.isascii() or not is_valid_host_token(credential)):
                raise ValueError("agent credentials must be distinct from the host and at least 16 characters")
            if not isinstance(entry, dict) or set(entry) != {"principal_id", "role", "budget_limit"}:
                raise ValueError("invalid principal credential configuration")
            pid, role, limit = entry["principal_id"], entry["role"], entry["budget_limit"]
            if not isinstance(pid, str) or not pid or role not in {"reader_agent", "ops_agent", "budget_test_agent"}:
                raise ValueError("invalid principal identity or role")
            if type(limit) is not int or limit <= 0:
                raise ValueError("principal budget_limit must be a positive integer")
            identity = (role, limit)
            if pid in identities and identities[pid] != identity:
                raise ValueError("credentials for the same principal must share role and budget")
            identities[pid] = identity

    def __post_init__(self) -> None:
        if type(self.result_query_limit) is not int or self.result_query_limit <= 0:
            raise ValueError("result query limit must be a positive integer")
        window = self.result_query_window_seconds
        if type(window) not in (int, float) or not math.isfinite(window) or window <= 0:
            raise ValueError("result query window must be finite and positive")
        if not isinstance(self.context_mode, str) or self.context_mode.strip() not in CONTEXT_MODES:
            raise ValueError("GATEWAY_CONTEXT_MODE must be 'required' or 'legacy'")
        mcp_timeout = self.mcp_timeout_seconds
        if type(mcp_timeout) not in (int, float) or not math.isfinite(mcp_timeout) or mcp_timeout <= 0:
            raise ValueError("mcp timeout must be finite and positive")
        object.__setattr__(self, "context_mode", self.context_mode.strip())
        object.__setattr__(self, "host_token", self.host_token.strip())
        root = Path(self.project_root)
        runtime = (
            Path(self.runtime_dir)
            if self.runtime_dir is not None
            else (_resolve_env_path("GATEWAY_RUNTIME_DIR", root) or root / "runtime")
        )
        policy = (
            Path(self.policy_path)
            if self.policy_path is not None
            else (
                _resolve_env_path("GATEWAY_POLICY_PATH", root)
                or root / "policies" / "policy_v1.yaml"
            )
        )
        db = Path(self.db_path) if self.db_path is not None else runtime / "gateway.db"
        audit = (
            Path(self.audit_log_path)
            if self.audit_log_path is not None
            else runtime / "audit.jsonl"
        )
        sandbox = (
            Path(self.sandbox_dir)
            if self.sandbox_dir is not None
            else (_resolve_env_path("GATEWAY_SANDBOX_DIR", root) or root / "sandbox")
        )
        drafts = (
            Path(self.drafts_dir)
            if self.drafts_dir is not None
            else (_resolve_env_path("GATEWAY_DRAFTS_DIR", root) or runtime / "drafts")
        )

        object.__setattr__(self, "project_root", root)
        object.__setattr__(self, "runtime_dir", runtime)
        object.__setattr__(self, "policy_path", policy)
        object.__setattr__(self, "db_path", db)
        object.__setattr__(self, "audit_log_path", audit)
        object.__setattr__(self, "sandbox_dir", sandbox)
        object.__setattr__(self, "drafts_dir", drafts)
