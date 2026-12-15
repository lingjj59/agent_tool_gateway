"""Configuration management for agent-tool-gateway."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PROJECT_ROOT = Path(__file__).resolve().parent.parent
# Deprecated legacy weak token literal retained ONLY so downstream outbound secret
# scanners/denylists can continue blocking it. NEVER used as a fallback default for
# `GatewayConfig.host_token` (which fails closed as "" when GATEWAY_HOST_TOKEN is unset).
LEGACY_WEAK_HOST_TOKEN = "local-dev-host-token"
DEFAULT_HOST_TOKEN = LEGACY_WEAK_HOST_TOKEN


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

    def __post_init__(self) -> None:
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

        object.__setattr__(self, "project_root", root)
        object.__setattr__(self, "runtime_dir", runtime)
        object.__setattr__(self, "policy_path", policy)
        object.__setattr__(self, "db_path", db)
        object.__setattr__(self, "audit_log_path", audit)
        object.__setattr__(self, "sandbox_dir", sandbox)
