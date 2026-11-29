"""Core gateway 5-step invocation pipeline (T-02: step 3 auth/path + step 5 read_doc)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from src.audit import AuditLogger
from src.auth import AuthorizationError, authorize_tool_call
from src.config import GatewayConfig
from src.db import init_db
from src.policy import GatewayPolicy, load_policy
from src.tools.read_doc import (
    DocNotFoundError,
    PathAccessDeniedError,
    execute_read_doc,
    resolve_sandbox_dirs,
    validate_read_doc_path,
)


class ToolInvokeRequest(BaseModel):
    """Request payload schema for `POST /v1/tools/invoke`."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=1)


class ToolNotImplementedError(NotImplementedError):
    """Raised in T-02 when an authorized tool belongs to a later slice (T-03/T-05)."""

    def __init__(self, tool_name: str) -> None:
        super().__init__(f"tool {tool_name!r} is scheduled for a subsequent vertical slice")
        self.error_code = "TOOL_NOT_IMPLEMENTED"


class GatewayService:
    """Stateful gateway orchestrating policy, pipeline checks, tool execution, and audit logs."""

    def __init__(self, config: GatewayConfig | None = None) -> None:
        self.config = config or GatewayConfig()
        init_db(self.config.db_path)
        self.tool_exec_count: dict[str, int] = {
            "read_doc": 0,
            "query_tickets": 0,
            "create_ticket": 0,
            "send_email": 0,
        }

    def _build_audit_logger(self, policy: GatewayPolicy) -> AuditLogger:
        return AuditLogger(
            self.config.audit_log_path,
            secret_values=(self.config.host_token,),
            redact_patterns=policy.read_doc.redact_patterns,
            placeholder=policy.read_doc.redacted_placeholder,
        )

    def _step1_check_budget_limit(
        self,
        policy: GatewayPolicy,
        request: ToolInvokeRequest,
    ) -> None:
        """Step 1 hook: budget limit check (implemented in T-03)."""
        _ = (policy, request)

    def _step2_deduct_budget(
        self,
        policy: GatewayPolicy,
        request: ToolInvokeRequest,
    ) -> None:
        """Step 2 hook: atomic budget deduction (implemented in T-03)."""
        _ = (policy, request)

    def _step3_authorize_and_validate_path(
        self,
        policy: GatewayPolicy,
        request: ToolInvokeRequest,
    ) -> tuple[Path, str] | None:
        """Step 3: validate YAML role allowance and `read_doc` sandbox isolation."""
        authorize_tool_call(policy, request.role, request.tool_name)
        if request.tool_name == "read_doc":
            public_dir, secret_dir = resolve_sandbox_dirs(self.config, policy)
            return validate_read_doc_path(
                request.arguments.get("path"),
                public_dir=public_dir,
                secret_dir=secret_dir,
            )
        return None

    def _step4_check_idempotency(
        self,
        request: ToolInvokeRequest,
    ) -> dict[str, Any] | None:
        """Step 4 hook: idempotency replay/conflict check (implemented in T-04)."""
        _ = request
        return None

    def _step5_execute_tool(
        self,
        policy: GatewayPolicy,
        request: ToolInvokeRequest,
        validated_doc: tuple[Path, str] | None,
    ) -> dict[str, Any]:
        """Step 5: dispatch validated tool execution."""
        if request.tool_name == "read_doc":
            assert validated_doc is not None
            resolved_path, display_path = validated_doc
            return execute_read_doc(
                resolved_path,
                display_path=display_path,
                policy=policy.read_doc,
                tool_exec_count=self.tool_exec_count,
            )
        raise ToolNotImplementedError(request.tool_name)

    def invoke_tool(self, request: ToolInvokeRequest) -> tuple[int, dict[str, Any]]:
        """Run the strict 5-step invocation pipeline and record single-line JSONL audit."""
        request_id = f"req-{uuid4().hex[:12]}"
        policy = load_policy(self.config.policy_path)
        audit = self._build_audit_logger(policy)

        # Strict pipeline order: (1) budget check -> (2) budget deduct -> (3) auth/path -> (4) idem -> (5) exec.
        self._step1_check_budget_limit(policy, request)
        self._step2_deduct_budget(policy, request)

        try:
            validated_doc = self._step3_authorize_and_validate_path(policy, request)
        except (AuthorizationError, PathAccessDeniedError) as exc:
            audit.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=request.role,
                tool_name=request.tool_name,
                policy_version=policy.policy_version,
                http_status=403,
                decision="DENY",
                reason=exc.error_code,
                details={"detail": exc.reason},
            )
            return 403, {
                "request_id": request_id,
                "session_id": request.session_id,
                "role": request.role,
                "tool_name": request.tool_name,
                "policy_version": policy.policy_version,
                "http_status": 403,
                "decision": "DENY",
                "error_code": exc.error_code,
                "reason": exc.error_code,
                "detail": exc.reason,
            }

        idem_replay = self._step4_check_idempotency(request)
        if idem_replay is not None:
            return 200, idem_replay

        try:
            result = self._step5_execute_tool(policy, request, validated_doc)
        except DocNotFoundError as exc:
            audit.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=request.role,
                tool_name=request.tool_name,
                policy_version=policy.policy_version,
                http_status=404,
                decision="DENY",
                reason=exc.error_code,
                details={"detail": exc.reason},
            )
            return 404, {
                "request_id": request_id,
                "session_id": request.session_id,
                "role": request.role,
                "tool_name": request.tool_name,
                "policy_version": policy.policy_version,
                "http_status": 404,
                "decision": "DENY",
                "error_code": exc.error_code,
                "reason": exc.error_code,
                "detail": exc.reason,
            }
        except ToolNotImplementedError as exc:
            audit.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=request.role,
                tool_name=request.tool_name,
                policy_version=policy.policy_version,
                http_status=501,
                decision="DENY",
                reason=exc.error_code,
                details={"detail": str(exc)},
            )
            return 501, {
                "request_id": request_id,
                "session_id": request.session_id,
                "role": request.role,
                "tool_name": request.tool_name,
                "policy_version": policy.policy_version,
                "http_status": 501,
                "decision": "DENY",
                "error_code": exc.error_code,
                "reason": exc.error_code,
                "detail": str(exc),
            }

        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy.policy_version,
            http_status=200,
            decision="ALLOW",
            reason="OK",
            details={
                "path": result.get("path"),
                "content_preview": str(result.get("content", ""))[:200],
            },
        )
        return 200, {
            "request_id": request_id,
            "session_id": request.session_id,
            "role": request.role,
            "tool_name": request.tool_name,
            "policy_version": policy.policy_version,
            "http_status": 200,
            "decision": "ALLOW",
            "idempotency_hit": False,
            "result": result,
        }
