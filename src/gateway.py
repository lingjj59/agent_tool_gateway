"""Core gateway 5-step invocation pipeline (T-03: budget steps 1-2 + auth/path step 3 + tools step 5)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from src.audit import AuditLogger
from src.auth import AuthorizationError, authorize_tool_call
from src.config import GatewayConfig
from src.db import get_connection, init_db, transaction
from src.policy import GatewayPolicy, RolePolicy, load_policy
from src.tools.read_doc import (
    DocNotFoundError,
    PathAccessDeniedError,
    execute_read_doc,
    resolve_sandbox_dirs,
    validate_read_doc_path,
)
from src.tools.tickets import (
    InvalidToolArgumentsError,
    execute_create_ticket,
    execute_query_tickets,
    seed_tickets,
)


class ToolInvokeRequest(BaseModel):
    """Request payload schema for `POST /v1/tools/invoke`."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=1)


class BudgetExceededError(PermissionError):
    """Raised in step 1 when `budget_used >= budget_limit` (HTTP 429)."""

    def __init__(self, session_id: str, budget_used: int, budget_limit: int) -> None:
        super().__init__(
            f"session {session_id!r} exceeded budget limit ({budget_used}/{budget_limit})"
        )
        self.error_code = "BUDGET_EXCEEDED"
        self.reason = str(self)


class SessionRoleMismatchError(PermissionError):
    """Raised when an existing `session_id` is reused with a different role (HTTP 403)."""

    def __init__(self, session_id: str, expected_role: str, actual_role: str) -> None:
        super().__init__(
            f"session {session_id!r} belongs to role {expected_role!r}, not {actual_role!r}"
        )
        self.error_code = "SESSION_ROLE_MISMATCH"
        self.reason = str(self)


class ToolNotImplementedError(NotImplementedError):
    """Raised when an authorized tool belongs to a subsequent vertical slice."""

    def __init__(self, tool_name: str) -> None:
        super().__init__(f"tool {tool_name!r} is scheduled for a subsequent vertical slice")
        self.error_code = "TOOL_NOT_IMPLEMENTED"


class GatewayService:
    """Stateful gateway orchestrating policy, pipeline checks, tool execution, and audit logs."""

    def __init__(
        self,
        config: GatewayConfig | None = None,
        *,
        seed_default_tickets: bool = False,
    ) -> None:
        self.config = config or GatewayConfig()
        init_db(self.config.db_path)
        if seed_default_tickets:
            seed_tickets(self.config.db_path)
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

    def _error_response(
        self,
        audit: AuditLogger,
        *,
        request_id: str,
        request: ToolInvokeRequest,
        policy_version: str,
        http_status: int,
        error_code: str,
        detail: str,
    ) -> tuple[int, dict[str, Any]]:
        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy_version,
            http_status=http_status,
            decision="DENY",
            reason=error_code,
            details={"detail": detail, "arguments": request.arguments},
        )
        return http_status, {
            "request_id": request_id,
            "session_id": request.session_id,
            "role": request.role,
            "tool_name": request.tool_name,
            "policy_version": policy_version,
            "http_status": http_status,
            "decision": "DENY",
            "error_code": error_code,
            "reason": error_code,
            "detail": detail,
        }

    def _step1_and_2_check_and_deduct_budget(
        self,
        role_policy: RolePolicy,
        request: ToolInvokeRequest,
    ) -> None:
        """Steps 1 & 2: atomically check session budget limit (429) and deduct 1 unit."""
        now = datetime.now(UTC).isoformat()
        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?;",
                (request.session_id,),
            ).fetchone()

            if row is None:
                budget_limit = role_policy.budget_limit
                budget_used = 0
                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, role, budget_limit, budget_used, created_at, updated_at
                    ) VALUES (?, ?, ?, 0, ?, ?);
                    """,
                    (request.session_id, request.role, budget_limit, now, now),
                )
            else:
                if row["role"] != request.role:
                    raise SessionRoleMismatchError(
                        request.session_id,
                        expected_role=str(row["role"]),
                        actual_role=request.role,
                    )
                budget_limit = int(row["budget_limit"])
                budget_used = int(row["budget_used"])

            # Step 1: enforce hard stop without incrementing budget_used when exhausted.
            if budget_used >= budget_limit:
                raise BudgetExceededError(request.session_id, budget_used, budget_limit)

            # Step 2: deduct atomically so subsequent 403/409 rejections still consume budget.
            cursor = conn.execute(
                """
                UPDATE sessions
                SET budget_used = budget_used + 1, updated_at = ?
                WHERE session_id = ? AND budget_used < ?;
                """,
                (now, request.session_id, budget_limit),
            )
            if cursor.rowcount != 1:
                raise BudgetExceededError(request.session_id, budget_used, budget_limit)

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
        if request.tool_name == "create_ticket":
            return execute_create_ticket(
                self.config.db_path,
                session_id=request.session_id,
                arguments=request.arguments,
                tool_exec_count=self.tool_exec_count,
            )
        if request.tool_name == "query_tickets":
            return execute_query_tickets(
                self.config.db_path,
                arguments=request.arguments,
                tool_exec_count=self.tool_exec_count,
            )
        raise ToolNotImplementedError(request.tool_name)

    def get_session(self, session_id: str) -> tuple[int, dict[str, Any]]:
        """Read-only lookup of session role and budget state for CLI/tests."""
        conn = get_connection(self.config.db_path)
        try:
            row = conn.execute(
                """
                SELECT session_id, role, budget_limit, budget_used, created_at, updated_at
                FROM sessions
                WHERE session_id = ?;
                """,
                (session_id,),
            ).fetchone()
        finally:
            conn.close()

        if row is None:
            return 404, {
                "error_code": "SESSION_NOT_FOUND",
                "detail": f"session {session_id!r} not found",
            }

        budget_limit = int(row["budget_limit"])
        budget_used = int(row["budget_used"])
        return 200, {
            "session_id": str(row["session_id"]),
            "role": str(row["role"]),
            "budget_limit": budget_limit,
            "budget_used": budget_used,
            "budget_remaining": max(0, budget_limit - budget_used),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def invoke_tool(self, request: ToolInvokeRequest) -> tuple[int, dict[str, Any]]:
        """Run the strict 5-step invocation pipeline and record single-line JSONL audit."""
        request_id = f"req-{uuid4().hex[:12]}"
        policy = load_policy(self.config.policy_path)
        audit = self._build_audit_logger(policy)

        # Unregistered roles cannot create session budget rows; let step 3 deny cleanly with 403.
        role_policy = policy.roles.get(request.role)  # type: ignore[arg-type]
        if role_policy is not None:
            try:
                self._step1_and_2_check_and_deduct_budget(role_policy, request)
            except BudgetExceededError as exc:
                return self._error_response(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    http_status=429,
                    error_code=exc.error_code,
                    detail=exc.reason,
                )
            except SessionRoleMismatchError as exc:
                return self._error_response(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    http_status=403,
                    error_code=exc.error_code,
                    detail=exc.reason,
                )

        # Step 3: role & path authorization (runs after step 2 so 403 consumes budget).
        try:
            validated_doc = self._step3_authorize_and_validate_path(policy, request)
        except (AuthorizationError, PathAccessDeniedError) as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=403,
                error_code=exc.error_code,
                detail=exc.reason,
            )

        # Step 4: idempotency check hook (T-04).
        idem_replay = self._step4_check_idempotency(request)
        if idem_replay is not None:
            return 200, idem_replay

        # Step 5: tool execution.
        try:
            result = self._step5_execute_tool(policy, request, validated_doc)
        except InvalidToolArgumentsError as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=400,
                error_code=exc.error_code,
                detail=exc.reason,
            )
        except DocNotFoundError as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=404,
                error_code=exc.error_code,
                detail=exc.reason,
            )
        except ToolNotImplementedError as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=501,
                error_code=exc.error_code,
                detail=str(exc),
            )

        audit_details: dict[str, Any] = {"arguments": request.arguments}
        if request.tool_name == "read_doc":
            audit_details["path"] = result.get("path")
            audit_details["content_preview"] = str(result.get("content", ""))[:200]
        elif request.tool_name == "create_ticket":
            audit_details["ticket_id"] = result.get("ticket_id")
        elif request.tool_name == "query_tickets":
            audit_details["count"] = result.get("count")

        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy.policy_version,
            http_status=200,
            decision="ALLOW",
            reason="OK",
            details=audit_details,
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
