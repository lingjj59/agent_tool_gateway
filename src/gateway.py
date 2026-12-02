"""Core gateway 5-step invocation pipeline (T-04: budget + auth/path + idempotency + tools)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
import sqlite3
import threading
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from src.approvals import ApprovalDecisionRequest, ApprovalService
from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger
from src.auth import AuthorizationError, authorize_tool_call
from src.config import GatewayConfig
from src.db import get_connection, init_db, transaction
from src.idempotency import (
    IdempotencyConflictError,
    build_replay_response,
    compute_params_hash,
    get_idempotency_record,
    save_idempotency_record,
)
from src.policy import GatewayPolicy, PolicyValidationError, RolePolicy, load_policy
from src.tools.email import create_pending_email_approval, validate_send_email_arguments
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
        self._exec_count_lock = threading.Lock()
        self.approvals = ApprovalService(
            self.config,
            tool_exec_count=self.tool_exec_count,
            exec_count_lock=self._exec_count_lock,
        )

    def _build_audit_logger(self, policy: GatewayPolicy) -> AuditLogger:
        return AuditLogger(
            self.config.audit_log_path,
            secret_values=(self.config.host_token,),
            redact_patterns=policy.read_doc.redact_patterns,
            placeholder=policy.read_doc.redacted_placeholder,
        )

    def _build_read_only_audit_logger(self) -> AuditLogger:
        try:
            return self._build_audit_logger(load_policy(self.config.policy_path))
        except PolicyValidationError:
            return AuditLogger(
                self.config.audit_log_path,
                secret_values=(self.config.host_token,),
                redact_patterns=(DEFAULT_CANARY_PATTERN,),
                placeholder="[REDACTED]",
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
        payload = {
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
        return http_status, audit.sanitize(payload)

    def _build_success_response(
        self,
        *,
        request_id: str,
        request: ToolInvokeRequest,
        policy_version: str,
        http_status: int,
        result: dict[str, Any],
        decision: str = "ALLOW",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "request_id": request_id,
            "session_id": request.session_id,
            "role": request.role,
            "tool_name": request.tool_name,
            "policy_version": policy_version,
            "http_status": http_status,
            "decision": decision,
            "idempotency_hit": False,
            "result": result,
        }
        if "approval_id" in result:
            body["approval_id"] = result["approval_id"]
        return body

    def _log_idempotent_replay(
        self,
        audit: AuditLogger,
        *,
        request_id: str,
        request: ToolInvokeRequest,
        policy_version: str,
        replay_payload: dict[str, Any],
    ) -> None:
        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy_version,
            http_status=200,
            decision="IDEMPOTENT_REPLAY",
            reason="IDEMPOTENCY_HIT",
            idempotency_hit=True,
            details={
                "idempotency_hit": True,
                "idempotency_key": request.idempotency_key,
                "arguments": request.arguments,
                "result": replay_payload.get("result"),
            },
        )

    def _step1_and_2_check_and_deduct_budget(
        self,
        role_policy: RolePolicy | None,
        request: ToolInvokeRequest,
    ) -> None:
        """Steps 1 & 2: atomically check session budget limit (429) and deduct 1 unit."""
        now = datetime.now(UTC).isoformat()
        expected_role: str | None = None
        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?;",
                (request.session_id,),
            ).fetchone()

            if row is None:
                # Preserve compatibility: unregistered roles cannot create new session rows.
                if role_policy is None:
                    return
                expected_role = request.role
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
                expected_role = str(row["role"])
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

        # Reject role mismatch only after committing budget deduction for the existing session.
        if role_policy is not None and expected_role != request.role:
            raise SessionRoleMismatchError(
                request.session_id,
                expected_role=expected_role,
                actual_role=request.role,
            )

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

    def _check_idempotency_in_conn(
        self,
        conn: sqlite3.Connection,
        request: ToolInvokeRequest,
        *,
        params_hash: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        row = get_idempotency_record(conn, request.session_id, request.idempotency_key)
        if row is None:
            return None
        if str(row["tool_name"]) != request.tool_name or str(row["params_hash"]) != params_hash:
            raise IdempotencyConflictError(request.session_id, request.idempotency_key)
        return build_replay_response(str(row["response_json"]), request_id=request_id)

    def _step4_check_idempotency(
        self,
        request: ToolInvokeRequest,
        *,
        params_hash: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        """Step 4: detect same-param replay (200) or different-param conflict (409)."""
        conn = get_connection(self.config.db_path)
        try:
            return self._check_idempotency_in_conn(
                conn,
                request,
                params_hash=params_hash,
                request_id=request_id,
            )
        finally:
            conn.close()

    def _step5_execute_tool(
        self,
        policy: GatewayPolicy,
        request: ToolInvokeRequest,
        validated_doc: tuple[Path, str] | None,
        *,
        conn: sqlite3.Connection,
    ) -> dict[str, Any]:
        """Step 5: dispatch validated tool execution inside caller's SQLite transaction."""
        if request.tool_name == "read_doc":
            assert validated_doc is not None
            resolved_path, display_path = validated_doc
            return execute_read_doc(
                resolved_path,
                display_path=display_path,
                policy=policy.read_doc,
                tool_exec_count=None,
            )
        if request.tool_name == "create_ticket":
            return execute_create_ticket(
                self.config.db_path,
                session_id=request.session_id,
                arguments=request.arguments,
                tool_exec_count=None,
                conn=conn,
            )
        if request.tool_name == "query_tickets":
            return execute_query_tickets(
                self.config.db_path,
                arguments=request.arguments,
                tool_exec_count=None,
                conn=conn,
            )
        if request.tool_name == "send_email":
            email_payload = validate_send_email_arguments(request.arguments)
            return create_pending_email_approval(
                conn,
                session_id=request.session_id,
                idempotency_key=request.idempotency_key,
                policy_version=policy.policy_version,
                email_payload=email_payload,
            )
        raise ToolNotImplementedError(request.tool_name)

    def get_approval(self, approval_id: str) -> tuple[int, dict[str, Any]]:
        """Read-only lookup of approval status."""
        return self.approvals.get_approval(approval_id)

    def decide_approval(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        host_token: str | None,
    ) -> tuple[int, dict[str, Any]]:
        """Process host approval/rejection with `X-Host-Token` and latest-policy recheck."""
        return self.approvals.decide_approval(
            approval_id,
            payload,
            host_token=host_token,
        )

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
            audit = self._build_read_only_audit_logger()
            return 404, audit.sanitize(
                {
                    "error_code": "SESSION_NOT_FOUND",
                    "detail": f"session {session_id!r} not found",
                }
            )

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

        # Steps 1 & 2: existing sessions always consume budget before role mismatch/unregistered denial.
        role_policy = policy.roles.get(request.role)  # type: ignore[arg-type]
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

        # Step 4: idempotency check (runs strictly after step 3 and before step 5).
        params_hash = compute_params_hash(request.tool_name, request.arguments)
        try:
            idem_replay = self._step4_check_idempotency(
                request,
                params_hash=params_hash,
                request_id=request_id,
            )
        except IdempotencyConflictError as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=409,
                error_code=exc.error_code,
                detail=exc.reason,
            )

        if idem_replay is not None:
            self._log_idempotent_replay(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                replay_payload=idem_replay,
            )
            return 200, idem_replay

        # Step 5: execute tool (or create pending approval for send_email) and persist idempotency.
        is_send_email = request.tool_name == "send_email"
        target_status = 202 if is_send_email else 200
        target_decision = "PENDING_APPROVAL" if is_send_email else "ALLOW"
        target_reason = "APPROVAL_REQUIRED" if is_send_email else "OK"

        try:
            replay_hit_payload: dict[str, Any] | None = None
            response_body: dict[str, Any] | None = None
            result: dict[str, Any] | None = None
            with transaction(self.config.db_path) as conn:
                # Re-check under BEGIN IMMEDIATE write lock across ALL tools to prevent concurrency races.
                replay_hit_payload = self._check_idempotency_in_conn(
                    conn,
                    request,
                    params_hash=params_hash,
                    request_id=request_id,
                )
                if replay_hit_payload is None:
                    result = self._step5_execute_tool(
                        policy,
                        request,
                        validated_doc,
                        conn=conn,
                    )
                    response_body = self._build_success_response(
                        request_id=request_id,
                        request=request,
                        policy_version=policy.policy_version,
                        http_status=target_status,
                        result=result,
                        decision=target_decision,
                    )
                    save_idempotency_record(
                        conn,
                        session_id=request.session_id,
                        idempotency_key=request.idempotency_key,
                        tool_name=request.tool_name,
                        params_hash=params_hash,
                        http_status=target_status,
                        response_payload=response_body,
                    )

            if replay_hit_payload is not None:
                self._log_idempotent_replay(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    replay_payload=replay_hit_payload,
                )
                return 200, replay_hit_payload

            assert response_body is not None and result is not None
            # send_email only increments tool_exec_count["send_email"] upon host approval execution.
            if not is_send_email:
                with self._exec_count_lock:
                    self.tool_exec_count[request.tool_name] = (
                        self.tool_exec_count.get(request.tool_name, 0) + 1
                    )
        except IdempotencyConflictError as exc:
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=409,
                error_code=exc.error_code,
                detail=exc.reason,
            )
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
        elif request.tool_name == "send_email":
            audit_details["approval_id"] = result.get("approval_id")
            audit_details["status"] = result.get("status")

        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy.policy_version,
            http_status=target_status,
            decision=target_decision,
            reason=target_reason,
            details=audit_details,
        )
        return target_status, response_body
