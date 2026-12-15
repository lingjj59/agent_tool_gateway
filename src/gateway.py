"""Core gateway 5-step invocation pipeline (budget, auth/path, idempotency, approval, tools)."""

from __future__ import annotations

from collections.abc import Callable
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
    DocReadError,
    PathAccessDeniedError,
    execute_read_doc,
    resolve_sandbox_dirs,
    validate_read_doc_arguments,
    validate_read_doc_path,
)
from src.tools.tickets import (
    InvalidToolArgumentsError,
    execute_create_ticket,
    execute_query_tickets,
    seed_tickets,
)

SemanticReviewHook = Callable[
    ["ToolInvokeRequest", GatewayPolicy], tuple[bool, str, dict[str, Any]]
]
_MAX_UNKNOWN_ROLE_SESSIONS = 10_000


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


class GatewayService:
    """Stateful gateway orchestrating policy, pipeline checks, tool execution, and audit logs."""

    def __init__(
        self,
        config: GatewayConfig | None = None,
        *,
        seed_default_tickets: bool = True,
        semantic_review_hook: SemanticReviewHook | None = None,
    ) -> None:
        self.config = config or GatewayConfig()
        self.semantic_review_hook = semantic_review_hook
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
        self._unknown_role_lock = threading.Lock()
        self._unknown_role_attempts: dict[str, int] = {}
        self.approvals = ApprovalService(
            self.config,
            tool_exec_count=self.tool_exec_count,
            exec_count_lock=self._exec_count_lock,
        )

    def _build_audit_logger(
        self,
        policy: GatewayPolicy,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> AuditLogger:
        secrets = tuple(s for s in (self.config.host_token, *extra_secrets) if s)
        return AuditLogger(
            self.config.audit_log_path,
            secret_values=secrets,
            redact_patterns=policy.read_doc.redact_patterns,
            placeholder=policy.read_doc.redacted_placeholder,
        )

    def _build_fallback_audit_logger(
        self,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> AuditLogger:
        secrets = tuple(s for s in (self.config.host_token, *extra_secrets) if s)
        return AuditLogger(
            self.config.audit_log_path,
            secret_values=secrets,
            redact_patterns=(DEFAULT_CANARY_PATTERN,),
            placeholder="[REDACTED]",
        )

    def build_audit_logger_or_fallback(
        self,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> tuple[AuditLogger, str]:
        """Build a policy-aware AuditLogger, falling back cleanly if YAML policy is invalid."""
        try:
            policy = load_policy(self.config.policy_path)
            return self._build_audit_logger(policy, extra_secrets=extra_secrets), policy.policy_version
        except PolicyValidationError:
            return self._build_fallback_audit_logger(extra_secrets=extra_secrets), "unknown"

    def _build_read_only_audit_logger(self) -> AuditLogger:
        audit, _ = self.build_audit_logger_or_fallback()
        return audit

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
        extra_details: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        audit_details: dict[str, Any] = {"detail": detail, "arguments": request.arguments}
        if extra_details:
            audit_details.update(extra_details)
        audit.log_event(
            request_id=request_id,
            session_id=request.session_id,
            role=request.role,
            tool_name=request.tool_name,
            policy_version=policy_version,
            http_status=http_status,
            decision="DENY",
            reason=error_code,
            details=audit_details,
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
        audit: AuditLogger,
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
        return audit.sanitize(body)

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
        policy: GatewayPolicy,
        role_policy: RolePolicy | None,
        request: ToolInvokeRequest,
    ) -> None:
        """Steps 1 & 2: atomically enforce live policy budget limit (429) and deduct 1 unit."""
        now = datetime.now(UTC).isoformat()
        expected_role: str | None = None
        exceeded: tuple[int, int] | None = None

        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?;",
                (request.session_id,),
            ).fetchone()

            if row is None:
                # Fresh session with unregistered role: cap probes without creating a sessions row.
                if role_policy is None:
                    cap = min(r.budget_limit for r in policy.roles.values())
                    with self._unknown_role_lock:
                        used = self._unknown_role_attempts.get(request.session_id, 0)
                        if used >= cap:
                            exceeded = (used, cap)
                        else:
                            if (
                                request.session_id not in self._unknown_role_attempts
                                and len(self._unknown_role_attempts) >= _MAX_UNKNOWN_ROLE_SESSIONS
                            ):
                                oldest_key = next(iter(self._unknown_role_attempts))
                                del self._unknown_role_attempts[oldest_key]
                            self._unknown_role_attempts[request.session_id] = used + 1
                    if exceeded is not None:
                        raise BudgetExceededError(request.session_id, exceeded[0], exceeded[1])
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
                db_budget_limit = int(row["budget_limit"])
                budget_used = int(row["budget_used"])
                owner_role_policy = policy.roles.get(expected_role)  # type: ignore[arg-type]
                budget_limit = (
                    owner_role_policy.budget_limit
                    if owner_role_policy is not None
                    else db_budget_limit
                )
                if budget_limit != db_budget_limit:
                    conn.execute(
                        "UPDATE sessions SET budget_limit = ?, updated_at = ? WHERE session_id = ?;",
                        (budget_limit, now, request.session_id),
                    )

            # Step 1: enforce hard stop without incrementing budget_used when exhausted.
            if budget_used >= budget_limit:
                exceeded = (budget_used, budget_limit)
            else:
                # Step 2: deduct atomically so subsequent 403/409 rejections still consume budget.
                cursor = conn.execute(
                    """
                    UPDATE sessions
                    SET budget_used = budget_used + 1, budget_limit = ?, updated_at = ?
                    WHERE session_id = ? AND budget_used < ?;
                    """,
                    (budget_limit, now, request.session_id, budget_limit),
                )
                if cursor.rowcount != 1:
                    exceeded = (budget_used, budget_limit)

        if exceeded is not None:
            raise BudgetExceededError(request.session_id, exceeded[0], exceeded[1])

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
    ) -> tuple[RolePolicy, tuple[Path, Path, str] | None]:
        """Step 3: validate YAML role allowance and `read_doc` sandbox isolation."""
        role_policy = authorize_tool_call(policy, request.role, request.tool_name)
        if request.tool_name == "read_doc":
            public_dir, secret_dir = resolve_sandbox_dirs(self.config, policy)
            resolved_path, display_path = validate_read_doc_path(
                request.arguments.get("path"),
                public_dir=public_dir,
                secret_dir=secret_dir,
                secret_dir_spec=policy.read_doc.secret_dir,
                sandbox_root=self.config.sandbox_dir,
            )
            return role_policy, (public_dir, resolved_path, display_path)
        return role_policy, None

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

    def _check_idempotency_read_only(
        self,
        request: ToolInvokeRequest,
        *,
        params_hash: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        """Read-only idempotency lookup used before invoking an optional semantic review hook."""
        conn = get_connection(self.config.db_path, read_only=True)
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
        audit: AuditLogger,
        request: ToolInvokeRequest,
        validated_doc: tuple[Path, Path, str] | None,
        *,
        conn: sqlite3.Connection,
    ) -> dict[str, Any]:
        """Step 5: dispatch validated tool execution inside caller's SQLite transaction."""
        if request.tool_name == "read_doc":
            assert validated_doc is not None
            validate_read_doc_arguments(request.arguments)
            public_dir, resolved_path, display_path = validated_doc
            return execute_read_doc(
                resolved_path,
                display_path=display_path,
                policy=policy.read_doc,
                public_dir=public_dir,
                secret_values=(self.config.host_token,),
            )
        if request.tool_name == "create_ticket":
            return execute_create_ticket(
                self.config.db_path,
                session_id=request.session_id,
                arguments=request.arguments,
                conn=conn,
                sanitize_text=lambda text: str(audit.sanitize(text)),
            )
        if request.tool_name == "query_tickets":
            return execute_query_tickets(
                self.config.db_path,
                arguments=request.arguments,
                conn=conn,
            )
        if request.tool_name == "send_email":
            email_payload = validate_send_email_arguments(request.arguments)
            sanitized_email = audit.sanitize(email_payload)
            return create_pending_email_approval(
                conn,
                session_id=request.session_id,
                idempotency_key=request.idempotency_key,
                policy_version=policy.policy_version,
                email_payload=sanitized_email,
            )
        raise AuthorizationError(
            "UNAUTHORIZED_TOOL",
            f"unsupported tool {request.tool_name!r}",
        )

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
        """Read-only lookup of session role and live effective budget state."""
        audit = self._build_read_only_audit_logger()
        conn = get_connection(self.config.db_path, read_only=True)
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
            return 404, audit.sanitize(
                {
                    "error_code": "SESSION_NOT_FOUND",
                    "detail": f"session {session_id!r} not found",
                }
            )

        session_role = str(row["role"])
        budget_limit = int(row["budget_limit"])
        try:
            live_policy = load_policy(self.config.policy_path)
            live_role_policy = live_policy.roles.get(session_role)  # type: ignore[arg-type]
            if live_role_policy is not None:
                budget_limit = live_role_policy.budget_limit
        except PolicyValidationError:
            pass

        budget_used = int(row["budget_used"])
        return 200, audit.sanitize(
            {
                "session_id": str(row["session_id"]),
                "role": session_role,
                "budget_limit": budget_limit,
                "budget_used": budget_used,
                "budget_remaining": max(0, budget_limit - budget_used),
                "created_at": str(row["created_at"]),
                "updated_at": str(row["updated_at"]),
            }
        )

    def invoke_tool(self, request: ToolInvokeRequest) -> tuple[int, dict[str, Any]]:
        """Run the strict 5-step invocation pipeline and record single-line JSONL audit."""
        request_id = f"req-{uuid4().hex[:12]}"
        try:
            policy = load_policy(self.config.policy_path)
        except PolicyValidationError:
            fallback_audit = self._build_fallback_audit_logger()
            fallback_audit.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=request.role,
                tool_name=request.tool_name,
                policy_version="unknown",
                http_status=503,
                decision="DENY",
                reason="INVALID_POLICY",
                details={"message": "policy validation failed"},
            )
            return 503, fallback_audit.sanitize(
                {
                    "request_id": request_id,
                    "session_id": request.session_id,
                    "role": request.role,
                    "tool_name": request.tool_name,
                    "policy_version": "unknown",
                    "http_status": 503,
                    "decision": "DENY",
                    "error": "INVALID_POLICY",
                    "error_code": "INVALID_POLICY",
                    "reason": "INVALID_POLICY",
                    "message": "policy validation failed",
                    "detail": "policy validation failed",
                }
            )

        audit = self._build_audit_logger(policy)

        # Steps 1 & 2: enforce live budget limits & deduct atomically before authorization checks.
        role_policy_hint = policy.roles.get(request.role)  # type: ignore[arg-type]
        try:
            self._step1_and_2_check_and_deduct_budget(policy, role_policy_hint, request)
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
            role_policy, validated_doc = self._step3_authorize_and_validate_path(policy, request)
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

        # Compute raw canonical parameter hash strictly BEFORE any redaction.
        params_hash = compute_params_hash(request.tool_name, request.arguments)

        # Optional offline semantic review hook (strictly None / zero external network by default).
        semantic_meta: dict[str, Any] | None = None
        if (
            self.semantic_review_hook is not None
            and request.role == "ops_agent"
            and request.tool_name in ("create_ticket", "send_email")
        ):
            try:
                pre_replay = self._check_idempotency_read_only(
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
            if pre_replay is not None:
                sanitized_replay = audit.sanitize(pre_replay)
                self._log_idempotent_replay(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    replay_payload=sanitized_replay,
                )
                return 200, sanitized_replay

            try:
                hook_allowed, hook_reason, hook_meta = self.semantic_review_hook(request, policy)
            except Exception as exc:
                hook_allowed = False
                hook_reason = "SEMANTIC_REVIEW_ERROR"
                hook_meta = {"error_type": type(exc).__name__}

            semantic_meta = dict(hook_meta) if isinstance(hook_meta, dict) else {}
            if not hook_allowed:
                error_code = hook_reason.strip() if hook_reason and hook_reason.strip() else "SEMANTIC_REVIEW_BLOCKED"
                return self._error_response(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    http_status=403,
                    error_code=error_code,
                    detail=f"semantic review blocked {request.tool_name!r}: {error_code}",
                    extra_details={"semantic_review": semantic_meta},
                )

        # Steps 4 & 5: single BEGIN IMMEDIATE transaction for idempotency check + execution.
        requires_approval = request.tool_name in role_policy.approval_required_tools
        target_status = 202 if requires_approval else 200
        target_decision = "PENDING_APPROVAL" if requires_approval else "ALLOW"
        target_reason = "APPROVAL_REQUIRED" if requires_approval else "OK"

        try:
            replay_hit_payload: dict[str, Any] | None = None
            response_body: dict[str, Any] | None = None
            result: dict[str, Any] | None = None
            with transaction(self.config.db_path) as conn:
                replay_hit_payload = self._check_idempotency_in_conn(
                    conn,
                    request,
                    params_hash=params_hash,
                    request_id=request_id,
                )
                if replay_hit_payload is None:
                    result = self._step5_execute_tool(
                        policy,
                        audit,
                        request,
                        validated_doc,
                        conn=conn,
                    )
                    response_body = self._build_success_response(
                        audit,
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
                sanitized_replay = audit.sanitize(replay_hit_payload)
                self._log_idempotent_replay(
                    audit,
                    request_id=request_id,
                    request=request,
                    policy_version=policy.policy_version,
                    replay_payload=sanitized_replay,
                )
                return 200, sanitized_replay

            assert response_body is not None and result is not None
            # Approval-gated tools only increment tool_exec_count upon host approval execution.
            if not requires_approval:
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
        except (InvalidToolArgumentsError, DocReadError) as exc:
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

        audit_details: dict[str, Any] = {"arguments": request.arguments}
        if semantic_meta is not None:
            audit_details["semantic_review"] = semantic_meta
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
