"""Core gateway 5-step invocation pipeline (budget, auth/path, idempotency, approval, tools)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
import hashlib
import math
import re
import sqlite3
import json
import threading
from typing import Any
from uuid import uuid4
from time import time as _result_query_now

from pydantic import BaseModel, ConfigDict, Field

from src.approvals import ApprovalDecisionRequest, ApprovalService, create_pending_approval
from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger
from src.auth import AuthorizationError, authorize_tool_call
from src.config import GatewayConfig
from src.context import (
    ContextControlService,
    activate_tools_for_session,
    effective_active_tool_limit,
    evaluate_context_decision,
    filter_search_results,
    get_session_context_row,
    record_taint_entities,
    touch_active_tool,
)
from src.db import atomic_operation, current_connection, get_connection, init_db, on_commit, transaction
from src.discovery import ToolDiscoveryService
from src.idempotency import (
    IdempotencyConflictError,
    build_replay_response,
    compute_params_hash,
    get_idempotency_record,
    save_idempotency_record,
)
from src.mcp_client import McpClientError, McpTimeoutError, McpTransportError, StdioMcpClient
from src.policy import GatewayPolicy, PolicyValidationError, RolePolicy, load_current_policy
from src.registry import get_tool_spec, resolve_canonical_tool_id, to_legacy_short_name
from src.tools.email import validate_send_email_arguments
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
    context_version: int | None = Field(default=None, ge=1)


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


class CachedResourceAuthorizationError(PermissionError):
    """A committed result cannot be released under current resource permissions."""

    def __init__(self, http_status: int, error_code: str, reason: str) -> None:
        super().__init__(reason)
        self.http_status = http_status
        self.error_code = error_code
        self.reason = reason


def authorize_cached_resource(
    config: GatewayConfig, policy: GatewayPolicy, record: sqlite3.Row,
    *, read_doc_path: str | None = None,
) -> None:
    """Rebind a cached document to the resource authorized by the current policy.

    Every cache exit calls this before presenting stored bytes. Missing or malformed
    historical authorization data is unavailable, never an implicit authorization.
    """
    if resolve_canonical_tool_id(str(record["tool_name"])) != "local.read_doc":
        return
    try:
        context = json.loads(record["authorization_json"] or "null")
        expected = context.get("read_doc_resource_hash") if isinstance(context, dict) else None
        if not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None:
            raise ValueError("missing resource hash")
        if read_doc_path is None:
            stored = json.loads(record["response_json"])
            read_doc_path = stored["result"]["path"]
        if not isinstance(read_doc_path, str) or not read_doc_path:
            raise ValueError("missing resource path")
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise CachedResourceAuthorizationError(503, "RESULT_RESOURCE_UNVERIFIED",
            "cached document authorization information is unavailable") from exc

    public, secret = resolve_sandbox_dirs(config, policy)
    resolved, _ = validate_read_doc_path(read_doc_path, public_dir=public, secret_dir=secret,
        secret_dir_spec=policy.read_doc.secret_dir, sandbox_root=config.sandbox_dir)
    if hashlib.sha256(str(resolved).encode()).hexdigest() != expected:
        raise CachedResourceAuthorizationError(403, "PATH_ACCESS_DENIED",
            "cached document resource differs from the currently authorized resource")


def recover_in_flight_records(db_path: Path) -> int:
    """Conservatively convert any leftover IN_FLIGHT MCP writes to UNKNOWN_OUTCOME on startup."""
    recovered = 0
    with transaction(db_path) as conn:
        rows = conn.execute(
            "SELECT id, session_id, idempotency_key, tool_name, response_json FROM idempotency_records WHERE state = 'IN_FLIGHT';"
        ).fetchall()
        for row in rows:
            try:
                existing = json.loads(str(row["response_json"]))
            except (ValueError, TypeError):
                existing = {}
            payload = {
                "request_id": existing.get("request_id", f"rec-{uuid4().hex[:8]}"),
                "session_id": str(row["session_id"]),
                "tool_name": str(row["tool_name"]),
                "tool_id": existing.get("tool_id", str(row["tool_name"])),
                "http_status": 504,
                "decision": "DENY",
                "error_code": "UNKNOWN_OUTCOME",
                "reason": "UNKNOWN_OUTCOME",
                "execution_state": "UNKNOWN_OUTCOME",
                "detail": "gateway restarted while MCP write was in flight; outcome unknown, do not retry automatically",
            }
            conn.execute(
                "UPDATE idempotency_records SET state = 'UNKNOWN_OUTCOME', http_status = 504, response_json = ? WHERE id = ?;",
                (json.dumps(payload, ensure_ascii=False, separators=(",", ":")), int(row["id"])),
            )
            recovered += 1
        conn.execute(
            "UPDATE approvals SET execution_state = 'UNKNOWN_OUTCOME', reason = 'UNKNOWN_OUTCOME' WHERE execution_state = 'IN_FLIGHT';"
        )
    return recovered


class GatewayService:
    """Stateful gateway orchestrating policy, pipeline checks, tool execution, and audit logs."""

    def __init__(
        self,
        config: GatewayConfig | None = None,
        *,
        seed_default_tickets: bool = True,
        semantic_review_hook: SemanticReviewHook | None = None,
        mcp_client: Any | None = None,
    ) -> None:
        self.config = config or GatewayConfig()
        self.semantic_review_hook = semantic_review_hook
        init_db(self.config.db_path)
        recover_in_flight_records(self.config.db_path)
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
        self.mcp_client = mcp_client if mcp_client is not None else StdioMcpClient(self.config)
        self.approvals = ApprovalService(
            self.config,
            tool_exec_count=self.tool_exec_count,
            exec_count_lock=self._exec_count_lock,
            mcp_client=self.mcp_client,
        )
        self.context = ContextControlService(self.config)
        self.discovery = ToolDiscoveryService(self.config, mcp_client=self.mcp_client)

    def close(self) -> None:
        """Cleanly terminate any spawned southbound MCP subprocesses."""
        if self.mcp_client is not None and hasattr(self.mcp_client, "close"):
            self.mcp_client.close()

    def activate_session_tools(
        self,
        session_id: str,
        tool_ids: list[str] | tuple[str, ...],
        *,
        source: str = "test_helper",
    ) -> list[str]:
        """Controlled internal helper for Stage 1 tests to populate `active_tool_sets`."""
        policy = load_current_policy(self.config)
        return activate_tools_for_session(
            self.config.db_path,
            session_id=session_id,
            tool_ids=tool_ids,
            policy_version=policy.policy_version,
            limit=effective_active_tool_limit(policy),
            source=source,
            catalog=policy.tool_catalog(),
        )

    def _build_audit_logger(
        self,
        policy: GatewayPolicy,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> AuditLogger:
        secrets = tuple(s for s in (self.config.host_token, *self.config.agent_credentials, *extra_secrets) if s)
        return AuditLogger(
            self.config.audit_log_path,
            db_path=self.config.db_path,
            secret_values=secrets,
            redact_patterns=(DEFAULT_CANARY_PATTERN, *policy.read_doc.redact_patterns),
            placeholder=policy.read_doc.redacted_placeholder,
        )

    def _build_fallback_audit_logger(
        self,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> AuditLogger:
        secrets = tuple(s for s in (self.config.host_token, *self.config.agent_credentials, *extra_secrets) if s)
        return AuditLogger(
            self.config.audit_log_path,
            db_path=self.config.db_path,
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
            policy = load_current_policy(self.config)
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
        if extra_details:
            for field_name in ("next_action", "context_version", "sub_reason", "taint_evidence"):
                if field_name in extra_details:
                    payload[field_name] = extra_details[field_name]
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
        replay_payload["initial_policy_version"] = replay_payload.get("policy_version")
        replay_payload["policy_version"] = policy_version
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
        if canonical_tool := resolve_canonical_tool_id(request.tool_name, policy.tool_catalog()):
            legacy_tool = to_legacy_short_name(canonical_tool, policy.tool_catalog())
        else:
            canonical_tool = None
            legacy_tool = request.tool_name
        role_policy = authorize_tool_call(policy, request.role, request.tool_name)
        if legacy_tool == "read_doc":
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
        policy: GatewayPolicy,
        params_hash: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        row = get_idempotency_record(conn, request.session_id, request.idempotency_key)
        if row is None:
            return None
        catalog = policy.tool_catalog()
        req_canonical = resolve_canonical_tool_id(request.tool_name, catalog) or request.tool_name
        row_canonical = resolve_canonical_tool_id(str(row["tool_name"]), catalog) or str(row["tool_name"])
        if row_canonical != req_canonical or str(row["params_hash"]) != params_hash:
            raise IdempotencyConflictError(request.session_id, request.idempotency_key)
        authorize_cached_resource(self.config, policy, row, read_doc_path=request.arguments.get("path"))
        return self._present_idempotency_record(conn, row, policy=policy, request_id=request_id)

    def _present_idempotency_record(self, conn, row, *, policy, request_id):
        """Present committed data without tool execution or budget deductions."""
        replay = build_replay_response(str(row["response_json"]), request_id=request_id)
        # A dispatched write has no ordinary approval receipt until its outcome is known.
        state = row["state"]
        if state in ("IN_FLIGHT", "UNKNOWN_OUTCOME"):
            replay["execution_state"] = replay["decision"] = state
            replay["result"] = {"execution_state": state}
            return replay

        # Keep the key and the receipt, but never carry read data into a new task.
        spec = get_tool_spec(row["tool_name"], policy.tool_catalog())
        if self.config.context_mode == "required" and spec and spec.read_only:
            ctx = get_session_context_row(conn, row["session_id"])
            if ctx is None or replay.get("context_version") != ctx.context_version:
                replay["result"] = {"content_withheld": True}
                return replay
            # Older cached searches may predate filtering at ingestion.
            replay["result"] = filter_search_results(ctx, policy, spec.tool_id, replay["result"])

        approval_id = replay.get("approval_id")
        if approval_id:
            approval = conn.execute(
                "SELECT status, reason, execution_result_json FROM approvals WHERE approval_id = ? AND session_id = ?",
                (approval_id, row["session_id"]),
            ).fetchone()
            replay["initial_receipt"] = json.loads(str(row["response_json"]))["result"]
            replay["result"] = dict(replay["result"])
            status = approval["status"] if approval else "UNKNOWN"
            replay["result"]["status"] = status
            if approval is not None and status == "REJECTED" and approval["reason"]:
                replay["result"]["rejection_reason"] = str(approval["reason"])
            if approval is not None and status == "EXECUTED" and approval["execution_result_json"]:
                replay["result"]["execution_result"] = json.loads(str(approval["execution_result_json"]))
            replay["decision"] = status
        if resolve_canonical_tool_id(str(row["tool_name"])) == "local.query_tickets":
            replay["result"] = self._filter_ticket_ownership(conn, row["session_id"], replay["result"])
        return replay

    def get_idempotency_result(
        self, session_id: str, idempotency_key: str | None, *, principal: dict | None,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticated historical lookup; only its separate access bucket is written."""
        if principal is None:
            return 403, {"error_code": "INVALID_AGENT_CREDENTIAL"}

        with transaction(self.config.db_path) as conn:
            # One persistent bucket per principal, shared by credentials, sessions and
            # processes. Denied/missing lookups also count; execution budgets do not.
            pid = principal["principal_id"]
            now = _result_query_now()
            access = conn.execute("SELECT window_started_at, requests_used FROM result_query_access WHERE principal_id = ?",
                                  (pid,)).fetchone()
            if access is not None and now < access["window_started_at"] + self.config.result_query_window_seconds:
                if access["requests_used"] >= self.config.result_query_limit:
                    retry_after = max(1, math.ceil(access["window_started_at"] + self.config.result_query_window_seconds - now))
                    return 429, {"error_code": "RESULT_QUERY_RATE_EXCEEDED", "retry_after_seconds": retry_after}
                conn.execute("UPDATE result_query_access SET requests_used = requests_used + 1 WHERE principal_id = ?", (pid,))
            else:
                conn.execute("INSERT INTO result_query_access(principal_id, window_started_at, requests_used) VALUES (?, ?, 1) "
                             "ON CONFLICT(principal_id) DO UPDATE SET window_started_at=excluded.window_started_at, requests_used=1",
                             (pid, now))

            owner = conn.execute("SELECT principal_id FROM session_owners WHERE session_id = ?", (session_id,)).fetchone()
            if owner is None or owner["principal_id"] != pid:
                return 403, {"error_code": "OBJECT_ACCESS_DENIED"}
            if not idempotency_key:
                return 400, {"error_code": "INVALID_ARGUMENTS"}
            try:
                policy = load_current_policy(self.config)
            except PolicyValidationError:
                return 503, {"error_code": "INVALID_POLICY"}
            audit = self._build_audit_logger(policy)
            row = get_idempotency_record(conn, session_id, idempotency_key)
            if row is None:
                return 404, {"error_code": "IDEMPOTENCY_RESULT_NOT_FOUND"}
            try:
                authorize_tool_call(policy, principal["role"], row["tool_name"])
                authorize_cached_resource(self.config, policy, row)
            except CachedResourceAuthorizationError as exc:
                return exc.http_status, {"error_code": exc.error_code}
            except (AuthorizationError, PathAccessDeniedError) as exc:
                return 403, {"error_code": exc.error_code}

            body = self._present_idempotency_record(conn, row, policy=policy, request_id=f"req-{uuid4().hex[:12]}")
            body["initial_policy_version"] = body.get("policy_version")
            body["policy_version"] = policy.policy_version
            body["original_http_status"] = int(row["http_status"])
            body["result_lookup"] = True
            return 200, audit.sanitize(body)

    def _filter_ticket_ownership(self, conn, session_id, result):
        owner = conn.execute("SELECT principal_id FROM session_owners WHERE session_id = ?", (session_id,)).fetchone()
        if owner is None:  # Trusted local workflow harness only.
            return result
        sessions = {r[0] for r in conn.execute("SELECT session_id FROM session_owners WHERE principal_id = ?", (owner[0],))}
        tickets = [t for t in result["tickets"] if t["is_seeded"] or t["session_id"] in sessions]
        return {"tickets": tickets, "count": len(tickets)}

    def _check_idempotency_read_only(
        self,
        request: ToolInvokeRequest,
        *,
        policy: GatewayPolicy,
        params_hash: str,
        request_id: str,
    ) -> dict[str, Any] | None:
        """Read-only idempotency lookup used before invoking an optional semantic review hook."""
        conn = current_connection(self.config.db_path)
        own_connection = conn is None
        if own_connection:
            conn = get_connection(self.config.db_path, read_only=True)
        try:
            return self._check_idempotency_in_conn(
                conn,
                request,
                policy=policy,
                params_hash=params_hash,
                request_id=request_id,
            )
        finally:
            if own_connection:
                conn.close()

    def _step5_execute_tool(
        self,
        policy: GatewayPolicy,
        audit: AuditLogger,
        request: ToolInvokeRequest,
        validated_doc: tuple[Path, Path, str] | None,
        *,
        conn: sqlite3.Connection,
        requires_approval: bool = False,
        context_version: int | None = None,
        fallback_reason: str | None = None,
        taint_evidence: tuple[dict[str, Any], ...] = (),
    ) -> dict[str, Any]:
        """Step 5: dispatch validated tool execution or pending approval creation."""
        catalog = policy.tool_catalog()
        canonical = resolve_canonical_tool_id(request.tool_name, catalog)
        legacy_name = to_legacy_short_name(canonical, catalog) if canonical is not None else request.tool_name

        if requires_approval and canonical is not None:
            if legacy_name == "send_email":
                validated_args: dict[str, Any] = audit.sanitize(
                    validate_send_email_arguments(request.arguments)
                )
            elif legacy_name == "create_ticket":
                raw_title = request.arguments.get("title")
                raw_description = request.arguments.get("description", "")
                unknown = sorted(set(request.arguments) - {"title", "description"})
                if unknown:
                    raise InvalidToolArgumentsError(
                        f"create_ticket received unsupported argument(s): {', '.join(unknown)}"
                    )
                if not isinstance(raw_title, str) or not raw_title.strip():
                    raise InvalidToolArgumentsError(
                        "create_ticket requires a non-empty string 'title'"
                    )
                if not isinstance(raw_description, str):
                    raise InvalidToolArgumentsError(
                        "create_ticket 'description' must be a string"
                    )
                validated_args = {
                    "title": str(audit.sanitize(raw_title)),
                    "description": str(audit.sanitize(raw_description)),
                }
            else:
                validated_args = audit.sanitize(dict(request.arguments))
            return create_pending_approval(
                conn,
                session_id=request.session_id,
                idempotency_key=request.idempotency_key,
                policy_version=policy.policy_version,
                tool_id=canonical,
                arguments=validated_args,
                context_version=context_version,
                fallback_reason=fallback_reason,
                taint_evidence=list(taint_evidence) if taint_evidence else None,
            )

        if legacy_name == "read_doc":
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
        if legacy_name == "create_ticket":
            return execute_create_ticket(
                self.config.db_path,
                session_id=request.session_id,
                arguments=request.arguments,
                conn=conn,
                sanitize_text=lambda text: str(audit.sanitize(text)),
            )
        if legacy_name == "query_tickets":
            result = execute_query_tickets(
                self.config.db_path,
                arguments=request.arguments,
                conn=conn,
            )
            return self._filter_ticket_ownership(conn, request.session_id, result)
        if legacy_name == "send_email":
            email_payload = validate_send_email_arguments(request.arguments)
            sanitized_email = audit.sanitize(email_payload)
            return create_pending_approval(
                conn,
                session_id=request.session_id,
                idempotency_key=request.idempotency_key,
                policy_version=policy.policy_version,
                tool_id="local.send_email",
                arguments=sanitized_email,
                context_version=context_version,
                fallback_reason=fallback_reason,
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
            live_policy = load_current_policy(self.config)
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

    def invoke_tool(self, request: ToolInvokeRequest, *, principal: dict | None = None) -> tuple[int, dict[str, Any]]:
        """Dispatch local tools atomically or MCP tools with 3-phase lock-free I/O."""
        # Fast path for built-in local tools: zero extra policy loads or pre-tx read connections.
        builtin_spec = get_tool_spec(request.tool_name)
        if builtin_spec is not None and builtin_spec.source == "local":
            return self._invoke_local_atomic(request, principal=principal)
        if builtin_spec is None:
            return self._invoke_local_atomic(request, principal=principal)
        try:
            policy = load_current_policy(self.config)
            catalog = policy.tool_catalog()
            spec = get_tool_spec(request.tool_name, catalog)
            if spec is not None and spec.source != "local":
                return self._invoke_mcp_lock_free(request, policy=policy, tool_spec=spec, principal=principal)
        except PolicyValidationError:
            pass
        return self._invoke_local_atomic(request, principal=principal)

    def _invoke_mcp_lock_free(
        self,
        request: ToolInvokeRequest,
        *,
        policy: GatewayPolicy,
        tool_spec: Any,
        principal: dict | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """3-phase lock-free execution for southbound MCP tools (zero SQLite lock during I/O)."""
        from src.audit import try_export_committed_events

        request_id = f"req-{uuid4().hex[:12]}"
        audit = self._build_audit_logger(policy)
        catalog = policy.tool_catalog()
        canonical_tool_id = tool_spec.tool_id
        params_hash = compute_params_hash(canonical_tool_id, request.arguments)

        # Ensure upstream server schema check ran OUTSIDE any SQLite write lock.
        if self.mcp_client is not None:
            try:
                self.mcp_client.ensure_initialized(tool_spec.source, catalog)
            except McpClientError:
                pass

        # Phase 1: short BEGIN IMMEDIATE transaction for auth, budget, idempotency, context, and IN_FLIGHT claim.
        dispatch_upstream = False
        effective_context_version: int | None = None
        phase1_result: tuple[int, dict[str, Any]] | None = None
        with transaction(self.config.db_path) as conn:
            # Reload active policy INSIDE the writer lock to linearize against concurrent revocation.
            try:
                policy = load_current_policy(self.config)
            except PolicyValidationError:
                fallback_audit = self._build_fallback_audit_logger()
                if principal is not None:
                    fallback_audit.principal_id = principal["principal_id"]
                fallback_audit.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=request.role,
                    tool_name=canonical_tool_id,
                    policy_version="unknown",
                    http_status=503,
                    decision="DENY",
                    reason="INVALID_POLICY",
                    details={"message": "policy validation failed"},
                )
                phase1_result = (
                    503,
                    fallback_audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": request.session_id,
                            "role": request.role,
                            "tool_name": request.tool_name,
                            "tool_id": canonical_tool_id,
                            "policy_version": "unknown",
                            "http_status": 503,
                            "decision": "DENY",
                            "error": "INVALID_POLICY",
                            "error_code": "INVALID_POLICY",
                            "reason": "INVALID_POLICY",
                            "message": "policy validation failed",
                            "detail": "policy validation failed",
                        }
                    ),
                )
            else:
                audit = self._build_audit_logger(policy)
                catalog = policy.tool_catalog()
                reloaded_spec = get_tool_spec(canonical_tool_id, catalog)
                if reloaded_spec is not None:
                    tool_spec = reloaded_spec
                if principal is not None:
                    pid = principal["principal_id"]
                    audit.principal_id = pid
                    claimed_role = request.role
                    request = request.model_copy(update={"role": principal["role"]})
                    conn.execute("INSERT OR IGNORE INTO principal_budgets(principal_id) VALUES (?)", (pid,))
                    p_used = conn.execute("SELECT budget_used FROM principal_budgets WHERE principal_id = ?", (pid,)).fetchone()[0]
                    if p_used >= principal["budget_limit"]:
                        phase1_result = self._error_response(
                            audit, request_id=request_id, request=request,
                            policy_version=policy.policy_version, http_status=429,
                            error_code="BUDGET_EXCEEDED", detail="principal budget exhausted",
                        )
                    else:
                        owner = conn.execute("SELECT principal_id FROM session_owners WHERE session_id = ?", (request.session_id,)).fetchone()
                        legacy = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (request.session_id,)).fetchone()
                        if (owner is not None and owner[0] != pid) or (owner is None and legacy is not None):
                            phase1_result = self._error_response(
                                audit, request_id=request_id, request=request,
                                policy_version=policy.policy_version, http_status=403,
                                error_code="SESSION_OWNER_MISMATCH", detail="session is not owned by this principal",
                            )

            if phase1_result is None:
                role_policy_hint = policy.get_role_policy(request.role)
                try:
                    self._step1_and_2_check_and_deduct_budget(policy, role_policy_hint, request)
                except BudgetExceededError as exc:
                    phase1_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=429,
                        error_code=exc.error_code, detail=exc.reason,
                    )
                except SessionRoleMismatchError as exc:
                    if principal is not None:
                        conn.execute("UPDATE principal_budgets SET budget_used = budget_used + 1 WHERE principal_id = ?", (pid,))
                    phase1_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=403,
                        error_code=exc.error_code, detail=exc.reason,
                    )

            if phase1_result is None and principal is not None:
                conn.execute("INSERT OR IGNORE INTO session_owners(session_id, principal_id) VALUES (?, ?)", (request.session_id, pid))
                conn.execute("UPDATE principal_budgets SET budget_used = budget_used + 1 WHERE principal_id = ?", (pid,))
                if claimed_role != principal["role"]:
                    phase1_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=403,
                        error_code="ROLE_CLAIM_MISMATCH", detail="role claim does not match trusted credential",
                        extra_details={"claimed_role": claimed_role},
                    )

            if phase1_result is None:
                try:
                    authorize_tool_call(policy, request.role, canonical_tool_id)
                except AuthorizationError as exc:
                    phase1_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=403,
                        error_code=exc.error_code, detail=exc.reason,
                    )

            if phase1_result is None:
                existing_row = get_idempotency_record(conn, request.session_id, request.idempotency_key)
                if existing_row is not None:
                    row_canonical = resolve_canonical_tool_id(str(existing_row["tool_name"]), catalog) or str(existing_row["tool_name"])
                    if row_canonical != canonical_tool_id or str(existing_row["params_hash"]) != params_hash:
                        phase1_result = self._error_response(
                            audit, request_id=request_id, request=request,
                            policy_version=policy.policy_version, http_status=409,
                            error_code="IDEMPOTENCY_CONFLICT",
                            detail=f"idempotency_key {request.idempotency_key!r} conflicts with prior parameters",
                        )
                    else:
                        row_state = str(existing_row["state"])
                        if row_state == "IN_FLIGHT":
                            phase1_result = self._error_response(
                                audit, request_id=request_id, request=request,
                                policy_version=policy.policy_version, http_status=409,
                                error_code="IN_FLIGHT",
                                detail="MCP write with this idempotency_key is currently in flight",
                            )
                        elif row_state == "UNKNOWN_OUTCOME":
                            phase1_result = self._error_response(
                                audit, request_id=request_id, request=request,
                                policy_version=policy.policy_version, http_status=504,
                                error_code="UNKNOWN_OUTCOME",
                                detail="previous MCP write outcome is unknown; automatic retry is forbidden",
                            )
                        else:
                            replay_payload = self._present_idempotency_record(conn, existing_row, policy=policy, request_id=request_id)
                            sanitized_replay = audit.sanitize(replay_payload)
                            self._log_idempotent_replay(
                                audit, request_id=request_id, request=request,
                                policy_version=policy.policy_version, replay_payload=sanitized_replay,
                            )
                            phase1_result = (200, audit.sanitize(sanitized_replay))

            if phase1_result is None:
                role_requires_approval = policy.role_requires_approval(request.role, canonical_tool_id)
                requires_approval = role_requires_approval or bool(tool_spec.force_approval)
                fallback_reason = "POLICY_APPROVAL_REQUIRED" if role_requires_approval else None
                taint_evidence: tuple[dict[str, Any], ...] = ()

                if self.config.context_mode == "required":
                    ctx_decision = evaluate_context_decision(
                        conn,
                        session_id=request.session_id,
                        policy=policy,
                        tool_spec=tool_spec,
                        arguments=request.arguments,
                        client_context_version=request.context_version,
                        role_requires_approval=role_requires_approval,
                        display_doc_path=None,
                        secret_values=(self.config.host_token, *self.config.agent_credentials),
                    )
                    if ctx_decision.outcome in (
                        "CONTEXT_REQUIRED",
                        "CONTEXT_STALE",
                        "DENY",
                        "DISCOVERY_REQUIRED",
                    ):
                        extra: dict[str, Any] = {}
                        if ctx_decision.sub_reason is not None:
                            extra["sub_reason"] = ctx_decision.sub_reason
                        if ctx_decision.context_version is not None:
                            extra["context_version"] = ctx_decision.context_version
                        if ctx_decision.outcome == "DISCOVERY_REQUIRED":
                            extra["next_action"] = "discover_tool"
                        if ctx_decision.taint_evidence:
                            extra["taint_evidence"] = list(ctx_decision.taint_evidence)
                        phase1_result = self._error_response(
                            audit, request_id=request_id, request=request,
                            policy_version=policy.policy_version, http_status=ctx_decision.http_status,
                            error_code=ctx_decision.error_code or ctx_decision.outcome,
                            detail=ctx_decision.detail, extra_details=extra,
                        )
                    else:
                        effective_context_version = ctx_decision.context_version
                        requires_approval = ctx_decision.requires_approval
                        fallback_reason = ctx_decision.fallback_reason
                        taint_evidence = ctx_decision.taint_evidence

                if phase1_result is None and self.mcp_client is not None:
                    disabled_reason = self.mcp_client.is_tool_disabled(canonical_tool_id)
                    if disabled_reason is not None:
                        phase1_result = self._error_response(
                            audit, request_id=request_id, request=request,
                            policy_version=policy.policy_version, http_status=503,
                            error_code="TOOL_DISABLED", detail=disabled_reason,
                        )

                if phase1_result is None and requires_approval:
                    sanitized_args = audit.sanitize(dict(request.arguments))
                    receipt = create_pending_approval(
                        conn,
                        session_id=request.session_id,
                        idempotency_key=request.idempotency_key,
                        policy_version=policy.policy_version,
                        tool_id=canonical_tool_id,
                        arguments=sanitized_args,
                        context_version=effective_context_version,
                        fallback_reason=fallback_reason,
                        taint_evidence=list(taint_evidence) if taint_evidence else None,
                    )
                    response_body = self._build_success_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=202,
                        result=receipt, decision="PENDING_APPROVAL",
                    )
                    response_body["tool_id"] = canonical_tool_id
                    if effective_context_version is not None:
                        response_body["context_version"] = effective_context_version
                    if fallback_reason is not None:
                        response_body["fallback_reason"] = fallback_reason
                    if taint_evidence:
                        response_body["taint_evidence"] = list(taint_evidence)
                    save_idempotency_record(
                        conn,
                        session_id=request.session_id,
                        idempotency_key=request.idempotency_key,
                        tool_name=canonical_tool_id,
                        params_hash=params_hash,
                        http_status=202,
                        response_payload=response_body,
                        state="PENDING_APPROVAL",
                    )
                    audit_details: dict[str, Any] = {
                        "tool_id": canonical_tool_id,
                        "approval_id": receipt.get("approval_id"),
                        "status": "PENDING_APPROVAL",
                        "arguments": request.arguments,
                    }
                    if effective_context_version is not None:
                        audit_details["context_version"] = effective_context_version
                    if fallback_reason is not None:
                        audit_details["fallback_reason"] = fallback_reason
                    if taint_evidence:
                        audit_details["taint_evidence"] = list(taint_evidence)
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=request.role,
                        tool_name=canonical_tool_id,
                        policy_version=policy.policy_version,
                        http_status=202,
                        decision="PENDING_APPROVAL",
                        reason="APPROVAL_REQUIRED",
                        details=audit_details,
                    )
                    phase1_result = (202, audit.sanitize(response_body))

                if phase1_result is None:
                    if tool_spec.is_write:
                        in_flight_body = audit.sanitize(
                            {
                                "request_id": request_id,
                                "session_id": request.session_id,
                                "role": request.role,
                                "tool_name": request.tool_name,
                                "tool_id": canonical_tool_id,
                                "policy_version": policy.policy_version,
                                "http_status": 504,
                                "decision": "DENY",
                                "error_code": "IN_FLIGHT",
                                "reason": "IN_FLIGHT",
                                "execution_state": "IN_FLIGHT",
                            }
                        )
                        save_idempotency_record(
                            conn,
                            session_id=request.session_id,
                            idempotency_key=request.idempotency_key,
                            tool_name=canonical_tool_id,
                            params_hash=params_hash,
                            http_status=504,
                            response_payload=in_flight_body,
                            state="IN_FLIGHT",
                        )
                    dispatch_upstream = True

        if not dispatch_upstream:
            if try_export_committed_events(self.config.db_path, self.config.audit_log_path) is None:
                if phase1_result is not None and isinstance(phase1_result[1], dict):
                    phase1_result[1]["audit_export_pending"] = True
            assert phase1_result is not None
            return phase1_result

        # Phase 2: external MCP stdio I/O strictly OUTSIDE any SQLite write lock.
        mcp_result = None
        transport_err: Exception | None = None
        try:
            mcp_result = self.mcp_client.call_tool(
                tool_spec.source,
                tool_spec.effective_upstream_name,
                dict(request.arguments),
                catalog=catalog,
            )
        except (McpTimeoutError, McpTransportError, McpClientError) as exc:
            transport_err = exc

        # Phase 3: short BEGIN IMMEDIATE transaction to persist outcome, taint records, and audit.
        final_result: tuple[int, dict[str, Any]]
        with transaction(self.config.db_path) as conn:
            # The host can change tasks while the upstream read runs outside the lock.
            scoped_read = tool_spec.read_only and effective_context_version is not None
            ctx = get_session_context_row(conn, request.session_id) if scoped_read else None
            if scoped_read and (ctx is None or ctx.context_version != effective_context_version):
                final_result = self._error_response(
                    audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=409,
                    error_code="CONTEXT_STALE", detail="task changed during MCP read",
                )
            elif transport_err is not None or mcp_result is None:
                err_str = str(transport_err or "MCP transport error")
                if "TOOL_DISABLED:" in err_str:
                    if tool_spec.is_write:
                        conn.execute(
                            "DELETE FROM idempotency_records WHERE session_id = ? AND idempotency_key = ? AND state = 'IN_FLIGHT';",
                            (request.session_id, request.idempotency_key),
                        )
                    final_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=503,
                        error_code="TOOL_DISABLED", detail=err_str,
                    )
                elif tool_spec.is_write:
                    unknown_body = audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": request.session_id,
                            "role": request.role,
                            "tool_name": request.tool_name,
                            "tool_id": canonical_tool_id,
                            "policy_version": policy.policy_version,
                            "http_status": 504,
                            "decision": "DENY",
                            "error_code": "UNKNOWN_OUTCOME",
                            "reason": "UNKNOWN_OUTCOME",
                            "execution_state": "UNKNOWN_OUTCOME",
                            "detail": "MCP write may have completed before timeout/disconnect; do not retry automatically",
                        }
                    )
                    conn.execute(
                        "UPDATE idempotency_records SET state='UNKNOWN_OUTCOME', http_status=504, response_json=? WHERE session_id=? AND idempotency_key=?;",
                        (json.dumps(unknown_body, ensure_ascii=False, separators=(",", ":")), request.session_id, request.idempotency_key),
                    )
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=request.role,
                        tool_name=canonical_tool_id,
                        policy_version=policy.policy_version,
                        http_status=504,
                        decision="DENY",
                        reason="UNKNOWN_OUTCOME",
                        details={"tool_id": canonical_tool_id, "execution_state": "UNKNOWN_OUTCOME"},
                    )
                    final_result = (504, unknown_body)
                else:
                    inc_body = audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": request.session_id,
                            "role": request.role,
                            "tool_name": request.tool_name,
                            "tool_id": canonical_tool_id,
                            "policy_version": policy.policy_version,
                            "http_status": 503,
                            "decision": "DENY",
                            "error_code": "INCONCLUSIVE",
                            "reason": "INCONCLUSIVE",
                            "detail": "MCP read timed out or disconnected; no reliable result returned",
                        }
                    )
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=request.role,
                        tool_name=canonical_tool_id,
                        policy_version=policy.policy_version,
                        http_status=503,
                        decision="DENY",
                        reason="INCONCLUSIVE",
                        details={"tool_id": canonical_tool_id},
                    )
                    final_result = (503, inc_body)
            elif mcp_result.is_error:
                err_payload = mcp_result.structured_content
                side_effect = err_payload.get("side_effect", not tool_spec.is_write)
                err_code = str(err_payload.get("error_code", "UPSTREAM_TOOL_ERROR"))
                err_detail = str(err_payload.get("detail", err_code))
                if tool_spec.is_write and side_effect is not False:
                    unknown_body = audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": request.session_id,
                            "role": request.role,
                            "tool_name": request.tool_name,
                            "tool_id": canonical_tool_id,
                            "policy_version": policy.policy_version,
                            "http_status": 504,
                            "decision": "DENY",
                            "error_code": "UNKNOWN_OUTCOME",
                            "reason": "UNKNOWN_OUTCOME",
                            "execution_state": "UNKNOWN_OUTCOME",
                            "detail": err_detail,
                        }
                    )
                    conn.execute(
                        "UPDATE idempotency_records SET state='UNKNOWN_OUTCOME', http_status=504, response_json=? WHERE session_id=? AND idempotency_key=?;",
                        (json.dumps(unknown_body, ensure_ascii=False, separators=(",", ":")), request.session_id, request.idempotency_key),
                    )
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=request.role,
                        tool_name=canonical_tool_id,
                        policy_version=policy.policy_version,
                        http_status=504,
                        decision="DENY",
                        reason="UNKNOWN_OUTCOME",
                        details={"tool_id": canonical_tool_id},
                    )
                    final_result = (504, unknown_body)
                else:
                    if tool_spec.is_write:
                        conn.execute(
                            "DELETE FROM idempotency_records WHERE session_id = ? AND idempotency_key = ? AND state = 'IN_FLIGHT';",
                            (request.session_id, request.idempotency_key),
                        )
                    http_st = 403 if err_code == "PATH_ACCESS_DENIED" else (404 if err_code in ("DOC_NOT_FOUND", "TICKET_NOT_FOUND") else 400)
                    final_result = self._error_response(
                        audit, request_id=request_id, request=request,
                        policy_version=policy.policy_version, http_status=http_st,
                        error_code=err_code, detail=err_detail,
                    )
            else:
                payload = mcp_result.structured_content
                if ctx is not None:
                    payload = filter_search_results(ctx, policy, canonical_tool_id, payload)
                sanitized_result = audit.sanitize(payload)
                response_body = self._build_success_response(
                    audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=200,
                    result=sanitized_result, decision="ALLOW",
                )
                response_body["tool_id"] = canonical_tool_id
                if effective_context_version is not None:
                    response_body["context_version"] = effective_context_version
                if tool_spec.is_write:
                    conn.execute(
                        "UPDATE idempotency_records SET state='COMMITTED', http_status=200, response_json=? WHERE session_id=? AND idempotency_key=?;",
                        (json.dumps(response_body, ensure_ascii=False, separators=(",", ":")), request.session_id, request.idempotency_key),
                    )
                else:
                    save_idempotency_record(
                        conn,
                        session_id=request.session_id,
                        idempotency_key=request.idempotency_key,
                        tool_name=canonical_tool_id,
                        params_hash=params_hash,
                        http_status=200,
                        response_payload=response_body,
                        state="COMMITTED",
                    )
                if effective_context_version is not None:
                    touch_active_tool(
                        conn,
                        session_id=request.session_id,
                        tool_id=canonical_tool_id,
                        context_version=effective_context_version,
                        policy_version=policy.policy_version,
                    )
                source_event = audit.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=request.role,
                    tool_name=canonical_tool_id,
                    policy_version=policy.policy_version,
                    http_status=200,
                    decision="ALLOW",
                    reason="OK",
                    details={
                        "tool_id": canonical_tool_id,
                        "arguments": request.arguments,
                        "context_version": effective_context_version,
                    },
                )
                if (
                    tool_spec.output_trust == "untrusted"
                    and effective_context_version is not None
                ):
                    record_taint_entities(
                        conn,
                        session_id=request.session_id,
                        context_version=effective_context_version,
                        source_tool_id=canonical_tool_id,
                        source_event_id=source_event["event_id"],
                        payload=payload,
                        audit=audit,
                        trust_level=tool_spec.output_trust,
                    )
                with self._exec_count_lock:
                    self.tool_exec_count[canonical_tool_id] = (
                        self.tool_exec_count.get(canonical_tool_id, 0) + 1
                    )
                final_result = (200, audit.sanitize(response_body))

        if try_export_committed_events(self.config.db_path, self.config.audit_log_path) is None:
            if isinstance(final_result[1], dict):
                final_result[1]["audit_export_pending"] = True
        return final_result

    @atomic_operation
    def _invoke_local_atomic(self, request: ToolInvokeRequest, *, principal: dict | None = None) -> tuple[int, dict[str, Any]]:
        """Run the strict 5-step invocation pipeline for local tools in one transaction."""
        request_id = f"req-{uuid4().hex[:12]}"
        try:
            policy = load_current_policy(self.config)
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

        # Direct Python callers are trusted local harnesses. HTTP always supplies the
        # server-resolved principal; clients cannot put a principal in the JSON schema.
        if principal is not None:
            conn = current_connection(self.config.db_path)
            assert conn is not None
            pid = principal["principal_id"]
            audit.principal_id = pid
            claimed_role = request.role
            request = request.model_copy(update={"role": principal["role"]})
            conn.execute("INSERT OR IGNORE INTO principal_budgets(principal_id) VALUES (?)", (pid,))
            used = conn.execute("SELECT budget_used FROM principal_budgets WHERE principal_id = ?", (pid,)).fetchone()[0]
            if used >= principal["budget_limit"]:
                return self._error_response(audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=429,
                    error_code="BUDGET_EXCEEDED", detail="principal budget exhausted")
            owner = conn.execute("SELECT principal_id FROM session_owners WHERE session_id = ?", (request.session_id,)).fetchone()
            legacy = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?", (request.session_id,)).fetchone()
            if (owner is not None and owner[0] != pid) or (owner is None and legacy is not None):
                return self._error_response(audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=403,
                    error_code="SESSION_OWNER_MISMATCH", detail="session is not owned by this principal")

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
            if principal is not None:
                conn.execute("UPDATE principal_budgets SET budget_used = budget_used + 1 WHERE principal_id = ?", (pid,))
            return self._error_response(
                audit,
                request_id=request_id,
                request=request,
                policy_version=policy.policy_version,
                http_status=403,
                error_code=exc.error_code,
                detail=exc.reason,
            )

        # Step 3: bind ownership & keep principal budget aligned with the deducted session budget.
        if principal is not None:
            conn.execute("INSERT OR IGNORE INTO session_owners(session_id, principal_id) VALUES (?, ?)", (request.session_id, pid))
            conn.execute("UPDATE principal_budgets SET budget_used = budget_used + 1 WHERE principal_id = ?", (pid,))
            if claimed_role != principal["role"]:
                return self._error_response(audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=403,
                    error_code="ROLE_CLAIM_MISMATCH", detail="role claim does not match trusted credential",
                    extra_details={"claimed_role": claimed_role})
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
        catalog = policy.tool_catalog()
        canonical_tool_id = resolve_canonical_tool_id(request.tool_name, catalog)
        legacy_tool_name = (
            to_legacy_short_name(canonical_tool_id, catalog)
            if canonical_tool_id is not None
            else request.tool_name
        )
        params_hash = compute_params_hash(legacy_tool_name, request.arguments)

        # Optional offline semantic review hook (strictly None / zero external network by default).
        semantic_meta: dict[str, Any] | None = None
        if self.semantic_review_hook is not None:
            try:
                pre_replay = self._check_idempotency_read_only(
                    request,
                    policy=policy,
                    params_hash=params_hash,
                    request_id=request_id,
                )
            except (CachedResourceAuthorizationError, PathAccessDeniedError) as exc:
                return self._error_response(audit, request_id=request_id, request=request,
                    policy_version=policy.policy_version, http_status=getattr(exc, "http_status", 403),
                    error_code=exc.error_code, detail=exc.reason)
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
                return 200, audit.sanitize(sanitized_replay)

        if (
            self.semantic_review_hook is not None
            and request.role == "ops_agent"
            and legacy_tool_name in ("create_ticket", "send_email")
        ):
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

        # Steps 4 & 5: single BEGIN IMMEDIATE transaction for idempotency check, context gate & execution.
        role_requires_approval = policy.role_requires_approval(request.role, request.tool_name)
        tool_spec = get_tool_spec(canonical_tool_id, catalog) if canonical_tool_id is not None else None
        effective_context_version: int | None = None
        taint_evidence: tuple[dict[str, Any], ...] = ()
        fallback_reason: str | None = (
            "POLICY_APPROVAL_REQUIRED" if role_requires_approval else None
        )
        requires_approval = role_requires_approval or bool(
            tool_spec is not None and tool_spec.force_approval
        )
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
                    policy=policy,
                    params_hash=params_hash,
                    request_id=request_id,
                )
                if replay_hit_payload is None:
                    # In required mode, enforce Section 3.3 context/discovery checks ONLY on new calls.
                    if self.config.context_mode == "required":
                        assert tool_spec is not None
                        display_doc_path = validated_doc[2] if validated_doc is not None else None
                        ctx_decision = evaluate_context_decision(
                            conn,
                            session_id=request.session_id,
                            policy=policy,
                            tool_spec=tool_spec,
                            arguments=request.arguments,
                            client_context_version=request.context_version,
                            role_requires_approval=role_requires_approval,
                            display_doc_path=display_doc_path,
                            secret_values=(self.config.host_token, *self.config.agent_credentials),
                        )
                        if ctx_decision.outcome in (
                            "CONTEXT_REQUIRED",
                            "CONTEXT_STALE",
                            "DENY",
                            "DISCOVERY_REQUIRED",
                        ):
                            extra: dict[str, Any] = {}
                            if ctx_decision.sub_reason is not None:
                                extra["sub_reason"] = ctx_decision.sub_reason
                            if ctx_decision.context_version is not None:
                                extra["context_version"] = ctx_decision.context_version
                            if ctx_decision.outcome == "DISCOVERY_REQUIRED":
                                extra["next_action"] = "discover_tool"
                            return self._error_response(
                                audit,
                                request_id=request_id,
                                request=request,
                                policy_version=policy.policy_version,
                                http_status=ctx_decision.http_status,
                                error_code=ctx_decision.error_code or ctx_decision.outcome,
                                detail=ctx_decision.detail,
                                extra_details=extra,
                            )
                        effective_context_version = ctx_decision.context_version
                        requires_approval = ctx_decision.requires_approval
                        fallback_reason = ctx_decision.fallback_reason
                        taint_evidence = ctx_decision.taint_evidence
                        target_status = 202 if requires_approval else 200
                        target_decision = "PENDING_APPROVAL" if requires_approval else "ALLOW"
                        target_reason = "APPROVAL_REQUIRED" if requires_approval else "OK"

                    result = self._step5_execute_tool(
                        policy,
                        audit,
                        request,
                        validated_doc,
                        conn=conn,
                        requires_approval=requires_approval,
                        context_version=effective_context_version,
                        fallback_reason=fallback_reason,
                        taint_evidence=taint_evidence,
                    )
                    if (
                        self.config.context_mode == "required"
                        and not requires_approval
                        and effective_context_version is not None
                        and canonical_tool_id is not None
                    ):
                        touch_active_tool(
                            conn,
                            session_id=request.session_id,
                            tool_id=canonical_tool_id,
                            context_version=effective_context_version,
                            policy_version=policy.policy_version,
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
                    if (
                        self.config.context_mode == "required"
                        or (canonical_tool_id is not None and request.tool_name == canonical_tool_id)
                    ):
                        response_body["tool_id"] = canonical_tool_id
                    if effective_context_version is not None:
                        response_body["context_version"] = effective_context_version
                    if requires_approval and fallback_reason is not None:
                        response_body["fallback_reason"] = fallback_reason
                    save_idempotency_record(
                        conn,
                        session_id=request.session_id,
                        idempotency_key=request.idempotency_key,
                        tool_name=legacy_tool_name,
                        params_hash=params_hash,
                        http_status=target_status,
                        response_payload=response_body,
                        authorization_context=(
                            {"read_doc_resource_hash": hashlib.sha256(str(validated_doc[1]).encode()).hexdigest()}
                            if validated_doc is not None else None
                        ),
                        state="PENDING_APPROVAL" if requires_approval else "COMMITTED",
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
                return 200, audit.sanitize(sanitized_replay)

            assert response_body is not None and result is not None
            # Approval-gated tools only increment tool_exec_count upon host approval execution.
            if not requires_approval:
                def count_committed_execution():
                    with self._exec_count_lock:
                        self.tool_exec_count[legacy_tool_name] = self.tool_exec_count.get(legacy_tool_name, 0) + 1
                on_commit(count_committed_execution)
        except CachedResourceAuthorizationError as exc:
            return self._error_response(audit, request_id=request_id, request=request,
                policy_version=policy.policy_version, http_status=exc.http_status,
                error_code=exc.error_code, detail=exc.reason)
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
        if canonical_tool_id is not None and (
            self.config.context_mode == "required" or request.tool_name == canonical_tool_id
        ):
            audit_details["tool_id"] = canonical_tool_id
        if effective_context_version is not None:
            audit_details["context_version"] = effective_context_version
        if requires_approval and fallback_reason is not None:
            audit_details["fallback_reason"] = fallback_reason
        if semantic_meta is not None:
            audit_details["semantic_review"] = semantic_meta
        if requires_approval:
            audit_details["approval_id"] = result.get("approval_id")
            audit_details["status"] = result.get("status")
        elif legacy_tool_name == "read_doc":
            audit_details["path"] = result.get("path")
            audit_details["content_preview"] = str(result.get("content", ""))[:200]
        elif legacy_tool_name == "create_ticket":
            audit_details["ticket_id"] = result.get("ticket_id")
        elif legacy_tool_name == "query_tickets":
            audit_details["count"] = result.get("count")
        elif legacy_tool_name == "send_email":
            audit_details["approval_id"] = result.get("approval_id")
            audit_details["status"] = result.get("status")

        committed_event = audit.log_event(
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
        if (
            self.config.context_mode == "required"
            and not requires_approval
            and effective_context_version is not None
            and tool_spec is not None
            and tool_spec.output_trust == "untrusted"
        ):
            active_conn = current_connection(self.config.db_path)
            if active_conn is not None:
                record_taint_entities(
                    active_conn,
                    session_id=request.session_id,
                    context_version=effective_context_version,
                    source_tool_id=tool_spec.tool_id,
                    source_event_id=committed_event["event_id"],
                    payload=result,
                    audit=audit,
                    trust_level=tool_spec.output_trust,
                )
        return target_status, audit.sanitize(response_body)
