"""Host-isolated generic approval service with synchronous policy & context recheck."""

from __future__ import annotations

from datetime import UTC, datetime
import hmac
import json
import sqlite3
import threading
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger, is_valid_host_token
from src.config import GatewayConfig
from src.context import CONTEXT_CHANGED_REASON, get_session_context_row
from src.db import atomic_operation, get_connection, on_commit, transaction
from src.idempotency import update_idempotency_state
from src.mcp_client import McpClientError, McpTimeoutError, McpTransportError
from src.policy import GatewayPolicy, PolicyValidationError, load_current_policy
from src.registry import get_tool_spec, resolve_canonical_tool_id, to_legacy_short_name
from src.tools.email import create_pending_email_approval, insert_mock_outbox, validate_send_email_arguments
from src.tools.tickets import InvalidToolArgumentsError, execute_create_ticket

POLICY_REVOKED_REASON = "POLICY_REVOKED_BEFORE_EXECUTION"


class ApprovalDecisionRequest(BaseModel):
    """Request payload schema for `POST /v1/approvals/{approval_id}/decision`."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    comment: str | None = None


def create_pending_approval(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    idempotency_key: str,
    policy_version: str,
    tool_id: str,
    arguments: dict[str, Any],
    context_version: int | None = None,
    fallback_reason: str | None = None,
    taint_evidence: list[dict[str, Any]] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Insert a generic `PENDING_APPROVAL` record without executing side effects."""
    canonical = resolve_canonical_tool_id(tool_id) or tool_id
    if canonical == "local.send_email":
        return create_pending_email_approval(
            conn,
            session_id=session_id,
            idempotency_key=idempotency_key,
            policy_version=policy_version,
            email_payload=arguments,
            context_version=context_version,
            fallback_reason=fallback_reason,
            taint_evidence=taint_evidence,
            created_at=created_at,
        )

    approval_id = f"apr-{uuid4().hex[:12]}"
    ts = created_at or datetime.now(UTC).isoformat()
    args_json = json.dumps(arguments, ensure_ascii=False, separators=(",", ":"))
    taint_json = (
        json.dumps(taint_evidence, ensure_ascii=False, separators=(",", ":"))
        if taint_evidence is not None
        else None
    )
    conn.execute(
        """
        INSERT INTO approvals (
            approval_id, session_id, idempotency_key, status,
            policy_version, reason, email_payload_json,
            tool_id, arguments_json, context_version, fallback_reason, taint_evidence_json,
            created_at
        ) VALUES (?, ?, ?, 'PENDING_APPROVAL', ?, 'PENDING_APPROVAL', '{}', ?, ?, ?, ?, ?, ?);
        """,
        (
            approval_id,
            session_id,
            idempotency_key,
            policy_version,
            canonical,
            args_json,
            context_version,
            fallback_reason,
            taint_json,
            ts,
        ),
    )
    receipt: dict[str, Any] = {
        "approval_id": approval_id,
        "status": "PENDING_APPROVAL",
        "tool_id": canonical,
    }
    if context_version is not None:
        receipt["context_version"] = context_version
    if fallback_reason is not None:
        receipt["fallback_reason"] = fallback_reason
    if taint_evidence:
        receipt["taint_evidence"] = list(taint_evidence)
    return receipt


class ApprovalService:
    """Handles isolated host decisions (`X-Host-Token`) and read-only approval lookups."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        tool_exec_count: dict[str, int],
        exec_count_lock: threading.Lock,
        mcp_client: Any | None = None,
    ) -> None:
        self.config = config
        self.tool_exec_count = tool_exec_count
        self._exec_count_lock = exec_count_lock
        self.mcp_client = mcp_client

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

    def _build_audit_logger_or_fallback(
        self,
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> tuple[AuditLogger, str]:
        try:
            policy = load_current_policy(self.config)
            return self._build_audit_logger(policy, extra_secrets=extra_secrets), policy.policy_version
        except PolicyValidationError:
            return self._build_fallback_audit_logger(extra_secrets=extra_secrets), "unknown"

    def _build_read_only_audit_logger(self) -> AuditLogger:
        audit, _ = self._build_audit_logger_or_fallback()
        return audit

    def authenticate_host_token(
        self,
        *,
        approval_id: str,
        host_token: str | None,
        request_id: str | None = None,
    ) -> tuple[int, dict[str, Any]] | None:
        """Validate `X-Host-Token` before policy/body processing; return `(403, body)` on failure."""
        expected_token = self.config.host_token.strip()
        token_valid = (
            host_token is not None
            and host_token.isascii()
            and is_valid_host_token(expected_token)
            and hmac.compare_digest(host_token, expected_token)
        )
        if token_valid:
            return None

        req_id = request_id or f"req-{uuid4().hex[:12]}"
        # Never feed untrusted caller-supplied X-Host-Token into global substring redaction.
        audit, policy_version = self._build_audit_logger_or_fallback()
        audit.log_event(
            request_id=req_id,
            session_id="host",
            role="host",
            tool_name="send_email",
            policy_version=policy_version,
            http_status=403,
            decision="DENY",
            reason="INVALID_HOST_TOKEN",
            details={"approval_id": approval_id},
        )
        return 403, audit.sanitize(
            {
                "request_id": req_id,
                "approval_id": approval_id,
                "http_status": 403,
                "decision": "DENY",
                "error_code": "INVALID_HOST_TOKEN",
                "reason": "INVALID_HOST_TOKEN",
                "detail": "missing or invalid X-Host-Token",
            }
        )

    def get_approval(self, approval_id: str) -> tuple[int, dict[str, Any]]:
        """Read-only lookup of approval status, metadata, and execution linkage."""
        audit = self._build_read_only_audit_logger()
        conn = get_connection(self.config.db_path, read_only=True)
        try:
            row = conn.execute(
                """
                SELECT approval_id, session_id, idempotency_key, status, policy_version,
                       reason, email_payload_json, tool_id, arguments_json, context_version,
                       fallback_reason, taint_evidence_json, execution_result_json,
                       execution_state, decision_comment, created_at, decided_at
                FROM approvals
                WHERE approval_id = ?;
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                return 404, audit.sanitize(
                    {
                        "error_code": "APPROVAL_NOT_FOUND",
                        "detail": f"approval {approval_id!r} not found",
                    }
                )
            outbox_row = conn.execute(
                "SELECT outbox_id, sent_at FROM mock_outbox WHERE approval_id = ?;",
                (approval_id,),
            ).fetchone()
        finally:
            conn.close()

        payload: dict[str, Any] = {
            "approval_id": str(row["approval_id"]),
            "session_id": str(row["session_id"]),
            "idempotency_key": str(row["idempotency_key"]),
            "status": str(row["status"]),
            "policy_version": str(row["policy_version"]),
            "reason": row["reason"],
            "email_payload": json.loads(str(row["email_payload_json"])),
            "decision_comment": row["decision_comment"],
            "created_at": str(row["created_at"]),
            "decided_at": row["decided_at"],
        }
        if row["tool_id"] is not None:
            payload["tool_id"] = str(row["tool_id"])
        if row["arguments_json"] is not None:
            payload["arguments"] = json.loads(str(row["arguments_json"]))
        if row["context_version"] is not None:
            payload["context_version"] = int(row["context_version"])
        if row["fallback_reason"] is not None:
            payload["fallback_reason"] = str(row["fallback_reason"])
        if row["taint_evidence_json"] is not None:
            payload["taint_evidence"] = json.loads(str(row["taint_evidence_json"]))
        if row["execution_result_json"] is not None:
            payload["execution_result"] = json.loads(str(row["execution_result_json"]))
        if row["execution_state"] is not None:
            payload["execution_state"] = str(row["execution_state"])
        if outbox_row is not None:
            payload["outbox_id"] = int(outbox_row["outbox_id"])
            payload["sent_at"] = str(outbox_row["sent_at"])
        return 200, audit.sanitize(payload)

    def _execute_approved_tool(
        self,
        conn: sqlite3.Connection,
        *,
        approval_id: str,
        session_id: str,
        canonical_tool_id: str,
        raw_arguments: dict[str, Any],
        current_policy: GatewayPolicy,
        audit: AuditLogger,
        now: str,
    ) -> tuple[dict[str, Any], int | None]:
        """Dispatch approved tool execution inside the caller's SQLite transaction."""
        if canonical_tool_id == "local.send_email":
            email_payload = audit.sanitize(validate_send_email_arguments(raw_arguments))
            outbox_id = insert_mock_outbox(
                conn,
                approval_id=approval_id,
                session_id=session_id,
                email_payload=email_payload,
                policy_version=current_policy.policy_version,
                sent_at=now,
            )
            return {"outbox_id": outbox_id, "sent_at": now}, outbox_id
        if canonical_tool_id == "local.create_ticket":
            ticket = execute_create_ticket(
                self.config.db_path,
                session_id=session_id,
                arguments=raw_arguments,
                conn=conn,
                sanitize_text=lambda text: str(audit.sanitize(text)),
            )
            return ticket, None
        raise InvalidToolArgumentsError(f"unsupported approved tool {canonical_tool_id!r}")

    def decide_approval(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        host_token: str | None,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticate `X-Host-Token`, enforce terminal lock, and recheck latest policy & context.

        Local tools run in a single SQLite transaction; MCP write tools use a 3-phase
        lock-free protocol (atomic IN_FLIGHT claim -> external I/O -> commit outcome).
        """
        request_id = f"req-{uuid4().hex[:12]}"
        auth_failure = self.authenticate_host_token(
            approval_id=approval_id,
            host_token=host_token,
            request_id=request_id,
        )
        if auth_failure is not None:
            return auth_failure

        # Peek tool source without opening a read-only side connection or holding a write lock.
        peek_source = "local"
        conn = get_connection(self.config.db_path)
        try:
            peek_row = conn.execute(
                "SELECT tool_id FROM approvals WHERE approval_id = ?;",
                (approval_id,),
            ).fetchone()
            if peek_row is not None and peek_row["tool_id"] is not None:
                raw_tid = str(peek_row["tool_id"])
                if not raw_tid.startswith("local."):
                    peek_spec = get_tool_spec(raw_tid)
                    if peek_spec is not None:
                        peek_source = peek_spec.source
        finally:
            conn.close()

        if peek_source != "local":
            return self._decide_mcp_approval_lock_free(
                approval_id, payload, request_id=request_id
            )
        return self._decide_local_approval_atomic(
            approval_id, payload, request_id=request_id
        )

    def _decide_mcp_approval_lock_free(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        request_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Execute approved MCP write tool outside SQLite write lock with atomic claim."""
        from src.audit import try_export_committed_events

        try:
            current_policy = load_current_policy(self.config)
        except PolicyValidationError:
            fallback_audit = self._build_fallback_audit_logger()
            fallback_audit.log_event(
                request_id=request_id,
                session_id="host",
                role="host",
                tool_name="unknown",
                policy_version="unknown",
                http_status=503,
                decision="DENY",
                reason="INVALID_POLICY",
                details={"approval_id": approval_id},
            )
            try_export_committed_events(self.config.db_path, self.config.audit_log_path)
            return 503, fallback_audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "http_status": 503,
                    "decision": "DENY",
                    "error_code": "INVALID_POLICY",
                    "reason": "INVALID_POLICY",
                }
            )

        audit = self._build_audit_logger(current_policy)
        catalog = current_policy.tool_catalog()
        sanitized_comment = (
            str(audit.sanitize(payload.comment)) if payload.comment is not None else None
        )
        now = datetime.now(UTC).isoformat()

        # Phase 1: short BEGIN IMMEDIATE transaction to validate & atomically claim IN_FLIGHT.
        claimed = False
        early_result: tuple[int, dict[str, Any]] | None = None
        session_id = "host"
        session_role = "unknown"
        idem_key = ""
        canonical_tool_id = ""
        tool_spec = None
        raw_arguments: dict[str, Any] = {}

        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                """
                SELECT approval_id, session_id, idempotency_key, status, policy_version,
                       tool_id, arguments_json, context_version, execution_state
                FROM approvals
                WHERE approval_id = ?;
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                audit.log_event(
                    request_id=request_id,
                    session_id="host",
                    role="host",
                    tool_name="unknown",
                    policy_version=current_policy.policy_version,
                    http_status=404,
                    decision="DENY",
                    reason="APPROVAL_NOT_FOUND",
                    details={"approval_id": approval_id},
                )
                early_result = (
                    404,
                    audit.sanitize(
                        {
                            "request_id": request_id,
                            "approval_id": approval_id,
                            "http_status": 404,
                            "decision": "DENY",
                            "error_code": "APPROVAL_NOT_FOUND",
                            "reason": "APPROVAL_NOT_FOUND",
                        }
                    ),
                )
            else:
                session_id = str(row["session_id"])
                idem_key = str(row["idempotency_key"])
                canonical_tool_id = str(row["tool_id"])
                tool_spec = get_tool_spec(canonical_tool_id, catalog)
                exec_state = row["execution_state"]
                current_status = str(row["status"])
                approval_ctx_ver = (
                    int(row["context_version"]) if row["context_version"] is not None else None
                )
                session_row = conn.execute(
                    "SELECT role FROM sessions WHERE session_id = ?;", (session_id,)
                ).fetchone()
                session_role = str(session_row["role"]) if session_row is not None else "unknown"

                if exec_state == "UNKNOWN_OUTCOME":
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=504,
                        decision="DENY",
                        reason="UNKNOWN_OUTCOME",
                        details={"approval_id": approval_id, "execution_state": "UNKNOWN_OUTCOME"},
                    )
                    early_result = (
                        504,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "tool_id": canonical_tool_id,
                                "http_status": 504,
                                "decision": "DENY",
                                "error_code": "UNKNOWN_OUTCOME",
                                "reason": "UNKNOWN_OUTCOME",
                                "detail": "previous execution outcome is unknown; automatic retry is forbidden",
                            }
                        ),
                    )
                elif exec_state == "IN_FLIGHT":
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=409,
                        decision="DENY",
                        reason="IN_FLIGHT",
                        details={"approval_id": approval_id, "execution_state": "IN_FLIGHT"},
                    )
                    early_result = (
                        409,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "tool_id": canonical_tool_id,
                                "http_status": 409,
                                "decision": "DENY",
                                "error_code": "IN_FLIGHT",
                                "reason": "IN_FLIGHT",
                                "detail": "approval execution is already in flight",
                            }
                        ),
                    )
                elif current_status in ("EXECUTED", "REJECTED"):
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=409,
                        decision="DENY",
                        reason="APPROVAL_ALREADY_TERMINAL",
                        details={"approval_id": approval_id, "status": current_status},
                    )
                    early_result = (
                        409,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "status": current_status,
                                "http_status": 409,
                                "decision": "DENY",
                                "error_code": "APPROVAL_ALREADY_TERMINAL",
                                "reason": "APPROVAL_ALREADY_TERMINAL",
                            }
                        ),
                    )
                elif session_row is None:
                    conn.execute(
                        "UPDATE approvals SET status='REJECTED', reason='SESSION_NOT_FOUND', decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (sanitized_comment, now, approval_id),
                    )
                    update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="SESSION_NOT_FOUND",
                        details={"approval_id": approval_id},
                    )
                    early_result = (
                        403,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "status": "REJECTED",
                                "http_status": 403,
                                "decision": "DENY",
                                "error_code": "SESSION_NOT_FOUND",
                                "reason": "SESSION_NOT_FOUND",
                            }
                        ),
                    )
                elif payload.decision == "reject":
                    conn.execute(
                        "UPDATE approvals SET status='REJECTED', reason='HOST_REJECTED', decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (sanitized_comment, now, approval_id),
                    )
                    update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=200,
                        decision="REJECT",
                        reason="HOST_REJECTED",
                        details={"approval_id": approval_id, "comment": sanitized_comment},
                    )
                    early_result = (
                        200,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "status": "REJECTED",
                                "policy_version": current_policy.policy_version,
                                "http_status": 200,
                                "decision": "REJECT",
                                "reason": "HOST_REJECTED",
                            }
                        ),
                    )
                else:
                    role_policy = current_policy.get_role_policy(session_role)
                    policy_ok = (
                        tool_spec is not None
                        and role_policy is not None
                        and current_policy.role_allows_tool(session_role, canonical_tool_id)
                        and (
                            not tool_spec.force_approval
                            or current_policy.role_requires_approval(session_role, canonical_tool_id)
                        )
                    )
                    if not policy_ok:
                        conn.execute(
                            "UPDATE approvals SET status='REJECTED', reason=?, decision_comment=?, decided_at=? WHERE approval_id=?;",
                            (POLICY_REVOKED_REASON, sanitized_comment, now, approval_id),
                        )
                        update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                        audit.log_event(
                            request_id=request_id,
                            session_id=session_id,
                            role=session_role,
                            tool_name=canonical_tool_id,
                            policy_version=current_policy.policy_version,
                            http_status=403,
                            decision="DENY",
                            reason=POLICY_REVOKED_REASON,
                            details={"approval_id": approval_id, "status": "REJECTED"},
                        )
                        early_result = (
                            403,
                            audit.sanitize(
                                {
                                    "request_id": request_id,
                                    "approval_id": approval_id,
                                    "session_id": session_id,
                                    "status": "REJECTED",
                                    "policy_version": current_policy.policy_version,
                                    "http_status": 403,
                                    "decision": "DENY",
                                    "error_code": POLICY_REVOKED_REASON,
                                    "reason": POLICY_REVOKED_REASON,
                                }
                            ),
                        )
                    else:
                        ctx = get_session_context_row(conn, session_id)
                        if (
                            (approval_ctx_ver is not None or self.config.context_mode == "required")
                            and (
                                ctx is None
                                or (approval_ctx_ver is not None and ctx.context_version != approval_ctx_ver)
                            )
                        ):
                            conn.execute(
                                "UPDATE approvals SET status='REJECTED', reason=?, decision_comment=?, decided_at=? WHERE approval_id=?;",
                                (CONTEXT_CHANGED_REASON, sanitized_comment, now, approval_id),
                            )
                            update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                            audit.log_event(
                                request_id=request_id,
                                session_id=session_id,
                                role=session_role,
                                tool_name=canonical_tool_id,
                                policy_version=current_policy.policy_version,
                                http_status=409,
                                decision="DENY",
                                reason=CONTEXT_CHANGED_REASON,
                                details={"approval_id": approval_id, "status": "REJECTED"},
                            )
                            early_result = (
                                409,
                                audit.sanitize(
                                    {
                                        "request_id": request_id,
                                        "approval_id": approval_id,
                                        "session_id": session_id,
                                        "status": "REJECTED",
                                        "policy_version": current_policy.policy_version,
                                        "http_status": 409,
                                        "decision": "DENY",
                                        "error_code": CONTEXT_CHANGED_REASON,
                                        "reason": CONTEXT_CHANGED_REASON,
                                    }
                                ),
                            )
                        else:
                            # Atomic unique execution claim before releasing SQLite write lock.
                            c_apr = conn.execute(
                                """
                                UPDATE approvals
                                SET execution_state = 'IN_FLIGHT'
                                WHERE approval_id = ? AND status = 'PENDING_APPROVAL' AND execution_state IS NULL;
                                """,
                                (approval_id,),
                            )
                            c_idem = conn.execute(
                                """
                                UPDATE idempotency_records
                                SET state = 'IN_FLIGHT'
                                WHERE session_id = ? AND idempotency_key = ? AND state = 'PENDING_APPROVAL';
                                """,
                                (session_id, idem_key),
                            )
                            if c_apr.rowcount != 1 or c_idem.rowcount != 1:
                                raise RuntimeError("concurrent approval claim conflict")
                            raw_arguments = json.loads(str(row["arguments_json"] or "{}"))
                            claimed = True

        if not claimed:
            try_export_committed_events(self.config.db_path, self.config.audit_log_path)
            assert early_result is not None
            return early_result

        # Phase 2: execute upstream MCP tool completely OUTSIDE any SQLite lock.
        assert tool_spec is not None
        mcp_result = None
        transport_err: Exception | None = None
        if self.mcp_client is None:
            transport_err = McpClientError("MCP client is not configured")
        else:
            try:
                mcp_result = self.mcp_client.call_tool(
                    tool_spec.source,
                    tool_spec.effective_upstream_name,
                    raw_arguments,
                    catalog=catalog,
                )
            except (McpTimeoutError, McpTransportError, McpClientError) as exc:
                transport_err = exc

        # Phase 3: short BEGIN IMMEDIATE transaction to commit outcome & audit.
        done_now = datetime.now(UTC).isoformat()
        with transaction(self.config.db_path) as conn:
            if transport_err is not None or mcp_result is None:
                err_str = str(transport_err or "MCP transport failure")
                # Pre-dispatch disabled tool error did not execute any write.
                if "TOOL_DISABLED:" in err_str:
                    conn.execute(
                        "UPDATE approvals SET status='REJECTED', execution_state='FAILED', reason='TOOL_DISABLED', decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (sanitized_comment, done_now, approval_id),
                    )
                    update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=503,
                        decision="DENY",
                        reason="TOOL_DISABLED",
                        details={"approval_id": approval_id, "detail": err_str},
                    )
                    resp = (
                        503,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "tool_id": canonical_tool_id,
                                "status": "REJECTED",
                                "http_status": 503,
                                "decision": "DENY",
                                "error_code": "TOOL_DISABLED",
                                "reason": "TOOL_DISABLED",
                                "detail": err_str,
                            }
                        ),
                    )
                else:
                    unknown_body = audit.sanitize(
                        {
                            "request_id": request_id,
                            "approval_id": approval_id,
                            "session_id": session_id,
                            "tool_id": canonical_tool_id,
                            "policy_version": current_policy.policy_version,
                            "http_status": 504,
                            "decision": "DENY",
                            "error_code": "UNKNOWN_OUTCOME",
                            "reason": "UNKNOWN_OUTCOME",
                            "execution_state": "UNKNOWN_OUTCOME",
                            "detail": "MCP write may have completed before timeout/disconnect; do not retry automatically",
                        }
                    )
                    conn.execute(
                        "UPDATE approvals SET execution_state='UNKNOWN_OUTCOME', reason='UNKNOWN_OUTCOME', decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (sanitized_comment, done_now, approval_id),
                    )
                    conn.execute(
                        "UPDATE idempotency_records SET state='UNKNOWN_OUTCOME', http_status=504, response_json=? WHERE session_id=? AND idempotency_key=?;",
                        (json.dumps(unknown_body, ensure_ascii=False, separators=(",", ":")), session_id, idem_key),
                    )
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=504,
                        decision="DENY",
                        reason="UNKNOWN_OUTCOME",
                        details={"approval_id": approval_id, "execution_state": "UNKNOWN_OUTCOME"},
                    )
                    resp = (504, unknown_body)
            elif mcp_result.is_error:
                err_payload = mcp_result.structured_content
                side_effect = err_payload.get("side_effect", True)
                err_code = str(err_payload.get("error_code", "UPSTREAM_TOOL_ERROR"))
                if side_effect is False:
                    http_st = 403 if err_code == "PATH_ACCESS_DENIED" else 400
                    conn.execute(
                        "UPDATE approvals SET status='REJECTED', execution_state='FAILED', reason=?, decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (err_code, sanitized_comment, done_now, approval_id),
                    )
                    update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED")
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=http_st,
                        decision="DENY",
                        reason=err_code,
                        details={"approval_id": approval_id, "detail": err_payload.get("detail")},
                    )
                    resp = (
                        http_st,
                        audit.sanitize(
                            {
                                "request_id": request_id,
                                "approval_id": approval_id,
                                "session_id": session_id,
                                "tool_id": canonical_tool_id,
                                "status": "REJECTED",
                                "http_status": http_st,
                                "decision": "DENY",
                                "error_code": err_code,
                                "reason": err_code,
                                "detail": err_payload.get("detail", err_code),
                            }
                        ),
                    )
                else:
                    unknown_body = audit.sanitize(
                        {
                            "request_id": request_id,
                            "approval_id": approval_id,
                            "session_id": session_id,
                            "tool_id": canonical_tool_id,
                            "policy_version": current_policy.policy_version,
                            "http_status": 504,
                            "decision": "DENY",
                            "error_code": "UNKNOWN_OUTCOME",
                            "reason": "UNKNOWN_OUTCOME",
                        }
                    )
                    conn.execute(
                        "UPDATE approvals SET execution_state='UNKNOWN_OUTCOME', reason='UNKNOWN_OUTCOME', decision_comment=?, decided_at=? WHERE approval_id=?;",
                        (sanitized_comment, done_now, approval_id),
                    )
                    conn.execute(
                        "UPDATE idempotency_records SET state='UNKNOWN_OUTCOME', http_status=504, response_json=? WHERE session_id=? AND idempotency_key=?;",
                        (json.dumps(unknown_body, ensure_ascii=False, separators=(",", ":")), session_id, idem_key),
                    )
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role=session_role,
                        tool_name=canonical_tool_id,
                        policy_version=current_policy.policy_version,
                        http_status=504,
                        decision="DENY",
                        reason="UNKNOWN_OUTCOME",
                        details={"approval_id": approval_id},
                    )
                    resp = (504, unknown_body)
            else:
                sanitized_result = audit.sanitize(mcp_result.structured_content)
                conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'EXECUTED',
                        execution_state = 'DONE',
                        reason = 'APPROVED_AND_EXECUTED',
                        execution_result_json = ?,
                        decision_comment = ?,
                        decided_at = ?
                    WHERE approval_id = ?;
                    """,
                    (
                        json.dumps(sanitized_result, ensure_ascii=False, separators=(",", ":")),
                        sanitized_comment,
                        done_now,
                        approval_id,
                    ),
                )
                update_idempotency_state(conn, session_id=session_id, idempotency_key=idem_key, state="COMMITTED")
                audit.log_event(
                    request_id=request_id,
                    session_id=session_id,
                    role=session_role,
                    tool_name=canonical_tool_id,
                    policy_version=current_policy.policy_version,
                    http_status=200,
                    decision="ALLOW",
                    reason="APPROVED_AND_EXECUTED",
                    details={"approval_id": approval_id, "tool_id": canonical_tool_id},
                )
                with self._exec_count_lock:
                    self.tool_exec_count[canonical_tool_id] = (
                        self.tool_exec_count.get(canonical_tool_id, 0) + 1
                    )
                resp = (
                    200,
                    audit.sanitize(
                        {
                            "request_id": request_id,
                            "approval_id": approval_id,
                            "session_id": session_id,
                            "status": "EXECUTED",
                            "tool_id": canonical_tool_id,
                            "result": sanitized_result,
                            "policy_version": current_policy.policy_version,
                            "http_status": 200,
                            "decision": "ALLOW",
                            "reason": "APPROVED_AND_EXECUTED",
                        }
                    ),
                )

        try_export_committed_events(self.config.db_path, self.config.audit_log_path)
        return resp

    @atomic_operation
    def _decide_local_approval_atomic(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        request_id: str,
    ) -> tuple[int, dict[str, Any]]:
        """Single-transaction path for built-in local tool approvals."""

        # Step 2: Load latest YAML policy; fail closed with structured 503 + audit on outage.
        try:
            current_policy = load_current_policy(self.config)
        except PolicyValidationError:
            fallback_audit = self._build_fallback_audit_logger()
            fallback_audit.log_event(
                request_id=request_id,
                session_id="host",
                role="host",
                tool_name="send_email",
                policy_version="unknown",
                http_status=503,
                decision="DENY",
                reason="INVALID_POLICY",
                details={"approval_id": approval_id},
            )
            return 503, fallback_audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "http_status": 503,
                    "decision": "DENY",
                    "error": "INVALID_POLICY",
                    "error_code": "INVALID_POLICY",
                    "reason": "INVALID_POLICY",
                    "message": "policy validation failed",
                    "detail": "policy validation failed",
                }
            )

        audit = self._build_audit_logger(current_policy)
        catalog = current_policy.tool_catalog()
        sanitized_comment = (
            str(audit.sanitize(payload.comment)) if payload.comment is not None else None
        )
        now = datetime.now(UTC).isoformat()

        outcome = ""
        session_id = "host"
        session_role = "host"
        current_status = ""
        canonical_tool_id = "local.send_email"
        audit_tool_name = "send_email"
        outbox_id: int | None = None
        execution_result: dict[str, Any] | None = None

        # Perform all SQLite reads/writes inside the transaction; emit JSONL audit strictly AFTER commit.
        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                """
                SELECT approval_id, session_id, idempotency_key, status, policy_version,
                       email_payload_json, tool_id, arguments_json, context_version
                FROM approvals
                WHERE approval_id = ?;
                """,
                (approval_id,),
            ).fetchone()

            if row is None:
                outcome = "NOT_FOUND"
            else:
                session_id = str(row["session_id"])
                idem_key = str(row["idempotency_key"])
                current_status = str(row["status"])
                raw_tool = str(row["tool_id"]) if row["tool_id"] is not None else "local.send_email"
                canonical_tool_id = resolve_canonical_tool_id(raw_tool, catalog) or raw_tool
                audit_tool_name = to_legacy_short_name(canonical_tool_id, catalog)
                approval_ctx_ver = (
                    int(row["context_version"]) if row["context_version"] is not None else None
                )
                session_row = conn.execute(
                    "SELECT role FROM sessions WHERE session_id = ?;",
                    (session_id,),
                ).fetchone()

                if current_status in ("EXECUTED", "REJECTED"):
                    session_role = (
                        str(session_row["role"]) if session_row is not None else "unknown"
                    )
                    outcome = "ALREADY_TERMINAL"
                elif session_row is None:
                    # AUD-11: fail closed instead of defaulting to highest-privilege ops_agent.
                    session_role = "unknown"
                    conn.execute(
                        """
                        UPDATE approvals
                        SET status = 'REJECTED',
                            reason = 'SESSION_NOT_FOUND',
                            decision_comment = ?,
                            decided_at = ?
                        WHERE approval_id = ?;
                        """,
                        (sanitized_comment, now, approval_id),
                    )
                    update_idempotency_state(
                        conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED"
                    )
                    outcome = "SESSION_NOT_FOUND"
                else:
                    session_role = str(session_row["role"])
                    if payload.decision == "reject":
                        conn.execute(
                            """
                            UPDATE approvals
                            SET status = 'REJECTED',
                                reason = 'HOST_REJECTED',
                                decision_comment = ?,
                                decided_at = ?
                            WHERE approval_id = ?;
                            """,
                            (sanitized_comment, now, approval_id),
                        )
                        update_idempotency_state(
                            conn, session_id=session_id, idempotency_key=idem_key, state="REJECTED"
                        )
                        outcome = "HOST_REJECTED"
                    else:
                        tool_spec = get_tool_spec(canonical_tool_id, catalog)
                        role_policy = current_policy.get_role_policy(session_role)
                        policy_ok = (
                            tool_spec is not None
                            and role_policy is not None
                            and current_policy.role_allows_tool(session_role, canonical_tool_id)
                            and (
                                not tool_spec.force_approval
                                or current_policy.role_requires_approval(session_role, canonical_tool_id)
                            )
                        )
                        if not policy_ok:
                            conn.execute(
                                """
                                UPDATE approvals
                                SET status = 'REJECTED',
                                    reason = ?,
                                    decision_comment = ?,
                                    decided_at = ?
                                WHERE approval_id = ?;
                                """,
                                (POLICY_REVOKED_REASON, sanitized_comment, now, approval_id),
                            )
                            update_idempotency_state(
                                conn,
                                session_id=session_id,
                                idempotency_key=idem_key,
                                state="REJECTED",
                            )
                            outcome = "POLICY_REVOKED"
                        else:
                            # Check context_version synchronously when bound or in required mode.
                            context_changed = False
                            if approval_ctx_ver is not None or self.config.context_mode == "required":
                                ctx = get_session_context_row(conn, session_id)
                                if ctx is None or (
                                    approval_ctx_ver is not None
                                    and ctx.context_version != approval_ctx_ver
                                ):
                                    context_changed = True
                            if context_changed:
                                conn.execute(
                                    """
                                    UPDATE approvals
                                    SET status = 'REJECTED',
                                        reason = ?,
                                        decision_comment = ?,
                                        decided_at = ?
                                    WHERE approval_id = ?;
                                    """,
                                    (CONTEXT_CHANGED_REASON, sanitized_comment, now, approval_id),
                                )
                                update_idempotency_state(
                                    conn,
                                    session_id=session_id,
                                    idempotency_key=idem_key,
                                    state="REJECTED",
                                )
                                outcome = "CONTEXT_CHANGED"
                            else:
                                raw_args_json = (
                                    str(row["arguments_json"])
                                    if row["arguments_json"] is not None
                                    else str(row["email_payload_json"])
                                )
                                raw_arguments = json.loads(raw_args_json)
                                execution_result, outbox_id = self._execute_approved_tool(
                                    conn,
                                    approval_id=approval_id,
                                    session_id=session_id,
                                    canonical_tool_id=canonical_tool_id,
                                    raw_arguments=raw_arguments,
                                    current_policy=current_policy,
                                    audit=audit,
                                    now=now,
                                )
                                sanitized_result = audit.sanitize(execution_result)
                                conn.execute(
                                    """
                                    UPDATE approvals
                                    SET status = 'EXECUTED',
                                        reason = 'APPROVED_AND_EXECUTED',
                                        execution_result_json = ?,
                                        decision_comment = ?,
                                        decided_at = ?
                                    WHERE approval_id = ?;
                                    """,
                                    (
                                        json.dumps(
                                            sanitized_result,
                                            ensure_ascii=False,
                                            separators=(",", ":"),
                                        ),
                                        sanitized_comment,
                                        now,
                                        approval_id,
                                    ),
                                )
                                update_idempotency_state(
                                    conn,
                                    session_id=session_id,
                                    idempotency_key=idem_key,
                                    state="COMMITTED",
                                )
                                outcome = "APPROVED_AND_EXECUTED"

        # Transaction committed cleanly: update in-memory exec count and emit JSONL audit.
        if outcome == "NOT_FOUND":
            audit.log_event(
                request_id=request_id,
                session_id="host",
                role="host",
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=404,
                decision="DENY",
                reason="APPROVAL_NOT_FOUND",
                details={"approval_id": approval_id},
            )
            return 404, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "http_status": 404,
                    "decision": "DENY",
                    "error_code": "APPROVAL_NOT_FOUND",
                    "reason": "APPROVAL_NOT_FOUND",
                    "detail": f"approval {approval_id!r} not found",
                }
            )

        if outcome == "ALREADY_TERMINAL":
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role=session_role,
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=409,
                decision="DENY",
                reason="APPROVAL_ALREADY_TERMINAL",
                details={
                    "approval_id": approval_id,
                    "status": current_status,
                    "tool_id": canonical_tool_id,
                },
            )
            return 409, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": current_status,
                    "http_status": 409,
                    "decision": "DENY",
                    "error_code": "APPROVAL_ALREADY_TERMINAL",
                    "reason": "APPROVAL_ALREADY_TERMINAL",
                    "detail": (
                        f"approval {approval_id!r} is already in terminal state "
                        f"{current_status}"
                    ),
                }
            )

        if outcome == "SESSION_NOT_FOUND":
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role=session_role,
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason="SESSION_NOT_FOUND",
                details={"approval_id": approval_id, "status": "REJECTED"},
            )
            return 403, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": "REJECTED",
                    "policy_version": current_policy.policy_version,
                    "http_status": 403,
                    "decision": "DENY",
                    "error_code": "SESSION_NOT_FOUND",
                    "reason": "SESSION_NOT_FOUND",
                    "detail": f"session {session_id!r} for approval {approval_id!r} not found",
                }
            )

        if outcome == "HOST_REJECTED":
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role=session_role,
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=200,
                decision="REJECT",
                reason="HOST_REJECTED",
                details={
                    "approval_id": approval_id,
                    "comment": sanitized_comment,
                    "tool_id": canonical_tool_id,
                },
            )
            return 200, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": "REJECTED",
                    "policy_version": current_policy.policy_version,
                    "http_status": 200,
                    "decision": "REJECT",
                    "reason": "HOST_REJECTED",
                }
            )

        if outcome == "POLICY_REVOKED":
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role=session_role,
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason=POLICY_REVOKED_REASON,
                details={
                    "approval_id": approval_id,
                    "status": "REJECTED",
                    "tool_id": canonical_tool_id,
                },
            )
            return 403, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": "REJECTED",
                    "policy_version": current_policy.policy_version,
                    "http_status": 403,
                    "decision": "DENY",
                    "error_code": POLICY_REVOKED_REASON,
                    "reason": POLICY_REVOKED_REASON,
                    "detail": (
                        f"policy {current_policy.policy_version} revoked {audit_tool_name} "
                        f"for role {session_role!r} before execution"
                    ),
                }
            )

        if outcome == "CONTEXT_CHANGED":
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role=session_role,
                tool_name=audit_tool_name,
                policy_version=current_policy.policy_version,
                http_status=409,
                decision="DENY",
                reason=CONTEXT_CHANGED_REASON,
                details={
                    "approval_id": approval_id,
                    "status": "REJECTED",
                    "tool_id": canonical_tool_id,
                },
            )
            return 409, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": "REJECTED",
                    "policy_version": current_policy.policy_version,
                    "http_status": 409,
                    "decision": "DENY",
                    "error_code": CONTEXT_CHANGED_REASON,
                    "reason": CONTEXT_CHANGED_REASON,
                    "detail": "session context changed before approval execution",
                }
            )

        assert execution_result is not None

        def count_committed_execution() -> None:
            with self._exec_count_lock:
                self.tool_exec_count[audit_tool_name] = (
                    self.tool_exec_count.get(audit_tool_name, 0) + 1
                )

        on_commit(count_committed_execution)

        details: dict[str, Any] = {
            "approval_id": approval_id,
            "tool_id": canonical_tool_id,
        }
        if outbox_id is not None:
            details["outbox_id"] = outbox_id
        if "ticket_id" in execution_result:
            details["ticket_id"] = execution_result["ticket_id"]

        audit.log_event(
            request_id=request_id,
            session_id=session_id,
            role=session_role,
            tool_name=audit_tool_name,
            policy_version=current_policy.policy_version,
            http_status=200,
            decision="ALLOW",
            reason="APPROVED_AND_EXECUTED",
            details=details,
        )
        body: dict[str, Any] = {
            "request_id": request_id,
            "approval_id": approval_id,
            "session_id": session_id,
            "status": "EXECUTED",
            "tool_id": canonical_tool_id,
            "result": execution_result,
            "policy_version": current_policy.policy_version,
            "http_status": 200,
            "decision": "ALLOW",
            "reason": "APPROVED_AND_EXECUTED",
        }
        if outbox_id is not None:
            body["outbox_id"] = outbox_id
        return 200, audit.sanitize(body)
