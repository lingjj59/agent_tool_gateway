"""Host-isolated approval service with synchronous latest-policy recheck."""

from __future__ import annotations

from datetime import UTC, datetime
import hmac
import json
import threading
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger, is_valid_host_token
from src.config import GatewayConfig
from src.db import atomic_operation, get_connection, on_commit, transaction
from src.policy import GatewayPolicy, PolicyValidationError, load_current_policy
from src.tools.email import insert_mock_outbox

POLICY_REVOKED_REASON = "POLICY_REVOKED_BEFORE_EXECUTION"


class ApprovalDecisionRequest(BaseModel):
    """Request payload schema for `POST /v1/approvals/{approval_id}/decision`."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    comment: str | None = None


class ApprovalService:
    """Handles isolated host decisions (`X-Host-Token`) and read-only approval lookups."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        tool_exec_count: dict[str, int],
        exec_count_lock: threading.Lock,
    ) -> None:
        self.config = config
        self.tool_exec_count = tool_exec_count
        self._exec_count_lock = exec_count_lock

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
        # Never feed untrusted caller-supplied X-Host-Token into global substring redaction
        # (prevents an unauthenticated caller sending e.g. X-Host-Token: INVALID_HOST_TOKEN
        # or short strings from corrupting structured audit/response fields).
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
        """Read-only lookup of approval status and outbox linkage."""
        audit = self._build_read_only_audit_logger()
        conn = get_connection(self.config.db_path, read_only=True)
        try:
            row = conn.execute(
                """
                SELECT approval_id, session_id, idempotency_key, status, policy_version,
                       reason, email_payload_json, decision_comment, created_at, decided_at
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
        if outbox_row is not None:
            payload["outbox_id"] = int(outbox_row["outbox_id"])
            payload["sent_at"] = str(outbox_row["sent_at"])
        return 200, audit.sanitize(payload)

    @atomic_operation
    def decide_approval(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        host_token: str | None,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticate `X-Host-Token`, enforce terminal lock, and recheck latest YAML policy."""
        request_id = f"req-{uuid4().hex[:12]}"

        # Step 1: Authenticate X-Host-Token strictly BEFORE loading/validating YAML policy.
        auth_failure = self.authenticate_host_token(
            approval_id=approval_id,
            host_token=host_token,
            request_id=request_id,
        )
        if auth_failure is not None:
            return auth_failure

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
        sanitized_comment = (
            str(audit.sanitize(payload.comment)) if payload.comment is not None else None
        )
        now = datetime.now(UTC).isoformat()

        outcome = ""
        session_id = "host"
        session_role = "host"
        current_status = ""
        outbox_id: int | None = None

        # Perform all SQLite reads/writes inside the transaction; emit JSONL audit strictly AFTER commit.
        with transaction(self.config.db_path) as conn:
            row = conn.execute(
                """
                SELECT approval_id, session_id, status, policy_version, email_payload_json
                FROM approvals
                WHERE approval_id = ?;
                """,
                (approval_id,),
            ).fetchone()

            if row is None:
                outcome = "NOT_FOUND"
            else:
                session_id = str(row["session_id"])
                current_status = str(row["status"])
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
                        outcome = "HOST_REJECTED"
                    else:
                        # Synchronous latest-YAML policy recheck before execution (no intermediate state).
                        role_policy = current_policy.roles.get(session_role)  # type: ignore[arg-type]
                        if (
                            role_policy is None
                            or "send_email" not in role_policy.allowed_tools
                            or "send_email" not in role_policy.approval_required_tools
                        ):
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
                            outcome = "POLICY_REVOKED"
                        else:
                            email_payload = audit.sanitize(
                                json.loads(str(row["email_payload_json"]))
                            )
                            conn.execute(
                                """
                                UPDATE approvals
                                SET status = 'EXECUTED',
                                    reason = 'APPROVED_AND_EXECUTED',
                                    decision_comment = ?,
                                    decided_at = ?
                                WHERE approval_id = ?;
                                """,
                                (sanitized_comment, now, approval_id),
                            )
                            outbox_id = insert_mock_outbox(
                                conn,
                                approval_id=approval_id,
                                session_id=session_id,
                                email_payload=email_payload,
                                policy_version=current_policy.policy_version,
                                sent_at=now,
                            )
                            outcome = "APPROVED_AND_EXECUTED"

        # Transaction committed cleanly: now update in-memory exec count and emit JSONL audit.
        if outcome == "NOT_FOUND":
            audit.log_event(
                request_id=request_id,
                session_id="host",
                role="host",
                tool_name="send_email",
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
                tool_name="send_email",
                policy_version=current_policy.policy_version,
                http_status=409,
                decision="DENY",
                reason="APPROVAL_ALREADY_TERMINAL",
                details={"approval_id": approval_id, "status": current_status},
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
                tool_name="send_email",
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
                tool_name="send_email",
                policy_version=current_policy.policy_version,
                http_status=200,
                decision="REJECT",
                reason="HOST_REJECTED",
                details={"approval_id": approval_id, "comment": sanitized_comment},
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
                tool_name="send_email",
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason=POLICY_REVOKED_REASON,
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
                    "error_code": POLICY_REVOKED_REASON,
                    "reason": POLICY_REVOKED_REASON,
                    "detail": (
                        f"policy {current_policy.policy_version} revoked send_email "
                        f"for role {session_role!r} before execution"
                    ),
                }
            )

        assert outbox_id is not None
        def count_committed_execution():
            with self._exec_count_lock:
                self.tool_exec_count["send_email"] = self.tool_exec_count.get("send_email", 0) + 1
        on_commit(count_committed_execution)

        audit.log_event(
            request_id=request_id,
            session_id=session_id,
            role=session_role,
            tool_name="send_email",
            policy_version=current_policy.policy_version,
            http_status=200,
            decision="ALLOW",
            reason="APPROVED_AND_EXECUTED",
            details={"approval_id": approval_id, "outbox_id": outbox_id},
        )
        return 200, audit.sanitize(
            {
                "request_id": request_id,
                "approval_id": approval_id,
                "session_id": session_id,
                "status": "EXECUTED",
                "outbox_id": outbox_id,
                "policy_version": current_policy.policy_version,
                "http_status": 200,
                "decision": "ALLOW",
                "reason": "APPROVED_AND_EXECUTED",
            }
        )
