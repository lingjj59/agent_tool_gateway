"""Host-isolated approval service with synchronous latest-policy recheck."""

from __future__ import annotations

from datetime import UTC, datetime
import hmac
import json
import threading
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger
from src.config import GatewayConfig
from src.db import get_connection, transaction
from src.policy import GatewayPolicy, PolicyValidationError, load_policy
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
        secrets = tuple(s for s in (self.config.host_token, *extra_secrets) if s)
        return AuditLogger(
            self.config.audit_log_path,
            secret_values=secrets,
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

    def get_approval(self, approval_id: str) -> tuple[int, dict[str, Any]]:
        """Read-only lookup of approval status and outbox linkage."""
        conn = get_connection(self.config.db_path)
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
                audit = self._build_read_only_audit_logger()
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
        return 200, payload

    def decide_approval(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        host_token: str | None,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticate `X-Host-Token`, enforce terminal lock, and recheck latest YAML policy."""
        request_id = f"req-{uuid4().hex[:12]}"
        current_policy = load_policy(self.config.policy_path)
        expected_token = self.config.host_token
        token_valid = (
            host_token is not None
            and len(expected_token) > 0
            and hmac.compare_digest(host_token, expected_token)
        )

        if not token_valid:
            extra_secrets = (host_token,) if host_token else ()
            audit = self._build_audit_logger(current_policy, extra_secrets=extra_secrets)
            audit.log_event(
                request_id=request_id,
                session_id="host",
                role="host",
                tool_name="send_email",
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason="INVALID_HOST_TOKEN",
                details={"approval_id": approval_id},
            )
            return 403, audit.sanitize(
                {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "http_status": 403,
                    "decision": "DENY",
                    "error_code": "INVALID_HOST_TOKEN",
                    "reason": "INVALID_HOST_TOKEN",
                    "detail": "missing or invalid X-Host-Token",
                }
            )

        audit = self._build_audit_logger(current_policy)
        now = datetime.now(UTC).isoformat()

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

            session_id = str(row["session_id"])
            current_status = str(row["status"])
            session_row = conn.execute(
                "SELECT role FROM sessions WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
            session_role = str(session_row["role"]) if session_row is not None else "ops_agent"

            if current_status in ("EXECUTED", "REJECTED"):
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
                    (payload.comment, now, approval_id),
                )
                audit.log_event(
                    request_id=request_id,
                    session_id=session_id,
                    role=session_role,
                    tool_name="send_email",
                    policy_version=current_policy.policy_version,
                    http_status=200,
                    decision="REJECT",
                    reason="HOST_REJECTED",
                    details={"approval_id": approval_id, "comment": payload.comment},
                )
                return 200, {
                    "request_id": request_id,
                    "approval_id": approval_id,
                    "session_id": session_id,
                    "status": "REJECTED",
                    "policy_version": current_policy.policy_version,
                    "http_status": 200,
                    "decision": "REJECT",
                    "reason": "HOST_REJECTED",
                }

            # Synchronous latest-YAML policy recheck before execution (no intermediate state).
            role_policy = current_policy.roles.get(session_role)  # type: ignore[arg-type]
            if role_policy is None or "send_email" not in role_policy.allowed_tools:
                conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'REJECTED',
                        reason = ?,
                        decision_comment = ?,
                        decided_at = ?
                    WHERE approval_id = ?;
                    """,
                    (POLICY_REVOKED_REASON, payload.comment, now, approval_id),
                )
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

            email_payload = json.loads(str(row["email_payload_json"]))
            conn.execute(
                """
                UPDATE approvals
                SET status = 'EXECUTED',
                    reason = 'APPROVED_AND_EXECUTED',
                    decision_comment = ?,
                    decided_at = ?
                WHERE approval_id = ?;
                """,
                (payload.comment, now, approval_id),
            )
            outbox_id = insert_mock_outbox(
                conn,
                approval_id=approval_id,
                session_id=session_id,
                email_payload=email_payload,
                policy_version=current_policy.policy_version,
                sent_at=now,
            )

        with self._exec_count_lock:
            self.tool_exec_count["send_email"] = self.tool_exec_count.get("send_email", 0) + 1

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
        return 200, {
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
