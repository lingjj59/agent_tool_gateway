"""Simulated `send_email` validation, pending approval creation, and `mock_outbox` writer."""

from __future__ import annotations

from datetime import UTC, datetime
import json
import re
import sqlite3
from typing import Any
from uuid import uuid4

from src.tools.tickets import InvalidToolArgumentsError

ALLOWED_SEND_EMAIL_ARGS: frozenset[str] = frozenset({"recipient", "subject", "body"})
_EMAIL_FORMAT_RE = re.compile(r"^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$")


def validate_send_email_arguments(arguments: dict[str, Any]) -> dict[str, str]:
    """Validate and normalize required `send_email` payload fields."""
    unknown = sorted(set(arguments) - ALLOWED_SEND_EMAIL_ARGS)
    if unknown:
        raise InvalidToolArgumentsError(
            f"send_email received unsupported argument(s): {', '.join(unknown)}"
        )

    recipient = arguments.get("recipient")
    subject = arguments.get("subject")
    body = arguments.get("body")

    if not isinstance(recipient, str) or not recipient.strip():
        raise InvalidToolArgumentsError("send_email requires a non-empty string 'recipient'")
    normalized_recipient = recipient.strip()
    if not _EMAIL_FORMAT_RE.match(normalized_recipient):
        raise InvalidToolArgumentsError(
            "send_email 'recipient' must be a valid email address (local@domain)"
        )
    if not isinstance(subject, str) or not subject.strip():
        raise InvalidToolArgumentsError("send_email requires a non-empty string 'subject'")
    if not isinstance(body, str) or not body.strip():
        raise InvalidToolArgumentsError("send_email requires a non-empty string 'body'")

    return {
        "recipient": normalized_recipient,
        "subject": subject,
        "body": body,
    }


def create_pending_email_approval(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    idempotency_key: str,
    policy_version: str,
    email_payload: dict[str, str],
    created_at: str | None = None,
    context_version: int | None = None,
    fallback_reason: str | None = None,
    taint_evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Insert a `PENDING_APPROVAL` record into `approvals` without writing `mock_outbox`."""
    approval_id = f"apr-{uuid4().hex[:12]}"
    ts = created_at or datetime.now(UTC).isoformat()
    payload_json = json.dumps(email_payload, ensure_ascii=False, separators=(",", ":"))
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
        ) VALUES (?, ?, ?, 'PENDING_APPROVAL', ?, 'PENDING_APPROVAL', ?, 'local.send_email', ?, ?, ?, ?, ?);
        """,
        (
            approval_id,
            session_id,
            idempotency_key,
            policy_version,
            payload_json,
            payload_json,
            context_version,
            fallback_reason,
            taint_json,
            ts,
        ),
    )
    receipt: dict[str, Any] = {
        "approval_id": approval_id,
        "status": "PENDING_APPROVAL",
        "recipient": email_payload["recipient"],
        "subject": email_payload["subject"],
    }
    if context_version is not None:
        receipt["context_version"] = context_version
    if fallback_reason is not None:
        receipt["fallback_reason"] = fallback_reason
    return receipt


def insert_mock_outbox(
    conn: sqlite3.Connection,
    *,
    approval_id: str,
    session_id: str,
    email_payload: dict[str, str],
    policy_version: str,
    sent_at: str | None = None,
) -> int:
    """Persist an approved email into SQLite `mock_outbox` inside the caller's transaction."""
    ts = sent_at or datetime.now(UTC).isoformat()
    cursor = conn.execute(
        """
        INSERT INTO mock_outbox (
            approval_id, session_id, recipient, subject, body, policy_version, sent_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?);
        """,
        (
            approval_id,
            session_id,
            email_payload["recipient"],
            email_payload["subject"],
            email_payload["body"],
            policy_version,
            ts,
        ),
    )
    return int(cursor.lastrowid)
