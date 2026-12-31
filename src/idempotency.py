"""Canonical parameter hashing and SQLite `idempotency_records` persistence helpers."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any


class IdempotencyConflictError(ValueError):
    """Raised when an existing `idempotency_key` is reused with different tool or arguments."""

    def __init__(self, session_id: str, idempotency_key: str) -> None:
        super().__init__(
            f"idempotency_key {idempotency_key!r} in session {session_id!r} "
            "conflicts with previously recorded parameters"
        )
        self.error_code = "IDEMPOTENCY_CONFLICT"
        self.reason = str(self)


def compute_params_hash(tool_name: str, arguments: dict[str, Any]) -> str:
    """Compute a key-order-insensitive SHA-256 hash over `(tool_name, arguments)`."""
    canonical = json.dumps(
        {"tool_name": tool_name, "arguments": arguments},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_idempotency_record(
    conn: sqlite3.Connection,
    session_id: str,
    idempotency_key: str,
) -> sqlite3.Row | None:
    """Fetch an existing idempotency record scoped to `(session_id, idempotency_key)`."""
    return conn.execute(
        """
        SELECT id, session_id, idempotency_key, tool_name, params_hash,
               http_status, response_json, created_at, authorization_json, state
        FROM idempotency_records
        WHERE session_id = ? AND idempotency_key = ?;
        """,
        (session_id, idempotency_key),
    ).fetchone()


def save_idempotency_record(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    idempotency_key: str,
    tool_name: str,
    params_hash: str,
    http_status: int,
    response_payload: dict[str, Any],
    created_at: str | None = None,
    authorization_context: dict[str, str] | None = None,
    state: str = "COMMITTED",
) -> None:
    """Persist first successful execution/pending snapshot inside caller's SQLite transaction."""
    conn.execute(
        """
        INSERT INTO idempotency_records (
            session_id, idempotency_key, tool_name, params_hash,
            http_status, response_json, created_at, authorization_json, state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            session_id,
            idempotency_key,
            tool_name,
            params_hash,
            http_status,
            json.dumps(response_payload, ensure_ascii=False, separators=(",", ":")),
            created_at or datetime.now(UTC).isoformat(),
            json.dumps(authorization_context) if authorization_context is not None else None,
            state,
        ),
    )


def update_idempotency_state(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    idempotency_key: str,
    state: str,
) -> None:
    """Transition an existing idempotency record's lifecycle state inside a transaction."""
    conn.execute(
        """
        UPDATE idempotency_records
        SET state = ?
        WHERE session_id = ? AND idempotency_key = ?;
        """,
        (state, session_id, idempotency_key),
    )


def build_replay_response(stored_json: str, *, request_id: str) -> dict[str, Any]:
    """Construct an HTTP 200 idempotent replay payload from the stored first response."""
    stored = json.loads(stored_json)
    replay = dict(stored)
    replay["request_id"] = request_id
    # GW-IDEM-01: same-param replay always returns HTTP 200 (including 202 pending approvals).
    replay["http_status"] = 200
    replay["idempotency_hit"] = True
    return replay
