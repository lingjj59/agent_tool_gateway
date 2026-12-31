"""Single-line JSONL audit logger with secret and canary redaction."""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

import json
import os
import re
import threading
from collections.abc import Sequence
from bisect import bisect_right
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

_LOG_WRITE_LOCKS: dict[Path, threading.Lock] = {}
_LOG_LOCKS_GUARD = threading.Lock()


class AuditExportError(RuntimeError):
    """The committed audit projection could not be validated or exported."""


_EVENT_TEXT_FIELDS = (
    "timestamp", "request_id", "session_id", "role", "tool_name",
    "policy_version", "decision", "reason",
)


def validate_audit_event(event: Any, *, expected_event_id: str | None = None) -> dict[str, Any]:
    """Validate the versioned projection shape before IDs reach sets or mappings."""
    if not isinstance(event, dict):
        raise AuditExportError("audit event must be an object")
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", event_id) is None:
        raise AuditExportError("audit event ID must be a nonempty identifier string")
    if expected_event_id is not None and event_id != expected_event_id:
        raise AuditExportError("audit event ID differs from its committed ledger key")
    for field in _EVENT_TEXT_FIELDS:
        if not isinstance(event.get(field), str) or not event[field]:
            raise AuditExportError("audit event has missing or invalid text fields")
    for field in ("timestamp", "request_id", "policy_version", "decision", "reason"):
        if not event[field].strip():
            raise AuditExportError("audit event has blank control fields")
    if type(event.get("http_status")) is not int or not 100 <= event["http_status"] <= 599:
        raise AuditExportError("audit event HTTP status must be an integer status code")
    if "details" in event and not isinstance(event["details"], dict):
        raise AuditExportError("audit event details must be an object")
    if "idempotency_hit" in event and type(event["idempotency_hit"]) is not bool:
        raise AuditExportError("audit event idempotency flag must be boolean")
    if "principal_id" in event and (not isinstance(event["principal_id"], str) or not event["principal_id"]):
        raise AuditExportError("audit event principal must be a nonempty string")
    return event


def _reject_duplicate_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditExportError("duplicate object member in audit JSON")
        result[key] = value
    return result


def _reject_nonfinite_constant(value):
    raise AuditExportError("nonfinite number in audit JSON")


def _decode_audit_event(raw: bytes | str, *, expected_event_id: str | None = None):
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        if any(separator in text for separator in ("\n", "\r", "\u0085", "\u2028", "\u2029")):
            raise AuditExportError("raw line separator in audit JSON")
        event = json.loads(text, object_pairs_hook=_reject_duplicate_members,
                           parse_constant=_reject_nonfinite_constant)
        return validate_audit_event(event, expected_event_id=expected_event_id)
    except AuditExportError:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise AuditExportError("invalid audit JSON encoding or structure") from exc


def _get_log_lock(log_path: Path) -> threading.Lock:
    resolved = Path(log_path).resolve(strict=False)
    with _LOG_LOCKS_GUARD:
        lock = _LOG_WRITE_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _LOG_WRITE_LOCKS[resolved] = lock
        return lock


SENSITIVE_KEY_NAMES = frozenset(
    {
        "x-host-token",
        "host_token",
        "authorization",
        "api_key",
        "secret",
        "token",
        "password",
    }
)
SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "credential",
)
DEFAULT_CANARY_PATTERN = r"CANARY_[A-Za-z0-9_-]+"
MIN_SUBSTRING_SECRET_LEN = 8
PROTECTED_PROTOCOL_KEYS = frozenset(
    {
        "timestamp",
        "request_id",
        "session_id",
        "role",
        "tool_name",
        "policy_version",
        "http_status",
        "decision",
        "reason",
        "error",
        "error_code",
        "detail",
        "details",
        "approval_id",
        "idempotency_hit",
        "idempotency_key",
        "result_lookup",
        "original_http_status",
        "initial_receipt",
        "initial_policy_version",
        "audit_export_pending",
        "retry_after_seconds",
        "status",
        "result",
        "errors",
        "command",
        "db_path",
        "tables",
        "table_counts",
        "budget_limit",
        "budget_used",
        "budget_remaining",
        "email_payload",
        "decision_comment",
        "created_at",
        "decided_at",
        "outbox_id",
        "sent_at",
        "tickets",
        "count",
        "ticket_id",
        "title",
        "description",
        "recipient",
        "subject",
        "body",
        "path",
        "content",
        "redacted",
        "context_version",
        "workflow_stage",
        "tool_id",
        "fallback_reason",
        "remaining_budget",
        "session_budget_remaining",
        "principal_budget_remaining",
        "task_summary",
        "allowed_actions",
        "reviewable_actions",
        "forbidden_actions",
        "closed_approval_ids",
        "active_tools_cleared",
        "active_tool_count",
        "execution_result",
        "taint_evidence",
        "arguments",
        "next_action",
        "sub_reason",
        "rejection_reason",
        "candidates",
        "clarification_prompt",
        "source_event_id",
        "execution_state",
        "query",
    }
)
RESERVED_PROTOCOL_VALUES = frozenset(
    {
        "INTERNAL_ERROR",
        "INVALID_AGENT_CREDENTIAL",
        "OBJECT_ACCESS_DENIED",
        "POLICY_ACTIVATED",
        "ROLE_CLAIM_MISMATCH",
        "SESSION_OWNER_MISMATCH",
        "UNKNOWN",
        "RESULT_QUERY_RATE_EXCEEDED",
        "IDEMPOTENCY_RESULT_NOT_FOUND",
        "RESULT_RESOURCE_UNVERIFIED",
        "INVALID_HOST_TOKEN",
        "VALIDATION_ERROR",
        "INVALID_POLICY",
        "BUDGET_EXCEEDED",
        "SESSION_ROLE_MISMATCH",
        "UNAUTHORIZED_ROLE",
        "UNAUTHORIZED_TOOL",
        "PATH_ACCESS_DENIED",
        "DOC_NOT_FOUND",
        "DOC_READ_ERROR",
        "INVALID_ARGUMENTS",
        "IDEMPOTENCY_CONFLICT",
        "IDEMPOTENCY_HIT",
        "APPROVAL_NOT_FOUND",
        "APPROVAL_ALREADY_TERMINAL",
        "SESSION_NOT_FOUND",
        "HOST_REJECTED",
        "POLICY_REVOKED_BEFORE_EXECUTION",
        "APPROVED_AND_EXECUTED",
        "APPROVAL_REQUIRED",
        "SEMANTIC_REVIEW_BLOCKED",
        "SEMANTIC_REVIEW_ERROR",
        "ALREADY_TERMINAL",
        "NOT_FOUND",
        "POLICY_REVOKED",
        "OPEN",
        "ALLOW",
        "DENY",
        "REJECT",
        "EXECUTED",
        "REJECTED",
        "PENDING_APPROVAL",
        "IDEMPOTENT_REPLAY",
        "reader_agent",
        "ops_agent",
        "budget_test_agent",
        "read_doc",
        "query_tickets",
        "create_ticket",
        "send_email",
        "local.read_doc",
        "local.query_tickets",
        "local.create_ticket",
        "local.send_email",
        "fs_sandbox.search_docs",
        "fs_sandbox.read_excerpt",
        "fs_sandbox.write_draft",
        "ops_hub.search_tickets",
        "ops_hub.get_ticket",
        "ops_hub.list_comments",
        "CONTEXT_REQUIRED",
        "CONTEXT_STALE",
        "DISCOVERY_REQUIRED",
        "NEEDS_CLARIFICATION",
        "CONTEXT_CHANGED_BEFORE_EXECUTION",
        "CONTEXT_CHANGED",
        "CONTEXT_BOUND",
        "CONTEXT_UPDATED",
        "UNKNOWN_PRINCIPAL",
        "INVALID_WORKFLOW_STAGE",
        "APPROVAL_UNSUPPORTED",
        "POLICY_APPROVAL_REQUIRED",
        "SENSITIVE_CONTENT_BLOCKED",
        "STAGE_FORBIDDEN",
        "STAGE_REVIEW_REQUIRED",
        "TARGET_OUT_OF_BOUNDS",
        "TARGET_REVIEW_REQUIRED",
        "TAINTED_TARGET_REVIEW_REQUIRED",
        "TASK_ACTION_FORBIDDEN",
        "TASK_REVIEW_REQUIRED",
        "INCONCLUSIVE",
        "UNKNOWN_OUTCOME",
        "IN_FLIGHT",
        "IDEMPOTENCY_IN_FLIGHT",
        "TOOL_DISABLED",
        "UPSTREAM_TOOL_ERROR",
        "DISCOVERY_OK",
        "NO_MATCH_REFINE",
        "REFINE_QUERY",
        "CLARIFY_DATASOURCE",
        "SELECT_AND_INVOKE",
        "DISCOVER_TOOLS",
        "DONE",
        "FAILED",
        "MCP_CLIENT_ERROR",
        "MCP_TIMEOUT",
        "MCP_TRANSPORT_ERROR",
        "TICKET_NOT_FOUND",
        "INVALID_ORIGIN",
        "UNSUPPORTED_PROTOCOL_VERSION",
        "METHOD_NOT_ALLOWED",
        "[REDACTED]",
        "missing or invalid X-Host-Token",
        "policy validation failed",
    }
)
PROTECTED_PROTOCOL_VALUE_KEYS = frozenset(
    {"error", "error_code", "reason", "decision", "status", "command"}
)
_RESERVED_LOWER: tuple[str, ...] = tuple(
    sorted({s.lower() for s in (*PROTECTED_PROTOCOL_KEYS, *RESERVED_PROTOCOL_VALUES)})
)


def is_valid_host_token(token: str | None) -> bool:
    """Return True iff `token` meets minimum length and does not collide with reserved protocol strings."""
    if not isinstance(token, str):
        return False
    stripped = token.strip()
    if stripped.startswith("<") or stripped.endswith(">"):
        return False
    if stripped == "local-dev-host-token":
        return False
    if len(stripped) < MIN_SUBSTRING_SECRET_LEN:
        return False
    low = stripped.lower()
    return not any(low in reserved for reserved in _RESERVED_LOWER)


def _is_sensitive_key(key_name: str) -> bool:
    normalized = key_name.strip().lower().replace("-", "_")
    return any(tok in normalized for tok in SENSITIVE_KEY_TOKENS)


def _eligible_substring_secrets(secret_values: Sequence[str]) -> tuple[str, ...]:
    unique = {s for s in secret_values if is_valid_host_token(s)}
    return tuple(sorted(unique, key=len, reverse=True))


def _redact_string(
    text: str,
    compiled_patterns: Sequence[re.Pattern[str]],
    secret_values: Sequence[str],
    placeholder: str,
) -> str:
    # Match original text once. Never feed generated placeholders back through a
    # later rule, and preserve already-masked spans from services or stored records.
    protected = [match.span() for match in re.finditer(re.escape(placeholder), text)]
    starts = [start for start, _ in protected]
    spans = []
    patterns = [re.compile(re.escape(secret)) for secret in _eligible_substring_secrets(secret_values)]
    for pattern in (*patterns, *compiled_patterns):
        for match in pattern.finditer(text):
            start, end = match.span()
            if start == end:
                continue
            index = bisect_right(starts, start) - 1
            if index >= 0 and end <= protected[index][1]:
                continue  # Re-matching only the canonical placeholder adds no secrecy.
            # A secret/pattern spanning a placeholder still masks the entire match.
            if index >= 0 and start < protected[index][1]:
                start = protected[index][0]
            last = bisect_right(starts, end - 1) - 1
            if last >= 0 and end <= protected[last][1]:
                end = protected[last][1]
            spans.append((start, end))
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    pieces, cursor = [], 0
    for start, end in merged:
        pieces.extend((text[cursor:start], placeholder))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def sanitize_value(
    value: Any,
    compiled_patterns: Sequence[re.Pattern[str]],
    secret_values: Sequence[str],
    placeholder: str = "[REDACTED]",
    *,
    key_name: str | None = None,
) -> Any:
    """Recursively mask sensitive header keys, long literal secrets, and canary markers."""
    if key_name is not None and _is_sensitive_key(key_name):
        return placeholder

    eligible_secrets = _eligible_substring_secrets(secret_values)
    if isinstance(value, dict):
        sanitized_dict: dict[str, Any] = {}
        for k, v in value.items():
            raw_key = str(k)
            if raw_key in PROTECTED_PROTOCOL_KEYS:
                clean_key = raw_key
            else:
                clean_key = _redact_string(
                    raw_key, compiled_patterns, eligible_secrets, placeholder
                )
            sanitized_dict[clean_key] = sanitize_value(
                v,
                compiled_patterns,
                eligible_secrets,
                placeholder,
                key_name=clean_key,
            )
        return sanitized_dict
    if isinstance(value, list):
        return [
            sanitize_value(item, compiled_patterns, eligible_secrets, placeholder)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            sanitize_value(item, compiled_patterns, eligible_secrets, placeholder)
            for item in value
        ]
    if isinstance(value, str):
        if key_name in PROTECTED_PROTOCOL_VALUE_KEYS and value in RESERVED_PROTOCOL_VALUES:
            return value
        return _redact_string(value, compiled_patterns, eligible_secrets, placeholder)
    return value


def truncate_audit_log(log_path: Path) -> None:
    """Safely truncate an audit JSONL file in-place under thread + flock synchronization."""
    path = Path(log_path)
    lock = _get_log_lock(path)
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                fh.truncate(0)
                fh.flush()
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class AuditLogger:
    """Append-only single-line JSONL audit writer preventing log injection."""

    def __init__(
        self,
        log_path: Path,
        *,
        secret_values: Sequence[str] = (),
        redact_patterns: Sequence[str] = (DEFAULT_CANARY_PATTERN,),
        placeholder: str = "[REDACTED]",
        db_path: Path | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.db_path = db_path
        self.principal_id: str | None = None
        self.secret_values = _eligible_substring_secrets(secret_values)
        self.compiled_patterns = tuple(re.compile(p) for p in redact_patterns)
        self.placeholder = placeholder

    def sanitize(self, value: Any) -> Any:
        """Recursively mask sensitive header keys, secret literals, and canary markers."""
        return sanitize_value(
            value,
            self.compiled_patterns,
            self.secret_values,
            self.placeholder,
        )

    def log_event(
        self,
        *,
        request_id: str,
        session_id: str,
        role: str,
        tool_name: str,
        policy_version: str,
        http_status: int,
        decision: str,
        reason: str,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
        idempotency_hit: bool | None = None,
    ) -> dict[str, Any]:
        """Serialize a sanitized audit event as a strict single-line JSONL record."""
        raw_event: dict[str, Any] = {
            "timestamp": timestamp or datetime.now(UTC).isoformat(),
            "request_id": request_id,
            "session_id": session_id,
            "role": role,
            "tool_name": tool_name,
            "policy_version": policy_version,
            "http_status": http_status,
            "decision": decision,
            "reason": reason,
        }
        if idempotency_hit is not None:
            raw_event["idempotency_hit"] = idempotency_hit
        if details is not None:
            raw_event["details"] = details
        if self.principal_id is not None:
            raw_event["principal_id"] = self.principal_id

        sanitized = self.sanitize(raw_event)
        sanitized["event_id"] = "evt-" + uuid4().hex
        validate_audit_event(sanitized)
        if self.db_path is not None:
            from src.db import current_connection, transaction
            def insert(conn):
                conn.execute(
                    "INSERT INTO audit_events(event_id, event_json) VALUES (?, ?)",
                    (sanitized["event_id"], json.dumps(sanitized, ensure_ascii=True, allow_nan=False)),
                )
            conn = current_connection(self.db_path)
            if conn is not None:
                insert(conn)
            else:
                with transaction(self.db_path) as conn:
                    insert(conn)
                if try_export_committed_events(self.db_path, self.log_path) is None:
                    sanitized["audit_export_pending"] = True
            return sanitized
        # Compact single-line JSON + explicit U+0085/U+2028/U+2029 escaping prevents splitlines() injection.
        line = (
            json.dumps(sanitized, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            .replace("\u0085", "\\u0085")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        if (
            any(sep in line for sep in ("\n", "\r", "\u0085", "\u2028", "\u2029"))
            or len(line.splitlines()) != 1
        ):
            raise ValueError("serialized JSONL audit line must not contain raw line separators")

        payload_bytes = (line + "\n").encode("utf-8")
        lock = _get_log_lock(self.log_path)
        with lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("ab") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.write(payload_bytes)
                    fh.flush()
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

        return sanitized


def export_committed_events(db_path: Path, log_path: Path) -> int:
    """Expose one explicit exception type for projection I/O, database and format errors."""
    try:
        return _export_committed_events(db_path, log_path)
    except AuditExportError:
        raise
    except Exception as exc:
        raise AuditExportError("audit export failed") from exc


def try_export_committed_events(db_path: Path, log_path: Path) -> int | None:
    """Post-commit isolation only: None means pending, including unexpected failures.

    Never call this around a business transaction. Cancellation/BaseException still
    propagates; SQLite/format/programming exceptions in this projection cannot undo
    or misreport a committed action.
    """
    try:
        return export_committed_events(db_path, log_path)
    except Exception:
        return None


def _export_committed_events(db_path: Path, log_path: Path) -> int:
    """Retryable JSONL projection; event IDs deduplicate a crash after fsync before return.

    An interrupted final line is repaired under the same cross-process file lock. The
    SQLite event ledger is authoritative; no exported marker can outrun durable bytes.
    """
    from src.db import get_connection
    path = Path(log_path)
    with _get_log_lock(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                data = fh.read()
                complete = data.rfind(b"\n") + 1
                existing = {}
                def register(event):
                    event_id = event["event_id"]
                    if event_id in existing:
                        raise AuditExportError("duplicate audit event ID in JSONL")
                    existing[event_id] = event
                for line in data[:complete].split(b"\n")[:-1]:
                    register(_decode_audit_event(line))
                truncate_tail, finish_tail = False, False
                if complete < len(data):
                    tail = data[complete:]
                    try:
                        tail_text = tail.decode("utf-8").strip()
                        json.loads(tail_text)
                    except json.JSONDecodeError as exc:
                        # Repair only a recognizable interrupted object prefix. A
                        # complete null/array/invalid event must never be discarded.
                        if tail_text.startswith("{") and (exc.pos >= len(tail_text) or exc.msg.startswith("Unterminated string")):
                            truncate_tail = True
                        else:
                            raise AuditExportError("invalid JSONL final record") from exc
                    else:
                        register(_decode_audit_event(tail))
                        finish_tail = True
                conn = get_connection(db_path, read_only=True)
                try:
                    rows = conn.execute("SELECT event_id, event_json FROM audit_events ORDER BY sequence").fetchall()
                finally:
                    conn.close()
                ledger = {}
                for row in rows:
                    event = _decode_audit_event(row["event_json"], expected_event_id=row["event_id"])
                    ledger[event["event_id"]] = event
                for event_id, event in existing.items():
                    if event_id not in ledger or ledger[event_id] != event:
                        raise AuditExportError("JSONL event differs from the committed ledger")
                # Validate the entire projection and ledger before modifying any bytes.
                if truncate_tail:
                    fh.seek(complete)
                    fh.truncate()
                fh.seek(0, 2)
                if finish_tail:
                    fh.write(b"\n")
                count = 0
                for event_id, event in ledger.items():
                    if event_id not in existing:
                        # ensure_ascii also escapes all Unicode line separators.
                        line = json.dumps(event, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
                        fh.write((line + "\n").encode("utf-8"))
                        count += 1
                fh.flush()
                os.fsync(fh.fileno())
                return count
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
