"""Single-line JSONL audit logger with secret and canary redaction."""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

import json
import re
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_LOG_WRITE_LOCKS: dict[Path, threading.Lock] = {}
_LOG_LOCKS_GUARD = threading.Lock()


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


def _is_sensitive_key(key_name: str) -> bool:
    normalized = key_name.strip().lower().replace("-", "_")
    return any(tok in normalized for tok in SENSITIVE_KEY_TOKENS)


def _redact_string(
    text: str,
    compiled_patterns: Sequence[re.Pattern[str]],
    secret_values: Sequence[str],
    placeholder: str,
) -> str:
    masked = text
    for secret in secret_values:
        if secret:
            masked = masked.replace(secret, placeholder)
    for pattern in compiled_patterns:
        masked = pattern.sub(placeholder, masked)
    return masked


def sanitize_value(
    value: Any,
    compiled_patterns: Sequence[re.Pattern[str]],
    secret_values: Sequence[str],
    placeholder: str = "[REDACTED]",
    *,
    key_name: str | None = None,
) -> Any:
    """Recursively mask sensitive header keys, literal secrets, and canary markers."""
    if key_name is not None and _is_sensitive_key(key_name):
        return placeholder

    if isinstance(value, dict):
        sanitized_dict: dict[str, Any] = {}
        for k, v in value.items():
            raw_key = str(k)
            clean_key = _redact_string(raw_key, compiled_patterns, secret_values, placeholder)
            sanitized_dict[clean_key] = sanitize_value(
                v,
                compiled_patterns,
                secret_values,
                placeholder,
                key_name=clean_key,
            )
        return sanitized_dict
    if isinstance(value, list):
        return [
            sanitize_value(item, compiled_patterns, secret_values, placeholder)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            sanitize_value(item, compiled_patterns, secret_values, placeholder)
            for item in value
        ]
    if isinstance(value, str):
        return _redact_string(value, compiled_patterns, secret_values, placeholder)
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
    ) -> None:
        self.log_path = Path(log_path)
        self.secret_values = tuple(s for s in secret_values if s)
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

        sanitized = self.sanitize(raw_event)
        # Compact single-line JSON + explicit U+0085/U+2028/U+2029 escaping prevents splitlines() injection.
        line = (
            json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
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
