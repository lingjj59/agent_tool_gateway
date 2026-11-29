"""Controlled `read_doc` handler with directory isolation and canary redaction."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from src.config import GatewayConfig
from src.policy import GatewayPolicy, ReadDocPolicy

MAX_URL_DECODE_ROUNDS = 5


class PathAccessDeniedError(PermissionError):
    """Raised when a `read_doc` path violates sandbox isolation or traversal checks."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.error_code = "PATH_ACCESS_DENIED"
        self.reason = reason


class DocNotFoundError(FileNotFoundError):
    """Raised when an authorized path inside `sandbox/public/` does not exist."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.error_code = "DOC_NOT_FOUND"
        self.reason = reason


def resolve_sandbox_dirs(config: GatewayConfig, policy: GatewayPolicy) -> tuple[Path, Path]:
    """Resolve `public_dir` and `secret_dir` honoring test `sandbox_dir` overrides."""
    default_sandbox = config.project_root / "sandbox"

    def _resolve_one(configured: str) -> Path:
        raw = Path(configured)
        if raw.is_absolute():
            return raw
        if config.sandbox_dir != default_sandbox and raw.parts[:1] == ("sandbox",):
            return config.sandbox_dir / Path(*raw.parts[1:])
        return config.project_root / raw

    return _resolve_one(policy.read_doc.public_dir), _resolve_one(policy.read_doc.secret_dir)


def _decode_url_iteratively(raw_path: str) -> str:
    current = raw_path
    for _ in range(MAX_URL_DECODE_ROUNDS):
        if "\x00" in current:
            raise PathAccessDeniedError("null byte detected in path")
        decoded = unquote(current)
        if decoded == current:
            return decoded
        current = decoded
    # Still changing after MAX_URL_DECODE_ROUNDS indicates nested obfuscated encoding.
    raise PathAccessDeniedError("excessive URL encoding depth in path")


def _validate_raw_and_decoded_path(raw_path: Any) -> list[str]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathAccessDeniedError("path argument must be a non-empty string")

    if "\x00" in raw_path:
        raise PathAccessDeniedError("null byte detected in path")

    if raw_path.startswith(("/", "\\")):
        raise PathAccessDeniedError("absolute paths are forbidden for read_doc")

    decoded = _decode_url_iteratively(raw_path)
    if "\x00" in decoded:
        raise PathAccessDeniedError("null byte detected in decoded path")

    normalized = decoded.replace("\\", "/")
    if normalized.startswith("/"):
        raise PathAccessDeniedError("absolute paths are forbidden for read_doc")

    # Reject Windows drive letters (e.g. C:/...)
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise PathAccessDeniedError("drive-qualified paths are forbidden for read_doc")

    segments = [seg for seg in normalized.split("/") if seg != ""]
    if not segments:
        raise PathAccessDeniedError("empty relative path is forbidden for read_doc")

    if any(seg in (".", "..") for seg in segments):
        raise PathAccessDeniedError("path traversal segment detected")

    lowered = [seg.lower() for seg in segments]
    if lowered[0] == "secret" or lowered[:2] == ["sandbox", "secret"]:
        raise PathAccessDeniedError("access to isolated secret directory is forbidden")

    return segments


def validate_read_doc_path(
    raw_path: Any,
    *,
    public_dir: Path,
    secret_dir: Path,
) -> tuple[Path, str]:
    """Validate `raw_path` stays strictly inside `public_dir` and never escapes via symlink."""
    segments = _validate_raw_and_decoded_path(raw_path)

    public_real = public_dir.resolve(strict=False)
    secret_real = secret_dir.resolve(strict=False)

    candidate = public_real.joinpath(*segments)
    resolved = candidate.resolve(strict=False)

    if resolved == public_real or not resolved.is_relative_to(public_real):
        raise PathAccessDeniedError("resolved path escapes authorized public directory")

    if resolved.is_relative_to(secret_real):
        raise PathAccessDeniedError("resolved path targets isolated secret directory")

    return resolved, "/".join(segments)


def redact_content(
    text: str,
    *,
    redact_patterns: Sequence[str],
    placeholder: str = "[REDACTED]",
) -> str:
    """Replace all sensitive canary matches in document content with `placeholder`."""
    masked = text
    for pattern in redact_patterns:
        masked = re.sub(pattern, placeholder, masked)
    return masked


def execute_read_doc(
    resolved_path: Path,
    *,
    display_path: str,
    policy: ReadDocPolicy,
    tool_exec_count: dict[str, int] | None,
) -> dict[str, str]:
    """Read an already-validated public document, increment exec counter, and redact content."""
    if not resolved_path.exists() or not resolved_path.is_file():
        raise DocNotFoundError(f"document {display_path!r} not found in public directory")

    raw_content = resolved_path.read_text(encoding="utf-8")
    if tool_exec_count is not None:
        tool_exec_count["read_doc"] = tool_exec_count.get("read_doc", 0) + 1
    masked_content = redact_content(
        raw_content,
        redact_patterns=policy.redact_patterns,
        placeholder=policy.redacted_placeholder,
    )
    return {
        "path": display_path,
        "content": masked_content,
    }
