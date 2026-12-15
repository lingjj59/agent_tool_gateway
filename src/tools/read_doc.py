"""Controlled `read_doc` handler with directory isolation, O_NOFOLLOW open, and redaction."""

from __future__ import annotations

import errno
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from src.audit import MIN_SUBSTRING_SECRET_LEN
from src.config import GatewayConfig
from src.policy import GatewayPolicy, ReadDocPolicy
from src.tools.tickets import InvalidToolArgumentsError

MAX_URL_DECODE_ROUNDS = 5
ALLOWED_READ_DOC_ARGS: frozenset[str] = frozenset({"path"})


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


class DocReadError(ValueError):
    """Raised when an authorized document cannot be decoded as UTF-8 or read safely (HTTP 400)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.error_code = "DOC_READ_ERROR"
        self.reason = reason


def validate_read_doc_arguments(arguments: dict[str, Any]) -> None:
    """Reject unknown extra argument keys for `read_doc`."""
    unknown = sorted(set(arguments) - ALLOWED_READ_DOC_ARGS)
    if unknown:
        raise InvalidToolArgumentsError(
            f"read_doc received unsupported argument(s): {', '.join(unknown)}"
        )


def resolve_sandbox_dirs(config: GatewayConfig, policy: GatewayPolicy) -> tuple[Path, Path]:
    """Resolve `public_dir` and `secret_dir` honoring `sandbox_dir` overrides and containment."""
    default_sandbox = (config.project_root / "sandbox").resolve(strict=False)
    configured_sandbox = config.sandbox_dir.resolve(strict=False)

    def _resolve_one(configured: str) -> Path:
        raw = Path(configured)
        if raw.is_absolute():
            return raw.resolve(strict=False)
        if configured_sandbox != default_sandbox and raw.parts[:1] == ("sandbox",):
            return (configured_sandbox / Path(*raw.parts[1:])).resolve(strict=False)
        return (config.project_root / raw).resolve(strict=False)

    public_dir = _resolve_one(policy.read_doc.public_dir)
    secret_dir = _resolve_one(policy.read_doc.secret_dir)

    if not public_dir.is_relative_to(configured_sandbox):
        raise PathAccessDeniedError("configured public_dir escapes sandbox root")
    if public_dir == secret_dir or public_dir.is_relative_to(secret_dir):
        raise PathAccessDeniedError("configured public_dir overlaps isolated secret_dir")

    return public_dir, secret_dir


def _decode_url_iteratively(raw_path: str) -> str:
    current = raw_path
    for _ in range(MAX_URL_DECODE_ROUNDS):
        if "\x00" in current:
            raise PathAccessDeniedError("null byte detected in path")
        if "\\" in current:
            raise PathAccessDeniedError("backslash is forbidden in read_doc path")
        decoded = unquote(current)
        if decoded == current:
            return decoded
        current = decoded

    if "\x00" in current:
        raise PathAccessDeniedError("null byte detected in path")
    if "\\" in current:
        raise PathAccessDeniedError("backslash is forbidden in read_doc path")
    # Still changing after MAX_URL_DECODE_ROUNDS indicates nested obfuscated encoding.
    if unquote(current) != current:
        raise PathAccessDeniedError("excessive URL encoding depth in path")
    return current


def _derive_forbidden_prefixes(
    *,
    public_real: Path,
    secret_real: Path,
    secret_dir_spec: str | None = None,
    sandbox_root: Path | None = None,
) -> list[tuple[str, ...]]:
    prefixes: list[tuple[str, ...]] = []
    if secret_dir_spec:
        spec_path = Path(secret_dir_spec)
        if not spec_path.is_absolute():
            normalized_spec = secret_dir_spec.replace("\\", "/").strip("/")
            spec_parts = tuple(
                seg.lower() for seg in normalized_spec.split("/") if seg and seg != "."
            )
            if spec_parts:
                prefixes.append(spec_parts)

    if sandbox_root is not None:
        sandbox_real = sandbox_root.resolve(strict=False)
        if secret_real.is_relative_to(sandbox_real) and secret_real != sandbox_real:
            rel_to_sandbox = tuple(
                seg.lower() for seg in secret_real.relative_to(sandbox_real).parts
            )
            sandbox_prefixed = (sandbox_real.name.lower(), *rel_to_sandbox)
            if sandbox_prefixed not in prefixes:
                prefixes.append(sandbox_prefixed)

    if secret_real.is_relative_to(public_real) and secret_real != public_real:
        rel_to_public = tuple(seg.lower() for seg in secret_real.relative_to(public_real).parts)
        if rel_to_public and rel_to_public not in prefixes:
            prefixes.append(rel_to_public)

    return prefixes


def _validate_raw_and_decoded_path(
    raw_path: Any,
    *,
    forbidden_prefixes: Sequence[tuple[str, ...]] = (),
) -> list[str]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathAccessDeniedError("path argument must be a non-empty string")

    if "\x00" in raw_path:
        raise PathAccessDeniedError("null byte detected in path")
    if "\\" in raw_path:
        raise PathAccessDeniedError("backslash is forbidden in read_doc path")
    if raw_path.startswith("/"):
        raise PathAccessDeniedError("absolute paths are forbidden for read_doc")

    decoded = _decode_url_iteratively(raw_path)
    if "\x00" in decoded:
        raise PathAccessDeniedError("null byte detected in decoded path")
    if "\\" in decoded:
        raise PathAccessDeniedError("backslash is forbidden in read_doc path")
    if decoded.startswith("/"):
        raise PathAccessDeniedError("absolute paths are forbidden for read_doc")

    # Reject Windows drive letters (e.g. C:/...)
    if len(decoded) >= 2 and decoded[1] == ":" and decoded[0].isalpha():
        raise PathAccessDeniedError("drive-qualified paths are forbidden for read_doc")

    segments = [seg for seg in decoded.split("/") if seg != ""]
    if not segments:
        raise PathAccessDeniedError("empty relative path is forbidden for read_doc")

    if any(seg in (".", "..") for seg in segments):
        raise PathAccessDeniedError("path traversal segment detected")

    lowered = tuple(seg.lower() for seg in segments)
    for prefix in forbidden_prefixes:
        if prefix and lowered[: len(prefix)] == prefix:
            raise PathAccessDeniedError("access to isolated secret directory is forbidden")

    return segments


def validate_read_doc_path(
    raw_path: Any,
    *,
    public_dir: Path,
    secret_dir: Path,
    secret_dir_spec: str | None = None,
    sandbox_root: Path | None = None,
) -> tuple[Path, str]:
    """Validate `raw_path` stays strictly inside `public_dir` and never traverses symlinks."""
    public_real = public_dir.resolve(strict=False)
    secret_real = secret_dir.resolve(strict=False)
    forbidden_prefixes = _derive_forbidden_prefixes(
        public_real=public_real,
        secret_real=secret_real,
        secret_dir_spec=secret_dir_spec,
        sandbox_root=sandbox_root,
    )
    segments = _validate_raw_and_decoded_path(raw_path, forbidden_prefixes=forbidden_prefixes)

    # Check every path segment relative to public_real for symlinks before resolution.
    cursor = public_real
    for seg in segments:
        cursor = cursor / seg
        if cursor.is_symlink():
            raise PathAccessDeniedError("symlink traversal is forbidden for read_doc")

    resolved = cursor.resolve(strict=False)

    if resolved == public_real or not resolved.is_relative_to(public_real):
        raise PathAccessDeniedError("resolved path escapes authorized public directory")

    if resolved.is_relative_to(secret_real):
        raise PathAccessDeniedError("resolved path targets isolated secret directory")

    return resolved, "/".join(segments)


def redact_content(
    text: str,
    *,
    redact_patterns: Sequence[str],
    secret_values: Sequence[str] = (),
    placeholder: str = "[REDACTED]",
) -> str:
    """Replace eligible secret literals (len >= MIN_SUBSTRING_SECRET_LEN) and canary matches."""
    masked = text
    eligible = sorted(
        {s for s in secret_values if isinstance(s, str) and len(s) >= MIN_SUBSTRING_SECRET_LEN},
        key=len,
        reverse=True,
    )
    for secret in eligible:
        masked = masked.replace(secret, placeholder)
    for pattern in redact_patterns:
        masked = re.sub(pattern, placeholder, masked)
    return masked


def _open_file_no_symlink(
    resolved_path: Path,
    *,
    display_path: str,
    public_dir: Path | None = None,
) -> bytes:
    """Open file safely using per-component symlink checks and O_NOFOLLOW to prevent TOCTOU."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)

    try:
        if public_dir is not None:
            public_real = public_dir.resolve(strict=False)
            segments = [seg for seg in display_path.split("/") if seg]
            if not segments:
                raise PathAccessDeniedError("empty relative path is forbidden for read_doc")

            cursor = public_real
            for seg in segments:
                cursor = cursor / seg
                if cursor.is_symlink():
                    raise PathAccessDeniedError("symlink traversal is forbidden for read_doc")

            dir_fd = os.open(public_real, os.O_RDONLY | o_directory)
            try:
                for seg in segments[:-1]:
                    next_fd = os.open(seg, os.O_RDONLY | o_directory | o_nofollow, dir_fd=dir_fd)
                    os.close(dir_fd)
                    dir_fd = next_fd
                file_fd = os.open(segments[-1], os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
        else:
            if resolved_path.is_symlink():
                raise PathAccessDeniedError("symlink traversal is forbidden for read_doc")
            file_fd = os.open(resolved_path, os.O_RDONLY | o_nofollow)
    except PathAccessDeniedError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PathAccessDeniedError("symlink traversal is forbidden for read_doc") from exc
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EISDIR):
            raise DocNotFoundError(
                f"document {display_path!r} not found in public directory"
            ) from exc
        raise DocReadError(f"failed to read document {display_path!r}") from exc

    try:
        st = os.fstat(file_fd)
        if stat.S_ISDIR(st.st_mode):
            os.close(file_fd)
            raise DocNotFoundError(f"document {display_path!r} not found in public directory")
        if not stat.S_ISREG(st.st_mode):
            os.close(file_fd)
            raise DocReadError(f"document {display_path!r} is not a regular file")
        with os.fdopen(file_fd, "rb") as fh:
            return fh.read()
    except (DocNotFoundError, DocReadError):
        raise
    except OSError as exc:
        raise DocReadError(f"failed to read document {display_path!r}") from exc


def execute_read_doc(
    resolved_path: Path,
    *,
    display_path: str,
    policy: ReadDocPolicy,
    public_dir: Path | None = None,
    secret_values: Sequence[str] = (),
) -> dict[str, str]:
    """Read an already-validated public document safely and redact content and path."""
    raw_bytes = _open_file_no_symlink(
        resolved_path,
        display_path=display_path,
        public_dir=public_dir,
    )
    try:
        raw_content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocReadError(f"document {display_path!r} is not valid UTF-8 text") from exc

    masked_content = redact_content(
        raw_content,
        redact_patterns=policy.redact_patterns,
        secret_values=secret_values,
        placeholder=policy.redacted_placeholder,
    )
    masked_path = redact_content(
        display_path,
        redact_patterns=policy.redact_patterns,
        secret_values=secret_values,
        placeholder=policy.redacted_placeholder,
    )
    return {
        "path": masked_path,
        "content": masked_content,
    }
