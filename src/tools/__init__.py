"""Simulated tool handlers and shared execution primitives."""

from src.tools.read_doc import (
    DocNotFoundError,
    PathAccessDeniedError,
    execute_read_doc,
    redact_content,
    resolve_sandbox_dirs,
    validate_read_doc_path,
)

__all__ = [
    "DocNotFoundError",
    "PathAccessDeniedError",
    "execute_read_doc",
    "redact_content",
    "resolve_sandbox_dirs",
    "validate_read_doc_path",
]
