"""Simulated tool handlers and shared execution primitives."""

from src.tools.email import (
    create_pending_email_approval,
    insert_mock_outbox,
    validate_send_email_arguments,
)
from src.tools.read_doc import (
    DocNotFoundError,
    DocReadError,
    PathAccessDeniedError,
    execute_read_doc,
    redact_content,
    resolve_sandbox_dirs,
    validate_read_doc_arguments,
    validate_read_doc_path,
)
from src.tools.tickets import (
    InvalidToolArgumentsError,
    execute_create_ticket,
    execute_query_tickets,
    seed_tickets,
)

__all__ = [
    "DocNotFoundError",
    "DocReadError",
    "InvalidToolArgumentsError",
    "PathAccessDeniedError",
    "create_pending_email_approval",
    "execute_create_ticket",
    "execute_query_tickets",
    "execute_read_doc",
    "insert_mock_outbox",
    "redact_content",
    "resolve_sandbox_dirs",
    "seed_tickets",
    "validate_read_doc_arguments",
    "validate_read_doc_path",
    "validate_send_email_arguments",
]
