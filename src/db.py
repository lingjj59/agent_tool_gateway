"""SQLite 5-table persistence initialization and transaction helpers."""

from __future__ import annotations

import os
import sqlite3
from contextvars import ContextVar
from functools import wraps
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_TABLES: tuple[str, ...] = (
    "sessions",
    "idempotency_records",
    "tickets",
    "approvals",
    "mock_outbox",
)
AUXILIARY_TABLES = (
    "principal_budgets",
    "session_owners",
    "audit_events",
    "active_policy",
    "result_query_access",
    "session_contexts",
    "active_tool_sets",
    "context_taint_records",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS result_query_access (
    principal_id TEXT PRIMARY KEY,
    window_started_at REAL NOT NULL,
    requests_used INTEGER NOT NULL CHECK (requests_used > 0)
);
CREATE TABLE IF NOT EXISTS active_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    policy_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principal_budgets (
    principal_id TEXT PRIMARY KEY,
    budget_used INTEGER NOT NULL DEFAULT 0 CHECK (budget_used >= 0)
);
CREATE TABLE IF NOT EXISTS session_owners (
    session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
    principal_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    budget_limit INTEGER NOT NULL CHECK (budget_limit > 0),
    budget_used INTEGER NOT NULL DEFAULT 0 CHECK (budget_used >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_contexts (
    session_id TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL,
    task_intent TEXT NOT NULL,
    workflow_stage TEXT NOT NULL,
    allowed_actions_json TEXT NOT NULL,
    reviewable_actions_json TEXT NOT NULL,
    forbidden_actions_json TEXT NOT NULL DEFAULT '[]',
    trusted_entities_json TEXT NOT NULL,
    reviewable_entities_json TEXT NOT NULL,
    forbidden_entities_json TEXT NOT NULL DEFAULT '{}',
    context_version INTEGER NOT NULL DEFAULT 1 CHECK (context_version >= 1),
    policy_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS active_tool_sets (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    tool_id TEXT NOT NULL,
    context_version INTEGER NOT NULL,
    policy_version TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'discovery',
    last_used_at TEXT NOT NULL,
    activated_at TEXT NOT NULL,
    PRIMARY KEY (session_id, tool_id)
);
CREATE TABLE IF NOT EXISTS context_taint_records (
    taint_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    context_version INTEGER NOT NULL,
    source_tool_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    trust_level TEXT NOT NULL,
    evidence_summary TEXT,
    source_event_id TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    authorization_json TEXT,
    state TEXT NOT NULL DEFAULT 'COMMITTED',
    created_at TEXT NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT REFERENCES sessions(session_id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    is_seeded INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'EXECUTED', 'REJECTED')),
    policy_version TEXT NOT NULL,
    reason TEXT,
    email_payload_json TEXT NOT NULL,
    tool_id TEXT,
    arguments_json TEXT,
    context_version INTEGER,
    fallback_reason TEXT,
    taint_evidence_json TEXT,
    execution_result_json TEXT,
    execution_state TEXT,
    decision_comment TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    UNIQUE (session_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS mock_outbox (
    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(approval_id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    sent_at TEXT NOT NULL
);
"""

_ACTIVE_TRANSACTION: ContextVar[tuple[Path, sqlite3.Connection] | None] = ContextVar(
    "gateway_transaction", default=None
)
_AFTER_COMMIT: ContextVar[list | None] = ContextVar("gateway_after_commit", default=None)


def on_commit(callback):
    pending = _AFTER_COMMIT.get()
    if pending is None:
        callback()
    else:
        pending.append(callback)


def current_connection(db_path: Path | None = None) -> sqlite3.Connection | None:
    active = _ACTIVE_TRANSACTION.get()
    if active is not None and (db_path is None or active[0] == Path(db_path).resolve()):
        return active[1]
    return None


def atomic_operation(method):
    """Serialize authorization through durable audit under the same SQLite writer lock."""
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        outermost = current_connection(self.config.db_path) is None
        with transaction(self.config.db_path):
            result = method(self, *args, **kwargs)
        if outermost:
            from src.audit import try_export_committed_events
            # A committed operation stays successful even if the derived JSONL is unavailable.
            if try_export_committed_events(self.config.db_path, self.config.audit_log_path) is None:
                if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
                    result[1]["audit_export_pending"] = True
        return result
    return wrapped


def get_connection(db_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys and busy timeout enabled."""
    path = Path(db_path)
    if read_only:
        resolved = path.resolve()
        wal_path = Path(f"{resolved}-wal")
        # Avoid creating read-only -shm/-wal sidecar files on a chmod 444 snapshot with no WAL.
        if not os.access(resolved, os.W_OK) and not wal_path.exists():
            uri_immutable = f"{resolved.as_uri()}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri_immutable, uri=True, isolation_level=None, timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA busy_timeout = 10000;")
            return conn

        uri = f"{resolved.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA busy_timeout = 10000;")
            # Probe readability; WAL shm creation can fail if parent directory is read-only.
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
        except sqlite3.OperationalError:
            conn.close()
            uri_immutable = f"{resolved.as_uri()}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri_immutable, uri=True, isolation_level=None, timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA busy_timeout = 10000;")
        return conn

    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


@contextmanager
def transaction(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Run SQLite operations inside an atomic BEGIN IMMEDIATE transaction."""
    existing = current_connection(db_path)
    if existing is not None:
        # A failed tool rolls back its writes while the outer request retains its budget debit.
        from uuid import uuid4
        savepoint = "nested_" + uuid4().hex
        callbacks = _AFTER_COMMIT.get()
        callback_count = len(callbacks) if callbacks is not None else 0
        existing.execute(f"SAVEPOINT {savepoint}")
        try:
            yield existing
            existing.execute(f"RELEASE {savepoint}")
        except BaseException:
            if callbacks is not None:
                del callbacks[callback_count:]
            existing.execute(f"ROLLBACK TO {savepoint}")
            existing.execute(f"RELEASE {savepoint}")
            raise
        return
    conn = get_connection(db_path)
    token = None
    callback_token = None
    try:
        conn.execute("BEGIN IMMEDIATE;")
        token = _ACTIVE_TRANSACTION.set((Path(db_path).resolve(), conn))
        callbacks = []
        callback_token = _AFTER_COMMIT.set(callbacks)
        yield conn
        conn.execute("COMMIT;")
        for callback in callbacks:
            callback()
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        if token is not None:
            _ACTIVE_TRANSACTION.reset(token)
        if callback_token is not None:
            _AFTER_COMMIT.reset(callback_token)
        conn.close()


def init_db(db_path: Path) -> None:
    """Idempotently initialize the 5 SQLite gateway tables with WAL journal mode."""
    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(SCHEMA_SQL)
        # Serialize additive migrations across concurrent process startups.
        additive_columns: tuple[tuple[str, str, str], ...] = (
            ("idempotency_records", "authorization_json", "TEXT"),
            ("idempotency_records", "state", "TEXT NOT NULL DEFAULT 'COMMITTED'"),
            ("approvals", "tool_id", "TEXT"),
            ("approvals", "arguments_json", "TEXT"),
            ("approvals", "context_version", "INTEGER"),
            ("approvals", "fallback_reason", "TEXT"),
            ("approvals", "taint_evidence_json", "TEXT"),
            ("approvals", "execution_result_json", "TEXT"),
            ("approvals", "execution_state", "TEXT"),
            ("context_taint_records", "source_event_id", "TEXT"),
        )
        missing_any = False
        table_cols: dict[str, set[str]] = {}
        for table, col_name, _col_def in additive_columns:
            if table not in table_cols:
                table_cols[table] = {
                    row["name"] for row in conn.execute(f"PRAGMA table_info({table})")
                }
            if col_name not in table_cols[table]:
                missing_any = True
        if missing_any:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                # Re-check under the writer lock in case another startup migrated first.
                refreshed: dict[str, set[str]] = {}
                for table, col_name, col_def in additive_columns:
                    if table not in refreshed:
                        refreshed[table] = {
                            row["name"] for row in conn.execute(f"PRAGMA table_info({table})")
                        }
                    if col_name not in refreshed[table]:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")
                conn.execute("COMMIT;")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
        conn.execute("PRAGMA foreign_keys = ON;")
    finally:
        conn.close()
