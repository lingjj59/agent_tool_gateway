"""SQLite 5-table persistence initialization and transaction helpers."""

from __future__ import annotations

import os
import sqlite3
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

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    budget_limit INTEGER NOT NULL CHECK (budget_limit > 0),
    budget_used INTEGER NOT NULL DEFAULT 0 CHECK (budget_used >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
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
    conn = get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    """Idempotently initialize the 5 SQLite gateway tables with WAL journal mode."""
    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(SCHEMA_SQL)
        conn.execute("PRAGMA foreign_keys = ON;")
    finally:
        conn.close()
