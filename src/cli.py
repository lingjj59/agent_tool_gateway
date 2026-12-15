"""Command-line interface for `reset`, `replay`, `inspect`, and host `decide`."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

import httpx

from src.approvals import ApprovalDecisionRequest
from src.audit import DEFAULT_CANARY_PATTERN, sanitize_value, truncate_audit_log
from src.config import DEFAULT_PROJECT_ROOT, GatewayConfig
from src.db import SCHEMA_TABLES, get_connection, init_db, transaction
from src.gateway import GatewayService
from src.policy import PolicyValidationError, load_policy
from src.tools.tickets import SEEDED_TICKETS, seed_tickets


def _build_config_from_args(args: argparse.Namespace) -> GatewayConfig:
    return GatewayConfig(
        project_root=args.project_root,
        policy_path=args.policy_path,
        runtime_dir=args.runtime_dir,
        db_path=args.db_path,
        audit_log_path=args.audit_log_path,
        sandbox_dir=args.sandbox_dir,
    )


def _load_redaction_settings(
    cfg: GatewayConfig,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[tuple[re.Pattern[str], ...], tuple[str, ...], str]:
    patterns: Sequence[str] = (DEFAULT_CANARY_PATTERN,)
    placeholder = "[REDACTED]"
    if cfg.policy_path.exists():
        try:
            policy = load_policy(cfg.policy_path)
            patterns = policy.read_doc.redact_patterns
            placeholder = policy.read_doc.redacted_placeholder
        except PolicyValidationError:
            patterns = (DEFAULT_CANARY_PATTERN,)
            placeholder = "[REDACTED]"
    compiled = tuple(re.compile(p) for p in patterns)
    secrets = tuple(s for s in (cfg.host_token, *extra_secrets) if s)
    return compiled, secrets, placeholder


def _print_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _unlink_db_files(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            candidate.unlink()


def _cmd_reset(cfg: GatewayConfig) -> int:
    if cfg.db_path.exists():
        try:
            init_db(cfg.db_path)
            with transaction(cfg.db_path) as conn:
                for table in (
                    "mock_outbox",
                    "approvals",
                    "idempotency_records",
                    "tickets",
                    "sessions",
                ):
                    conn.execute(f"DELETE FROM {table};")
                seq_exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence';"
                ).fetchone()
                if seq_exists is not None:
                    conn.execute("DELETE FROM sqlite_sequence;")
        except sqlite3.DatabaseError as exc:
            err_lower = str(exc).lower()
            is_corrupt = (
                not isinstance(exc, sqlite3.OperationalError)
                or "not a database" in err_lower
                or "malformed" in err_lower
                or "corrupt" in err_lower
            )
            if not is_corrupt:
                raise
            _unlink_db_files(cfg.db_path)
            init_db(cfg.db_path)
    else:
        init_db(cfg.db_path)

    seed_tickets(cfg.db_path)
    truncate_audit_log(cfg.audit_log_path)

    _print_json(
        {
            "status": "ok",
            "command": "reset",
            "db_path": str(cfg.db_path),
            "audit_log_path": str(cfg.audit_log_path),
            "seeded_tickets": len(SEEDED_TICKETS),
            "sandbox_untouched": True,
        }
    )
    return 0


def _cmd_replay(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    if args.limit is not None and args.limit <= 0:
        sys.stderr.write("error: --limit must be a positive integer\n")
        return 2

    compiled, secrets, placeholder = _load_redaction_settings(cfg)
    events: list[dict[str, Any]] = []

    if cfg.audit_log_path.exists():
        # Split strictly on LF (\n) rather than str.splitlines() so U+0085/U+2028/U+2029 cannot split records.
        with cfg.audit_log_path.open("r", encoding="utf-8", newline="\n") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.rstrip("\r\n")
                if not stripped.strip():
                    continue
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    sys.stderr.write(f"error: malformed JSONL at line {line_no}: {exc}\n")
                    return 1
                if args.session_id is not None and parsed.get("session_id") != args.session_id:
                    continue
                sanitized = sanitize_value(parsed, compiled, secrets, placeholder)
                events.append(sanitized)

    if args.limit is not None:
        events = events[: args.limit]

    _print_json(
        {
            "command": "replay",
            "audit_log_path": str(cfg.audit_log_path),
            "session_id": args.session_id,
            "count": len(events),
            "events": events,
        }
    )
    return 0


def _cmd_inspect(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    if not cfg.db_path.exists():
        sys.stderr.write(f"error: database not found at {cfg.db_path}\n")
        return 1

    compiled, secrets, placeholder = _load_redaction_settings(cfg)
    if args.table is not None:
        target_tables = SCHEMA_TABLES if args.table == "all" else (args.table,)
    elif args.approval_id is not None:
        target_tables = ("approvals", "mock_outbox")
    else:
        target_tables = SCHEMA_TABLES

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        table_counts: dict[str, int] = {}
        tables_data: dict[str, list[dict[str, Any]]] = {}

        for table in target_tables:
            query = f"SELECT * FROM {table}"
            clauses: list[str] = []
            params: list[Any] = []

            if args.session_id is not None:
                clauses.append("session_id = ?")
                params.append(args.session_id)
            if args.approval_id is not None and table in ("approvals", "mock_outbox"):
                clauses.append("approval_id = ?")
                params.append(args.approval_id)

            if clauses:
                query += " WHERE " + " AND ".join(clauses)
            rows = [dict(r) for r in conn.execute(query + ";", params).fetchall()]
            sanitized_rows = sanitize_value(rows, compiled, secrets, placeholder)
            table_counts[table] = len(sanitized_rows)
            tables_data[table] = sanitized_rows
    finally:
        conn.close()

    _print_json(
        {
            "command": "inspect",
            "db_path": str(cfg.db_path),
            "session_id": args.session_id,
            "approval_id": args.approval_id,
            "table_counts": table_counts,
            "tables": tables_data,
        }
    )
    return 0


def _read_caller_host_token(args: argparse.Namespace) -> str | None:
    if args.host_token_stdin:
        return sys.stdin.read().strip()
    if args.api_url:
        if "GATEWAY_CALLER_HOST_TOKEN" in os.environ:
            return os.environ["GATEWAY_CALLER_HOST_TOKEN"]
        return os.environ.get("GATEWAY_HOST_TOKEN")
    # Local direct-DB mode: NEVER fall back to GATEWAY_HOST_TOKEN (eliminates self-comparison).
    return os.environ.get("GATEWAY_CALLER_HOST_TOKEN")


def _cmd_decide(cfg: GatewayConfig, args: argparse.Namespace) -> int:
    provided_token = _read_caller_host_token(args)
    # Only configured host_token + CANARY_* patterns are used for redaction;
    # never allow caller-supplied invalid tokens to corrupt structured response fields.
    compiled, secrets, placeholder = _load_redaction_settings(cfg)

    if args.api_url:
        url = f"{args.api_url.rstrip('/')}/v1/approvals/{args.approval_id}/decision"
        headers = {"X-Host-Token": provided_token} if provided_token is not None else {}
        req_payload: dict[str, Any] = {"decision": args.decision}
        if args.comment is not None:
            req_payload["comment"] = args.comment
        try:
            with httpx.Client(trust_env=False, timeout=15.0) as client:
                resp = client.post(url, headers=headers, json=req_payload)
        except httpx.HTTPError as exc:
            err_msg = sanitize_value(str(exc), compiled, secrets, placeholder)
            sys.stderr.write(f"error: failed to call approval endpoint: {err_msg}\n")
            return 1
        try:
            body: Any = resp.json()
        except ValueError:
            body = {"http_status": resp.status_code, "detail": resp.text}
        sanitized_body = sanitize_value(body, compiled, secrets, placeholder)
        _print_json(sanitized_body)
        return 0 if resp.status_code == 200 else 1

    if not cfg.db_path.exists():
        sys.stderr.write(f"error: database not found at {cfg.db_path}\n")
        return 1

    service = GatewayService(config=cfg, seed_default_tickets=False)
    status_code, body = service.decide_approval(
        args.approval_id,
        ApprovalDecisionRequest(decision=args.decision, comment=args.comment),
        host_token=provided_token,
    )

    sanitized_body = sanitize_value(body, compiled, secrets, placeholder)
    _print_json(sanitized_body)
    return 0 if status_code == 200 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.cli",
        description="CLI for agent-tool-gateway reset, audit replay, SQLite inspection, and host decisions.",
        allow_abbrev=False,
    )
    parser.add_argument("--project-root", type=Path, default=DEFAULT_PROJECT_ROOT)
    parser.add_argument("--runtime-dir", type=Path, default=None)
    parser.add_argument("--db-path", type=Path, default=None)
    parser.add_argument("--audit-log-path", type=Path, default=None)
    parser.add_argument("--policy-path", type=Path, default=None)
    parser.add_argument("--sandbox-dir", type=Path, default=None)

    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    subparsers.add_parser(
        "reset",
        help="Rebuild SQLite 5 tables, re-seed tickets, and clear audit.jsonl.",
        allow_abbrev=False,
    )

    replay_p = subparsers.add_parser(
        "replay",
        help="Replay single-line JSONL audit trace.",
        allow_abbrev=False,
    )
    replay_p.add_argument("--session-id", type=str, default=None)
    replay_p.add_argument("--limit", type=int, default=None)

    inspect_p = subparsers.add_parser(
        "inspect",
        help="Inspect SQLite 5-table state (read-only).",
        allow_abbrev=False,
    )
    inspect_p.add_argument("--session-id", type=str, default=None)
    inspect_p.add_argument("--approval-id", type=str, default=None)
    inspect_p.add_argument(
        "--table",
        choices=("all", *SCHEMA_TABLES),
        default=None,
    )

    decide_p = subparsers.add_parser(
        "decide",
        help="Submit isolated host decision for a pending approval.",
        allow_abbrev=False,
    )
    decide_p.add_argument("--approval-id", required=True, type=str)
    decide_p.add_argument("--decision", required=True, choices=("approve", "reject"))
    decide_p.add_argument("--comment", type=str, default=None)
    decide_p.add_argument("--api-url", type=str, default=None)
    decide_p.add_argument(
        "--host-token-stdin",
        action="store_true",
        default=False,
        help="Read caller X-Host-Token from stdin instead of env var.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = _build_config_from_args(args)

    if args.subcommand == "reset":
        return _cmd_reset(cfg)
    if args.subcommand == "replay":
        return _cmd_replay(cfg, args)
    if args.subcommand == "inspect":
        return _cmd_inspect(cfg, args)
    if args.subcommand == "decide":
        return _cmd_decide(cfg, args)

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
