"""Command-line interface for `reset`, `replay`, `inspect`, and host `decide`."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

import httpx

from src.approvals import ApprovalDecisionRequest
from src.audit import DEFAULT_CANARY_PATTERN, sanitize_value, truncate_audit_log, try_export_committed_events
from src.config import DEFAULT_PROJECT_ROOT, GatewayConfig, parse_agent_credentials_env
from src.db import SCHEMA_TABLES, get_connection, init_db, transaction
from src.gateway import GatewayService
from src.policy import PolicyValidationError, load_current_policy, load_policy, activate_policy
from src.tools.tickets import SEEDED_TICKETS, seed_tickets


class RedactionSettingsError(RuntimeError):
    """Current masking requirements cannot be established; refuse to print data."""


class CliCommandError(RuntimeError):
    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def _configured_secrets(cfg: GatewayConfig | None) -> tuple[str, ...]:
    host = cfg.host_token if cfg is not None else os.environ.get("GATEWAY_HOST_TOKEN", "").strip()
    credentials = cfg.agent_credentials if cfg is not None else None
    if cfg is None:
        try:
            credentials = parse_agent_credentials_env()
        except ValueError:
            credentials = None
    keys = credentials.keys() if isinstance(credentials, dict) else ()
    return tuple(value for value in (host, *keys) if isinstance(value, str) and value)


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
    if not isinstance(cfg.agent_credentials, dict):
        raise RedactionSettingsError("invalid output credential configuration")
    try:
        # An activated database policy is authoritative even after bootstrap removal.
        # load_current_policy consults YAML only when no policy has been activated.
        policy = load_current_policy(cfg) if cfg.db_path.exists() else load_policy(cfg.policy_path)
    except (PolicyValidationError, sqlite3.Error, OSError) as exc:
        raise RedactionSettingsError("current redaction policy unavailable; output refused") from exc
    patterns: Sequence[str] = (DEFAULT_CANARY_PATTERN, *policy.read_doc.redact_patterns)
    placeholder = policy.read_doc.redacted_placeholder
    compiled = tuple(re.compile(p) for p in patterns)
    secrets = (*_configured_secrets(cfg), *extra_secrets)
    return compiled, secrets, placeholder


def _write_output(cfg, payload: Any, *, kind="json", prior_settings=None) -> bool:
    """The only terminal output boundary: sanitize the complete object exactly once."""
    try:
        if cfg is None and kind != "help":
            raise RedactionSettingsError("configuration unavailable")
        try:
            if cfg is None:
                raise RedactionSettingsError("configuration unavailable")
            compiled, secrets, placeholder = _load_redaction_settings(cfg)
        except RedactionSettingsError:
            if kind != "help":
                raise
            # argparse exit-0 help contains only the program's static schema, never
            # input values or business records. Keep repair/help usable under any
            # broken env/runtime; parseable configured credential literals are still protected.
            compiled = (re.compile(DEFAULT_CANARY_PATTERN),)
            secrets = _configured_secrets(cfg)
            placeholder = "[REDACTED]"
        if prior_settings is not None:
            # Reset/activation may change policy. Retain protections that applied to
            # the command's input metadata, plus the current policy at presentation.
            compiled = tuple(dict.fromkeys((*prior_settings[0], *compiled)))
            secrets = tuple(dict.fromkeys((*prior_settings[1], *secrets)))
        json_fields: dict[str, list[list[str]]] = {}
        if kind == "json" and isinstance(payload, dict) and payload.get("command") == "inspect":
            # SQLite JSON columns are strings; decode them before the existing
            # recursive sanitizer sees keys, escaped text, arrays and nested values.
            for table, rows in payload["tables"].items():
                json_fields[table] = []
                for row in rows:
                    decoded_fields = []
                    for field, value in row.items():
                        if field.endswith("_json") and value is not None:
                            if not isinstance(value, str):
                                raise ValueError("invalid structured JSON field")
                            row[field] = json.loads(value, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))
                            decoded_fields.append(field)
                    json_fields[table].append(decoded_fields)
        cleaned = sanitize_value(payload, compiled, secrets, placeholder)
        for table, rows in json_fields.items():
            clean_table = next(iter(sanitize_value({table: None}, compiled, secrets, placeholder)))
            for row, fields in zip(cleaned["tables"][clean_table], rows, strict=True):
                for field in fields:
                    clean_field = next(iter(sanitize_value({field: None}, compiled, secrets, placeholder)))
                    row[clean_field] = json.dumps(row[clean_field], ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if kind in ("parser", "help"):
            sys.stdout.write(cleaned[0])
            sys.stderr.write(cleaned[1])
        elif kind == "error":
            sys.stderr.write(cleaned["detail"] + "\n")
        else:
            sys.stdout.write(json.dumps(cleaned, ensure_ascii=False, allow_nan=False, indent=2) + "\n")
        return True
    except Exception:
        # Never print the unavailable configuration, original payload or traceback.
        diagnostic = "error: current redaction policy unavailable; output refused"
        known_secrets = _configured_secrets(cfg)
        diagnostic = sanitize_value(diagnostic, (re.compile(DEFAULT_CANARY_PATTERN),), known_secrets)
        sys.stderr.write(diagnostic + "\n")
        return False


def _unlink_db_files(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            candidate.unlink()


def _cmd_reset(cfg: GatewayConfig) -> tuple[int, dict[str, Any]]:
    if cfg.db_path.exists():
        try:
            init_db(cfg.db_path)
            with transaction(cfg.db_path) as conn:
                for table in (
                    "result_query_access",
                    "session_owners",
                    "principal_budgets",
                    "audit_events",
                    "active_policy",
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

    return 0, (
        {
            "status": "ok",
            "command": "reset",
            "db_path": str(cfg.db_path),
            "audit_log_path": str(cfg.audit_log_path),
            "seeded_tickets": len(SEEDED_TICKETS),
            "sandbox_untouched": True,
        }
    )


def _cmd_replay(cfg: GatewayConfig, args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.limit is not None and args.limit <= 0:
        raise CliCommandError("--limit must be a positive integer", exit_code=2)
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
                    raise CliCommandError(f"malformed JSONL at line {line_no}: {exc}") from exc
                if not isinstance(parsed, dict):
                    raise CliCommandError(f"malformed JSONL event at line {line_no}: expected an object")
                if args.session_id is not None and parsed.get("session_id") != args.session_id:
                    continue
                events.append(parsed)

    if args.limit is not None:
        events = events[: args.limit]

    return 0, (
        {
            "command": "replay",
            "audit_log_path": str(cfg.audit_log_path),
            "session_id": args.session_id,
            "count": len(events),
            "events": events,
        }
    )


def _cmd_inspect(cfg: GatewayConfig, args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if not cfg.db_path.exists():
        raise CliCommandError(f"database not found at {cfg.db_path}")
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
            table_counts[table] = len(rows)
            tables_data[table] = rows
    finally:
        conn.close()

    active_policy_version = load_current_policy(cfg).policy_version
    return 0, (
        {
            "command": "inspect",
            "db_path": str(cfg.db_path),
            "policy_version": active_policy_version,
            "session_id": args.session_id,
            "approval_id": args.approval_id,
            "table_counts": table_counts,
            "tables": tables_data,
        }
    )


def _read_caller_host_token(args: argparse.Namespace) -> str | None:
    if args.host_token_stdin:
        return sys.stdin.read().strip()
    if args.api_url:
        if "GATEWAY_CALLER_HOST_TOKEN" in os.environ:
            return os.environ["GATEWAY_CALLER_HOST_TOKEN"]
        return os.environ.get("GATEWAY_HOST_TOKEN")
    # Local direct-DB mode: NEVER fall back to GATEWAY_HOST_TOKEN (eliminates self-comparison).
    return os.environ.get("GATEWAY_CALLER_HOST_TOKEN")


def _cmd_decide(cfg: GatewayConfig, args: argparse.Namespace) -> tuple[int, Any]:
    provided_token = _read_caller_host_token(args)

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
            raise CliCommandError(f"failed to call approval endpoint: {exc}") from exc
        try:
            body: Any = resp.json()
        except ValueError:
            body = {"http_status": resp.status_code, "detail": resp.text}
        return (0 if resp.status_code == 200 else 1), body

    if not cfg.db_path.exists():
        raise CliCommandError(f"database not found at {cfg.db_path}")

    service = GatewayService(config=cfg, seed_default_tickets=False)
    status_code, body = service.decide_approval(
        args.approval_id,
        ApprovalDecisionRequest(decision=args.decision, comment=args.comment),
        host_token=provided_token,
    )

    return (0 if status_code == 200 else 1), body


def _add_config_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--project-root", type=Path, default=DEFAULT_PROJECT_ROOT)
    parser.add_argument("--runtime-dir", type=Path, default=None)
    parser.add_argument("--db-path", type=Path, default=None)
    parser.add_argument("--audit-log-path", type=Path, default=None)
    parser.add_argument("--policy-path", type=Path, default=None)
    parser.add_argument("--sandbox-dir", type=Path, default=None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.cli",
        description="CLI for agent-tool-gateway reset, audit replay, SQLite inspection, and host decisions.",
        allow_abbrev=False,
    )
    _add_config_arguments(parser)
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

    activation = subparsers.add_parser("activate-policy", help="Activate a validated policy under the execution lock.")
    activation.add_argument("--source", required=True, type=Path)
    subparsers.add_parser("export-audit", help="Retry committed audit JSONL export.")
    return parser


def _run_command(cfg: GatewayConfig, args: argparse.Namespace) -> tuple[int, Any]:
    if args.subcommand == "activate-policy":
        activation = activate_policy(cfg, args.source)
        body = {"policy_version": str(activation)}
        if activation.audit_export_pending:
            body["audit_export_pending"] = True
        return 0, body
    if args.subcommand == "export-audit":
        exported = try_export_committed_events(cfg.db_path, cfg.audit_log_path)
        if exported is None:
            # This command performs no business transaction; report its own failed
            # export without changing the outcome of any already committed action.
            return 1, {"command": "export-audit", "audit_export_pending": True}
        return 0, {"exported": exported}
    if args.subcommand == "reset":
        return _cmd_reset(cfg)
    if args.subcommand == "replay":
        return _cmd_replay(cfg, args)
    elif args.subcommand == "inspect":
        return _cmd_inspect(cfg, args)
    elif args.subcommand == "decide":
        return _cmd_decide(cfg, args)
    else:
        raise CliCommandError("unknown command", exit_code=2)


def _parser_output_config(argv: list[str]) -> GatewayConfig | None:
    """Recover only declared configuration options for sanitizing parser diagnostics."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    _add_config_arguments(parser)
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            args, _ = parser.parse_known_args(argv)
        return _build_config_from_args(args)
    except (Exception, SystemExit):
        return None


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    parser_stdout, parser_stderr = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(parser_stdout), redirect_stderr(parser_stderr):
            args = parser.parse_args(raw_args)
    except SystemExit as exc:
        emitted = _write_output(_parser_output_config(raw_args),
            [parser_stdout.getvalue(), parser_stderr.getvalue()], kind="help" if not exc.code else "parser")
        return int(exc.code or 0) if emitted else 1

    cfg = None
    prior_settings = None
    try:
        cfg = _build_config_from_args(args)
        try:
            prior_settings = _load_redaction_settings(cfg)
        except RedactionSettingsError:
            pass  # Reset/activation can repair an unavailable database or policy.
        code, payload = _run_command(cfg, args)
    except Exception as exc:
        _write_output(cfg, {"detail": f"error: {exc}"}, kind="error", prior_settings=prior_settings)
        return exc.exit_code if isinstance(exc, CliCommandError) else 1
    return code if _write_output(cfg, payload, prior_settings=prior_settings) else 1


if __name__ == "__main__":
    raise SystemExit(main())
