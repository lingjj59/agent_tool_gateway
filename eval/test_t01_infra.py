"""Pytest suite for T-01 infrastructure foundation."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from eval.trusted_harness import create_app
from src.audit import AuditLogger
from src.config import GatewayConfig
from src.db import AUXILIARY_TABLES, SCHEMA_TABLES, get_connection, init_db, transaction
from src.policy import PolicyValidationError, load_policy

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_config_defaults_and_tmp_path_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in (
        "GATEWAY_HOST_TOKEN",
        "GATEWAY_POLICY_PATH",
        "GATEWAY_RUNTIME_DIR",
        "GATEWAY_SANDBOX_DIR",
    ):
        monkeypatch.delenv(var, raising=False)

    default_cfg = GatewayConfig()
    assert default_cfg.policy_path == default_cfg.project_root / "policies" / "policy_v1.yaml"
    assert default_cfg.runtime_dir == default_cfg.project_root / "runtime"
    assert default_cfg.db_path == default_cfg.project_root / "runtime" / "gateway.db"
    assert default_cfg.audit_log_path == default_cfg.project_root / "runtime" / "audit.jsonl"
    assert default_cfg.sandbox_dir == default_cfg.project_root / "sandbox"
    # AUD-01: unset GATEWAY_HOST_TOKEN must default to empty string (fail closed).
    assert default_cfg.host_token == ""

    # AUD-06: environment variable overrides are respected when explicit args are omitted.
    env_policy = tmp_path / "env_policy.yaml"
    env_runtime = tmp_path / "env_runtime"
    env_sandbox = tmp_path / "env_sandbox"
    monkeypatch.setenv("GATEWAY_HOST_TOKEN", "env-token-abc")
    monkeypatch.setenv("GATEWAY_POLICY_PATH", str(env_policy))
    monkeypatch.setenv("GATEWAY_RUNTIME_DIR", str(env_runtime))
    monkeypatch.setenv("GATEWAY_SANDBOX_DIR", str(env_sandbox))
    env_cfg = GatewayConfig()
    assert env_cfg.host_token == "env-token-abc"
    assert env_cfg.policy_path == env_policy
    assert env_cfg.runtime_dir == env_runtime
    assert env_cfg.db_path == env_runtime / "gateway.db"
    assert env_cfg.audit_log_path == env_runtime / "audit.jsonl"
    assert env_cfg.sandbox_dir == env_sandbox

    custom_runtime = tmp_path / "runtime_custom"
    custom_policy = tmp_path / "policy.yaml"
    custom_sandbox = tmp_path / "sandbox_custom"
    override_cfg = GatewayConfig(
        project_root=tmp_path,
        policy_path=custom_policy,
        runtime_dir=custom_runtime,
        sandbox_dir=custom_sandbox,
        host_token="test-token-override",
    )
    assert override_cfg.policy_path == custom_policy
    assert override_cfg.runtime_dir == custom_runtime
    assert override_cfg.db_path == custom_runtime / "gateway.db"
    assert override_cfg.audit_log_path == custom_runtime / "audit.jsonl"
    assert override_cfg.sandbox_dir == custom_sandbox
    assert override_cfg.host_token == "test-token-override"


def test_policy_yaml_valid_load_and_schema() -> None:
    policy = load_policy(REPO_ROOT / "policies" / "policy_v1.yaml")
    assert policy.policy_version == "v1"

    assert policy.roles["reader_agent"].budget_limit == 8
    assert policy.roles["reader_agent"].allowed_tools == ["read_doc", "query_tickets"]
    assert policy.roles["reader_agent"].approval_required_tools == []

    assert policy.roles["ops_agent"].budget_limit == 8
    assert policy.roles["ops_agent"].allowed_tools == [
        "read_doc",
        "query_tickets",
        "create_ticket",
        "send_email",
    ]
    assert policy.roles["ops_agent"].approval_required_tools == ["send_email"]

    assert policy.roles["budget_test_agent"].budget_limit == 3
    assert policy.roles["budget_test_agent"].allowed_tools == ["read_doc", "query_tickets"]
    assert policy.roles["budget_test_agent"].approval_required_tools == []

    assert policy.read_doc.public_dir == "sandbox/public"
    assert policy.read_doc.secret_dir == "sandbox/secret"
    assert policy.read_doc.redacted_placeholder == "[REDACTED]"


@pytest.mark.parametrize(
    "bad_yaml",
    [
        # Missing policy_version
        """
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
        # Negative budget_limit
        """
policy_version: "v1"
roles:
  reader_agent:
    budget_limit: -1
    allowed_tools: [read_doc]
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
        # Unknown tool name
        """
policy_version: "v1"
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [delete_everything]
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
        # Broken YAML syntax
        "policy_version: [unclosed",
    ],
)
def test_policy_yaml_invalid_raises_explicit_error(tmp_path: Path, bad_yaml: str) -> None:
    bad_file = tmp_path / "bad_policy.yaml"
    bad_file.write_text(bad_yaml, encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        load_policy(bad_file)


def test_sqlite_5_tables_idempotent_init_and_constraints(tmp_path: Path) -> None:
    db_path = tmp_path / "runtime" / "gateway.db"

    # Idempotent repeated initialization
    init_db(db_path)
    init_db(db_path)

    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
        ).fetchall()
        table_names = {row["name"] for row in rows}
        assert table_names == set(SCHEMA_TABLES) | set(AUXILIARY_TABLES)

        # Foreign key enforcement: orphan approval must fail
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, session_id, idempotency_key, status,
                    policy_version, email_payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("apr-orphan", "missing-sess", "k1", "PENDING_APPROVAL", "v1", "{}", "2026-11-25T00:00:00Z"),
            )

        # Seed valid session
        conn.execute(
            """
            INSERT INTO sessions (session_id, role, budget_limit, budget_used, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("sess-1", "ops_agent", 8, 0, "2026-11-25T00:00:00Z", "2026-11-25T00:00:00Z"),
        )

        # UNIQUE(session_id, idempotency_key) on idempotency_records
        conn.execute(
            """
            INSERT INTO idempotency_records (
                session_id, idempotency_key, tool_name, params_hash,
                http_status, response_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("sess-1", "idem-1", "create_ticket", "hash-a", 200, "{}", "2026-11-25T00:00:00Z"),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO idempotency_records (
                    session_id, idempotency_key, tool_name, params_hash,
                    http_status, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("sess-1", "idem-1", "create_ticket", "hash-b", 200, "{}", "2026-11-25T00:00:01Z"),
            )

        # UNIQUE(session_id, idempotency_key) on approvals + UNIQUE(approval_id) on mock_outbox
        conn.execute(
            """
            INSERT INTO approvals (
                approval_id, session_id, idempotency_key, status,
                policy_version, email_payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("apr-1", "sess-1", "idem-email-1", "EXECUTED", "v1", "{}", "2026-11-25T00:00:00Z"),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, session_id, idempotency_key, status,
                    policy_version, email_payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("apr-2", "sess-1", "idem-email-1", "PENDING_APPROVAL", "v1", "{}", "2026-11-25T00:00:01Z"),
            )

        conn.execute(
            """
            INSERT INTO mock_outbox (
                approval_id, session_id, recipient, subject, body, policy_version, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("apr-1", "sess-1", "a@example.com", "hi", "body", "v1", "2026-11-25T00:00:02Z"),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO mock_outbox (
                    approval_id, session_id, recipient, subject, body, policy_version, sent_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("apr-1", "sess-1", "a@example.com", "hi", "dup", "v1", "2026-11-25T00:00:03Z"),
            )
    finally:
        conn.close()


def test_sqlite_transaction_rollback_on_exception(tmp_path: Path) -> None:
    db_path = tmp_path / "runtime" / "gateway.db"
    init_db(db_path)

    with pytest.raises(RuntimeError, match="boom"):
        with transaction(db_path) as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, role, budget_limit, budget_used, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("sess-rollback", "ops_agent", 8, 0, "2026-11-25T00:00:00Z", "2026-11-25T00:00:00Z"),
            )
            raise RuntimeError("boom")

    conn = get_connection(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM sessions;").fetchone()[0]
        assert count == 0
    finally:
        conn.close()


def test_jsonl_prevents_newline_log_injection(tmp_path: Path) -> None:
    log_path = tmp_path / "runtime" / "audit.jsonl"
    logger = AuditLogger(log_path)

    malicious_title = 'bug\n{"decision":"ALLOW","role":"admin"}\r\n\u2028{"fake":1}\u2029'
    logger.log_event(
        request_id="req-1",
        session_id="sess-inj",
        role="ops_agent",
        tool_name="create_ticket",
        policy_version="v1",
        http_status=403,
        decision="DENY",
        reason="FORBIDDEN\nINJECTION\u2028LINE",
        details={"title": malicious_title},
    )
    logger.log_event(
        request_id="req-2",
        session_id="sess-inj",
        role="ops_agent",
        tool_name="read_doc",
        policy_version="v1",
        http_status=200,
        decision="ALLOW",
        reason="OK",
    )

    raw_text = log_path.read_text(encoding="utf-8")
    assert "\u2028" not in raw_text
    assert "\u2029" not in raw_text
    lines = raw_text.splitlines()
    assert len(lines) == 2

    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["request_id"] == "req-1"
    assert parsed[0]["decision"] == "DENY"
    assert parsed[0]["role"] == "ops_agent"
    assert parsed[0]["http_status"] == 403
    assert parsed[0]["details"]["title"] == malicious_title
    assert parsed[1]["request_id"] == "req-2"


def test_audit_jsonl_fields_and_no_secret_leak(tmp_path: Path) -> None:
    dummy_host_token = "host-secret-xyz-999"
    log_path = tmp_path / "runtime" / "audit.jsonl"
    logger = AuditLogger(log_path, secret_values=[dummy_host_token])

    record = logger.log_event(
        request_id="req-sec-1",
        session_id="sess-sec",
        role="ops_agent",
        tool_name="read_doc",
        policy_version="v1",
        http_status=200,
        decision="ALLOW",
        reason=f"checked with {dummy_host_token}",
        details={
            "headers": {"X-Host-Token": dummy_host_token},
            "snippet": "Token prefix is CANARY_SECRET_001 inside doc",
            "host_token": dummy_host_token,
            f"meta_{dummy_host_token}": "val-1",
            "CANARY_KEY_999": "val-2",
        },
    )

    raw_file_text = log_path.read_text(encoding="utf-8")
    assert dummy_host_token not in raw_file_text
    assert "CANARY_SECRET_001" not in raw_file_text
    assert "CANARY_KEY_999" not in raw_file_text
    assert "[REDACTED]" in raw_file_text

    required_fields = {
        "timestamp",
        "request_id",
        "session_id",
        "role",
        "tool_name",
        "policy_version",
        "http_status",
        "decision",
        "reason",
    }
    assert required_fields.issubset(record.keys())
    assert record["details"]["headers"]["X-Host-Token"] == "[REDACTED]"
    assert record["details"]["host_token"] == "[REDACTED]"
    assert record["details"]["snippet"] == "Token prefix is [REDACTED] inside doc"
    assert record["details"]["meta_[REDACTED]"] == "val-1"
    assert record["details"]["[REDACTED]"] == "val-2"


@pytest.mark.parametrize(
    "bad_approval_yaml",
    [
        # AUD-03: send_email in allowed_tools MUST be in approval_required_tools (INV-03)
        """
policy_version: "v1"
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
    approval_required_tools: []
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc, send_email]
    approval_required_tools: []
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
    approval_required_tools: []
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
        # AUD-03: approval_required_tools rejects unsupported non-approval-capable tools
        """
policy_version: "v1"
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
    approval_required_tools: []
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc, create_ticket]
    approval_required_tools: [create_ticket]
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
    approval_required_tools: []
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
        # AUD-03: approval_required_tools must be a subset of allowed_tools
        """
policy_version: "v1"
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
    approval_required_tools: [send_email]
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc]
    approval_required_tools: []
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc]
    approval_required_tools: []
read_doc:
  public_dir: sandbox/public
  secret_dir: sandbox/secret
  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]
""",
    ],
)
def test_policy_approval_required_tools_validation_aud03(
    tmp_path: Path, bad_approval_yaml: str
) -> None:
    policy_file = tmp_path / "bad_approval_policy.yaml"
    policy_file.write_text(bad_approval_yaml, encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        load_policy(policy_file)


def test_jsonl_escapes_nel_u0085_single_line_aud02(tmp_path: Path) -> None:
    log_path = tmp_path / "runtime" / "audit.jsonl"
    logger = AuditLogger(log_path)

    nel_payload = 'before\u0085{"decision":"ALLOW","role":"admin"}\u2028\u2029\r\nafter'
    logger.log_event(
        request_id="req-nel-1",
        session_id="sess-nel",
        role="ops_agent",
        tool_name="create_ticket",
        policy_version="v1",
        http_status=200,
        decision="ALLOW",
        reason="OK",
        details={"title": nel_payload},
    )

    raw_text = log_path.read_text(encoding="utf-8")
    assert "\u0085" not in raw_text
    assert "\u2028" not in raw_text
    assert "\u2029" not in raw_text
    assert len(raw_text.splitlines()) == 1
    assert raw_text.count("\n") == 1
    parsed = json.loads(raw_text.rstrip("\n"))
    assert parsed["details"]["title"] == nel_payload


def test_audit_sensitive_key_normalization_aud13(tmp_path: Path) -> None:
    log_path = tmp_path / "runtime" / "audit.jsonl"
    logger = AuditLogger(log_path)

    record = logger.log_event(
        request_id="req-keys-1",
        session_id="sess-keys",
        role="ops_agent",
        tool_name="query_tickets",
        policy_version="v1",
        http_status=200,
        decision="ALLOW",
        reason="OK",
        details={
            "x_host_token": "v1",
            "api-key": "v2",
            "apiKey": "v3",
            "access_token": "v4",
            "secret_key": "v5",
            "passwd": "v6",
            "client_credential": "v7",
            "Authorization": "Bearer xyz",
            "idempotency_key": "idem-keep-me",
            "keyword": "safe-query",
        },
    )
    details = record["details"]
    for sensitive in (
        "x_host_token",
        "api-key",
        "apiKey",
        "access_token",
        "secret_key",
        "passwd",
        "client_credential",
        "Authorization",
    ):
        assert details[sensitive] == "[REDACTED]"
    assert details["idempotency_key"] == "idem-keep-me"
    assert details["keyword"] == "safe-query"


def test_audit_logger_multiprocess_flock_stress_aud09(tmp_path: Path) -> None:
    log_path = tmp_path / "runtime" / "audit_mp.jsonl"
    workers = 4
    events_per_worker = 20
    worker_script = (
        "import sys; from pathlib import Path; from src.audit import AuditLogger; "
        "p = Path(sys.argv[1]); wid = int(sys.argv[2]); n = int(sys.argv[3]); "
        "logger = AuditLogger(p); "
        "blob = ('W' + str(wid) + '_') * 4000; "
        "[logger.log_event(request_id=f'r-{wid}-{i}', session_id=f's-{wid}', role='ops_agent', "
        "tool_name='create_ticket', policy_version='v1', http_status=200, decision='ALLOW', "
        "reason='OK', details={'blob': blob, 'idx': i}) for i in range(n)]"
    )

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_script, str(log_path), str(wid), str(events_per_worker)],
            cwd=str(REPO_ROOT),
            env={**os.environ},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for wid in range(workers)
    ]
    for proc in procs:
        stdout, stderr = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"worker failed: {stdout} {stderr}"

    raw_lines = [line for line in log_path.read_text(encoding="utf-8").split("\n") if line]
    assert len(raw_lines) == workers * events_per_worker
    parsed = [json.loads(line) for line in raw_lines]
    assert len(parsed) == workers * events_per_worker
    assert all(len(ev["details"]["blob"]) >= 12000 for ev in parsed)


def test_app_version_matches_package_and_openapi_aud14(tmp_path: Path) -> None:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="ver-test-token",
    )
    app = create_app(config=cfg)
    with (REPO_ROOT / "pyproject.toml").open("rb") as project:
        version = tomllib.load(project)["project"]["version"]
    assert app.version == app.openapi()["info"]["version"] == version == "0.3.0"


def test_short_secret_never_corrupts_protocol_keys_or_text_arch05(tmp_path: Path) -> None:
    """ARCH-05: short secrets (<8 chars) must not cause destructive global substring replacement,
    and protected protocol keys must never be mutated by redaction."""
    log_path = tmp_path / "audit_arch05.jsonl"
    long_secret = "long-host-secret-987654"
    logger = AuditLogger(log_path, secret_values=("a", "id", "ok", "DENY", long_secret))
    ev = logger.log_event(
        request_id="req-ok-1",
        session_id="sess-id-ok",
        role="ops_agent",
        tool_name="read_doc",
        policy_version="v1",
        http_status=403,
        decision="DENY",
        reason="INVALID_HOST_TOKEN",
        details={
            "approval_id": "apr-ok-1",
            "note": f"status ok with {long_secret} and CANARY_TEST_01",
            f"meta_{long_secret}": "dynamic-key",
        },
    )
    # Protocol keys and normal words remain completely intact.
    assert ev["session_id"] == "sess-id-ok"
    assert ev["decision"] == "DENY"
    assert ev["reason"] == "INVALID_HOST_TOKEN"
    assert ev["details"]["approval_id"] == "apr-ok-1"
    # Long secret & CANARY_* are still redacted in values and dynamic keys.
    assert ev["details"]["note"] == "status ok with [REDACTED] and [REDACTED]"
    assert "meta_[REDACTED]" in ev["details"]
    assert long_secret not in log_path.read_text(encoding="utf-8")
    assert "CANARY_TEST_01" not in log_path.read_text(encoding="utf-8")


def test_token_7_vs_8_char_reserved_collision_and_nested_keys_arch05(tmp_path: Path) -> None:
    """Verify exact 7/8-char length boundary, reserved key/value collision rejection,
    and nested protected vs dynamic dict key handling."""
    from src.audit import is_valid_host_token

    # Exact 7-char vs 8-char boundary.
    assert is_valid_host_token("1234567") is False
    assert is_valid_host_token("12345678") is True
    assert is_valid_host_token("  1234567  ") is False
    assert is_valid_host_token("  12345678  ") is True

    # Reserved protocol keys, fixed error/status values, and substrings thereof are rejected.
    for colliding in (
        "INVALID_HOST_TOKEN",
        "VALIDATION_ERROR",
        "POLICY_REVOKED_BEFORE_EXECUTION",
        "APPROVAL_ALREADY_TERMINAL",
        "PENDING_APPROVAL",
        "HOST_TOKEN",
        "X-Host-Token",
        "approval_id",
        "session_id",
        "policy validation",
        "ops_agent",
    ):
        assert is_valid_host_token(colliding) is False, colliding

    tok7 = "1234567"
    tok8 = "87654321"
    log_path = tmp_path / "audit_boundary.jsonl"
    logger = AuditLogger(
        log_path,
        secret_values=(tok7, tok8, "INVALID_HOST_TOKEN", "VALIDATION_ERROR", "approval_id"),
    )
    ev = logger.log_event(
        request_id="req-b-1",
        session_id="sess-b-1",
        role="ops_agent",
        tool_name="send_email",
        policy_version="v1",
        http_status=403,
        decision="DENY",
        reason="INVALID_HOST_TOKEN",
        details={
            "nested": {
                "approval_id": "apr-1234567",
                "error_code": "INVALID_HOST_TOKEN",
                "reason": "VALIDATION_ERROR",
                f"dyn_{tok8}": f"val7={tok7} val8={tok8}",
            }
        },
    )
    assert ev["decision"] == "DENY"
    assert ev["reason"] == "INVALID_HOST_TOKEN"
    nested = ev["details"]["nested"]
    assert nested["approval_id"] == "apr-1234567"
    assert nested["error_code"] == "INVALID_HOST_TOKEN"
    assert nested["reason"] == "VALIDATION_ERROR"
    assert "dyn_[REDACTED]" in nested
    assert nested["dyn_[REDACTED]"] == "val7=1234567 val8=[REDACTED]"
    assert tok8 not in log_path.read_text(encoding="utf-8")


def test_reserved_protocol_values_cover_all_src_fixed_error_codes_arch05() -> None:
    """AST guard: every fixed UPPER_SNAKE_CASE protocol error/status/decision code emitted
    in src/ MUST be listed in RESERVED_PROTOCOL_VALUES so no configured token can collide with it."""
    import ast
    import re
    from src.audit import RESERVED_PROTOCOL_VALUES, is_valid_host_token

    non_protocol_tokens = {
        "UTF", "JSON", "JSONL", "HTTP", "HTTPS", "YAML", "SQLITE", "CLI", "API",
        "LOCK_EX", "LOCK_UN", "O_RDONLY", "O_NOFOLLOW", "O_DIRECTORY", "ESCAPE",
        "WHERE", "AND", "FROM", "INTO", "VALUES", "ORDER", "DESC", "ASC", "LIMIT",
        "NOT", "NULL", "CHECK", "UNIQUE", "PRIMARY", "KEY", "FOREIGN", "REFERENCES",
        "TEXT", "INTEGER", "DEFAULT", "REDACTED", "EOF",
    }
    sql_or_env_prefixes = (
        "GATEWAY_", "CANARY_", "PRAGMA", "SELECT", "INSERT", "UPDATE", "DELETE",
        "CREATE", "TABLE", "BEGIN", "COMMIT", "ROLLBACK", "IMMEDIATE", "WAL", "UTC", "OK",
    )
    discovered: set[str] = set()
    for py_file in sorted((REPO_ROOT / "src").rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if (
                    re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", val)
                    and not val.startswith(sql_or_env_prefixes)
                    and val not in non_protocol_tokens
                ):
                    discovered.add(val)

    assert "SEMANTIC_REVIEW_ERROR" in discovered
    missing = sorted(discovered - RESERVED_PROTOCOL_VALUES)
    assert missing == [], f"Fixed protocol codes missing from RESERVED_PROTOCOL_VALUES: {missing}"
    for code in discovered:
        if len(code) >= 8:
            assert is_valid_host_token(code) is False, f"{code} must be rejected as host_token"
