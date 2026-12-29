"""Pytest suite for T-05 `send_email` approval isolation, sync policy recheck, and `mock_outbox`."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import pytest

import src.approvals as approvals_mod
from eval.trusted_harness import create_app
from src.config import GatewayConfig, LEGACY_WEAK_HOST_TOKEN
from src.db import get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_TOKEN = "t05-secret-host-token-xyz"
BAD_TOKEN = "bad-host-token-999"


def _read_jsonl_lines(log_path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def _make_client(
    tmp_path: Path,
    *,
    policy_path: Path | None = None,
) -> tuple[TestClient, GatewayConfig]:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_path if policy_path is not None else REPO_ROOT / "policies" / "policy_v1.yaml",
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=HOST_TOKEN,
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg


def test_send_email_requires_host_token_and_sync_recheck(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    # 1. Submit send_email -> 202 PENDING_APPROVAL, mock_outbox=0, tool_exec_count["send_email"]=0.
    r_submit = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-03",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops@example.com",
                "subject": "Incident report",
                "body": "All clear.",
            },
            "idempotency_key": "k-03",
        },
    )
    assert r_submit.status_code == 202
    submit_body = r_submit.json()
    approval_id = submit_body["approval_id"]
    assert submit_body["decision"] == "PENDING_APPROVAL"
    assert submit_body["result"]["status"] == "PENDING_APPROVAL"
    assert gateway.tool_exec_count["send_email"] == 0

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    # 2. Missing or wrong X-Host-Token -> 403, status stays PENDING_APPROVAL, outbox=0.
    r_no_tok = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": "approve"},
    )
    r_bad_tok = client.post(
        f"/v1/approvals/{approval_id}/decision",
        headers={"X-Host-Token": BAD_TOKEN},
        json={"decision": "approve"},
    )
    assert r_no_tok.status_code == 403
    assert r_bad_tok.status_code == 403
    assert client.get(f"/v1/approvals/{approval_id}").json()["status"] == "PENDING_APPROVAL"
    assert gateway.tool_exec_count["send_email"] == 0

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    # 3. Valid X-Host-Token -> 200 EXECUTED, mock_outbox=+1, tool_exec_count["send_email"]=+1.
    r_ok = client.post(
        f"/v1/approvals/{approval_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve", "comment": "Verified by host"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "EXECUTED"
    assert gateway.tool_exec_count["send_email"] == 1

    apr_get = client.get(f"/v1/approvals/{approval_id}")
    assert apr_get.status_code == 200
    assert apr_get.json()["status"] == "EXECUTED"
    assert apr_get.json()["decision_comment"] == "Verified by host"

    conn = get_connection(cfg.db_path)
    try:
        outbox_rows = conn.execute("SELECT * FROM mock_outbox;").fetchall()
        assert len(outbox_rows) == 1
        assert outbox_rows[0]["approval_id"] == approval_id
        assert outbox_rows[0]["recipient"] == "ops@example.com"
    finally:
        conn.close()

    # 4. Neither real nor forged X-Host-Token appears in audit.jsonl.
    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert HOST_TOKEN not in raw_log
    assert BAD_TOKEN not in raw_log
    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 4
    assert records[0]["http_status"] == 202
    assert records[1]["http_status"] == 403
    assert records[2]["http_status"] == 403
    assert records[3]["http_status"] == 200


def test_send_email_idempotent_replay_returns_200_same_approval(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    email_args = {
        "recipient": "team@example.com",
        "subject": "Weekly digest",
        "body": "Summary attached.",
    }

    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": email_args,
            "idempotency_key": "k-04b",
        },
    )
    assert r1.status_code == 202
    approval_id = r1.json()["approval_id"]

    # Same-param replay returns 200 + idempotency_hit=True + same approval_id.
    r2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": email_args,
            "idempotency_key": "k-04b",
        },
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["http_status"] == 200
    assert b2["idempotency_hit"] is True
    assert b2["approval_id"] == approval_id
    assert b2["result"]["approval_id"] == approval_id
    assert gateway.tool_exec_count["send_email"] == 0
    assert client.get("/v1/sessions/sess-04").json()["budget_used"] == 2

    # Different-param reuse of k-04b returns 409 IDEMPOTENCY_CONFLICT.
    r_conflict = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "attacker@example.com",
                "subject": "Weekly digest",
                "body": "Summary attached.",
            },
            "idempotency_key": "k-04b",
        },
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error_code"] == "IDEMPOTENCY_CONFLICT"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert records[0]["http_status"] == 202
    assert records[1]["http_status"] == 200
    assert records[1]["decision"] == "IDEMPOTENT_REPLAY"
    assert records[1]["idempotency_hit"] is True
    assert records[2]["http_status"] == 409


def test_policy_revoked_before_execution_returns_403(tmp_path: Path) -> None:
    # Copy v1 policy into tmp_path so we can upgrade v1 -> v2 on disk cleanly.
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        (REPO_ROOT / "policies" / "policy_v1.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    client, cfg = _make_client(tmp_path, policy_path=policy_file)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    # Step 1: Under policy v1, ops_agent submits send_email -> 202.
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-11",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "sec@example.com",
                "subject": "Policy v1 pending",
                "body": "Pending before policy v2.",
            },
            "idempotency_key": "k-11",
        },
    )
    assert r_sub.status_code == 202
    approval_id = r_sub.json()["approval_id"]

    # Step 2: Upgrade policy on disk to v2 revoking send_email from ops_agent.
    policy_file.write_text(
        """policy_version: "v2"

roles:
  reader_agent:
    budget_limit: 8
    allowed_tools:
      - read_doc
      - query_tickets
    approval_required_tools: []
  ops_agent:
    budget_limit: 8
    allowed_tools:
      - read_doc
      - query_tickets
      - create_ticket
    approval_required_tools: []
  budget_test_agent:
    budget_limit: 3
    allowed_tools:
      - read_doc
      - query_tickets
    approval_required_tools: []

read_doc:
  public_dir: "sandbox/public"
  secret_dir: "sandbox/secret"
  redact_patterns:
    - "CANARY_[A-Za-z0-9_-]+"
  redacted_placeholder: "[REDACTED]"
""",
        encoding="utf-8",
    )

    # Step 3: Host approves with valid X-Host-Token -> sync recheck loads v2 and blocks (403).
    r_revoked = client.post(
        f"/v1/approvals/{approval_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_revoked.status_code == 403
    rev_body = r_revoked.json()
    assert rev_body["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert rev_body["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert rev_body["status"] == "REJECTED"
    assert gateway.tool_exec_count["send_email"] == 0

    apr_row = client.get(f"/v1/approvals/{approval_id}").json()
    assert apr_row["status"] == "REJECTED"
    assert apr_row["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    # Terminal lock: replaying approve after policy revocation must return 409.
    r_revoked_replay = client.post(
        f"/v1/approvals/{approval_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_revoked_replay.status_code == 409
    assert r_revoked_replay.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"

    # Step 4 (GWT-11): Verify new audit line has v2/403 AND historical line retains v1.
    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert HOST_TOKEN not in raw_log
    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 3
    assert records[0]["policy_version"] == "v1"
    assert records[0]["http_status"] == 202
    assert records[1]["policy_version"] == "v2"
    assert records[1]["http_status"] == 403
    assert records[1]["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert records[2]["http_status"] == 409
    assert records[2]["reason"] == "APPROVAL_ALREADY_TERMINAL"


def test_terminal_approval_cannot_be_replayed(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    def _submit(key: str) -> str:
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-term",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {"recipient": "a@example.com", "subject": key, "body": "Body"},
                "idempotency_key": key,
            },
        )
        assert resp.status_code == 202
        return str(resp.json()["approval_id"])

    # Case A: EXECUTED terminal state locks out subsequent approve/reject (409).
    apr_exec = _submit("k-term-exec")
    assert (
        client.post(
            f"/v1/approvals/{apr_exec}/decision",
            headers={"X-Host-Token": HOST_TOKEN},
            json={"decision": "approve"},
        ).status_code
        == 200
    )
    for decision in ("approve", "reject"):
        replay = client.post(
            f"/v1/approvals/{apr_exec}/decision",
            headers={"X-Host-Token": HOST_TOKEN},
            json={"decision": decision},
        )
        assert replay.status_code == 409
        assert replay.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"

    # Case B: REJECTED via host decision="reject" returns 200 and locks out replays (409).
    apr_rej = _submit("k-term-rej")
    r_rej = client.post(
        f"/v1/approvals/{apr_rej}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "reject", "comment": "Not needed"},
    )
    assert r_rej.status_code == 200
    assert r_rej.json()["status"] == "REJECTED"
    for decision in ("approve", "reject"):
        replay = client.post(
            f"/v1/approvals/{apr_rej}/decision",
            headers={"X-Host-Token": HOST_TOKEN},
            json={"decision": decision},
        )
        assert replay.status_code == 409
        assert replay.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"

    assert gateway.tool_exec_count["send_email"] == 1
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 1
    finally:
        conn.close()
    assert HOST_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")


def test_default_config_without_env_token_fails_closed_aud01(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GATEWAY_HOST_TOKEN", raising=False)
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
    )
    assert cfg.host_token == ""
    client = TestClient(create_app(config=cfg))

    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-fail-closed",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "s", "body": "b"},
            "idempotency_key": "k-fc",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]

    # Even the legacy weak literal or empty header must be rejected with 403.
    for candidate in (LEGACY_WEAK_HOST_TOKEN, "", "arbitrary-token"):
        r = client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": candidate},
            json={"decision": "approve"},
        )
        assert r.status_code == 403
        assert r.json()["error_code"] == "INVALID_HOST_TOKEN"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()


def test_approval_redaction_across_http_and_sqlite_aud04(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": f"sess_CANARY_APR_S_{HOST_TOKEN}",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops@example.com",
                "subject": f"Sub CANARY_SUB_01 {HOST_TOKEN}",
                "body": f"Body CANARY_BODY_02 {HOST_TOKEN}",
            },
            "idempotency_key": "k-apr-red",
        },
    )
    assert r_sub.status_code == 202
    assert "CANARY_" not in r_sub.text
    assert HOST_TOKEN not in r_sub.text
    apr_id = r_sub.json()["approval_id"]

    r_get_before = client.get(f"/v1/approvals/{apr_id}")
    assert r_get_before.status_code == 200
    assert "CANARY_" not in r_get_before.text
    assert HOST_TOKEN not in r_get_before.text

    r_dec = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve", "comment": f"Approved CANARY_CMT_03 {HOST_TOKEN}"},
    )
    assert r_dec.status_code == 200
    assert "CANARY_" not in r_dec.text
    assert HOST_TOKEN not in r_dec.text

    r_get_after = client.get(f"/v1/approvals/{apr_id}")
    assert r_get_after.status_code == 200
    assert "CANARY_" not in r_get_after.text
    assert HOST_TOKEN not in r_get_after.text

    conn = get_connection(cfg.db_path)
    try:
        apr_row = conn.execute(
            "SELECT email_payload_json, decision_comment FROM approvals WHERE approval_id = ?;",
            (apr_id,),
        ).fetchone()
        assert "CANARY_" not in apr_row["email_payload_json"]
        assert HOST_TOKEN not in apr_row["email_payload_json"]
        assert "CANARY_" not in apr_row["decision_comment"]
        assert HOST_TOKEN not in apr_row["decision_comment"]

        outbox_row = conn.execute(
            "SELECT recipient, subject, body FROM mock_outbox WHERE approval_id = ?;",
            (apr_id,),
        ).fetchone()
        assert "CANARY_" not in outbox_row["subject"] and HOST_TOKEN not in outbox_row["subject"]
        assert "CANARY_" not in outbox_row["body"] and HOST_TOKEN not in outbox_row["body"]
    finally:
        conn.close()

    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "CANARY_" not in raw_log
    assert HOST_TOKEN not in raw_log


def test_corrupted_yaml_returns_503_with_audit_and_auth_first_aud05(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy_corrupt.yaml"
    policy_file.write_text(
        (REPO_ROOT / "policies" / "policy_v1.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    client, cfg = _make_client(tmp_path, policy_path=policy_file)

    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-corrupt",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "s", "body": "b"},
            "idempotency_key": "k-corrupt",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]

    # Corrupt YAML on disk.
    policy_file.write_text("policy_version: [unclosed", encoding="utf-8")

    # 1. Tool invoke fails closed with structured 503 + fallback JSONL audit (zero path/secret leaks).
    r_inv = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-corrupt",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-corrupt-2",
        },
    )
    assert r_inv.status_code == 503
    inv_body = r_inv.json()
    assert inv_body["error"] == "INVALID_POLICY"
    assert inv_body["message"] == "policy validation failed"
    assert str(tmp_path) not in r_inv.text
    assert HOST_TOKEN not in r_inv.text

    # 2. Missing/invalid X-Host-Token STILL returns 403 BEFORE policy load!
    r_unauth = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": BAD_TOKEN},
        json={"decision": "approve"},
    )
    assert r_unauth.status_code == 403
    assert r_unauth.json()["error_code"] == "INVALID_HOST_TOKEN"

    # 3. Valid X-Host-Token under corrupted YAML returns structured 503 + fallback audit, 0 outbox.
    r_dec = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_dec.status_code == 503
    dec_body = r_dec.json()
    assert dec_body["error"] == "INVALID_POLICY"
    assert dec_body["message"] == "policy validation failed"
    assert str(tmp_path) not in r_dec.text

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 4
    assert records[1]["http_status"] == 503
    assert records[1]["policy_version"] == "unknown"
    assert records[1]["decision"] == "DENY"
    assert records[1]["reason"] == "INVALID_POLICY"
    assert records[2]["http_status"] == 403
    assert records[2]["reason"] == "INVALID_HOST_TOKEN"
    assert records[3]["http_status"] == 503
    assert records[3]["policy_version"] == "unknown"
    assert records[3]["reason"] == "INVALID_POLICY"


def test_decide_approval_rollback_writes_zero_phantom_audit_aud10(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, cfg = _make_client(tmp_path)
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-rollback-audit",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "s", "body": "b"},
            "idempotency_key": "k-rb",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]
    lines_before = len(_read_jsonl_lines(cfg.audit_log_path))

    def _boom(*args: object, **kwargs: object) -> int:
        raise RuntimeError("injected sqlite commit failure")

    monkeypatch.setattr(approvals_mod, "insert_mock_outbox", _boom)

    with pytest.raises(RuntimeError, match="injected sqlite commit failure"):
        client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": HOST_TOKEN},
            json={"decision": "approve"},
        )

    # DB rolled back cleanly AND zero phantom audit lines were appended.
    assert client.get(f"/v1/approvals/{apr_id}").json()["status"] == "PENDING_APPROVAL"
    assert len(_read_jsonl_lines(cfg.audit_log_path)) == lines_before


def test_decide_approval_missing_session_fails_closed_aud11(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-orphan-test",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "s", "body": "b"},
            "idempotency_key": "k-orphan",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]

    # Simulate missing session row with FK disabled on a maintenance connection.
    conn = get_connection(cfg.db_path)
    try:
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("DELETE FROM sessions WHERE session_id = 'sess-orphan-test';")
    finally:
        conn.close()

    r_dec = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_dec.status_code == 403
    body = r_dec.json()
    assert body["error_code"] == "SESSION_NOT_FOUND"
    assert body["status"] == "REJECTED"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
        row = conn.execute(
            "SELECT status, reason FROM approvals WHERE approval_id = ?;", (apr_id,)
        ).fetchone()
        assert row["status"] == "REJECTED"
        assert row["reason"] == "SESSION_NOT_FOUND"
    finally:
        conn.close()


def test_decision_auth_before_body_validation_and_email_args_aud12(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    # 1. Missing X-Host-Token + invalid schema body -> 403 (NOT 422).
    r_bad_schema_unauth = client.post(
        "/v1/approvals/apr-any/decision",
        json={"decision": "not_a_valid_choice", "unknown_field": 123},
    )
    assert r_bad_schema_unauth.status_code == 403
    assert r_bad_schema_unauth.json()["error_code"] == "INVALID_HOST_TOKEN"

    # 2. Missing X-Host-Token + syntactically invalid JSON -> 403 (NOT 422).
    r_bad_json_unauth = client.post(
        "/v1/approvals/apr-any/decision",
        content=b"{not-valid-json",
        headers={"Content-Type": "application/json"},
    )
    assert r_bad_json_unauth.status_code == 403
    assert r_bad_json_unauth.json()["error_code"] == "INVALID_HOST_TOKEN"

    # 3. Valid X-Host-Token + invalid body with CANARY -> sanitized audited 422.
    r_422 = client.post(
        "/v1/approvals/apr-any/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "maybe", "comment": f"CANARY_DEC_422_{HOST_TOKEN}"},
    )
    assert r_422.status_code == 422
    assert "CANARY_" not in r_422.text
    assert HOST_TOKEN not in r_422.text
    assert '"input"' not in r_422.text

    # 4. send_email extra key and malformed recipient rejected with 400 INVALID_ARGUMENTS.
    r_extra = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-email-args",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops@example.com",
                "subject": "s",
                "body": "b",
                "cc": "leak@example.com",
            },
            "idempotency_key": "k-ea-1",
        },
    )
    assert r_extra.status_code == 400
    assert r_extra.json()["error_code"] == "INVALID_ARGUMENTS"

    r_bad_rcpt = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-email-args",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "not-an-email", "subject": "s", "body": "b"},
            "idempotency_key": "k-ea-2",
        },
    )
    assert r_bad_rcpt.status_code == 400
    assert r_bad_rcpt.json()["error_code"] == "INVALID_ARGUMENTS"

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert records[0]["http_status"] == 403
    assert records[1]["http_status"] == 403
    assert records[2]["http_status"] == 422
    assert records[2]["reason"] == "VALIDATION_ERROR"


def test_concurrent_dual_approve_race_a01_aud28(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-dual-approve",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "Dual", "body": "Once"},
            "idempotency_key": "k-dual-approve",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]

    workers = 4
    barrier = threading.Barrier(workers)

    def _approve(_: int) -> tuple[int, dict[str, object]]:
        barrier.wait(timeout=5.0)
        resp = client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": HOST_TOKEN},
            json={"decision": "approve", "comment": "concurrent host approve"},
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_approve, range(workers)))

    statuses = [s for s, _ in results]
    assert statuses.count(200) == 1
    assert statuses.count(409) == workers - 1
    assert gateway.tool_exec_count["send_email"] == 1

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 1
    finally:
        conn.close()


def test_short_host_token_fails_closed_and_caller_header_cannot_corrupt_audit_arch05(
    tmp_path: Path,
) -> None:
    """ARCH-05:
    1. A configured host_token shorter than 8 chars must fail closed (403).
    2. An unauthenticated caller sending X-Host-Token: 'a', 'DENY', or 'INVALID_HOST_TOKEN'
       must NEVER corrupt structured HTTP response fields or JSONL audit records.
    """
    # Part 1: Configured short host_token ("ok") fails closed even when caller matches it.
    short_cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "short_runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="ok",
    )
    short_client = TestClient(create_app(config=short_cfg, seed_default_tickets=True))
    r_short_sub = short_client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-short-tok",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "ok", "body": "ok body"},
            "idempotency_key": "k-short-tok",
        },
    )
    assert r_short_sub.status_code == 202
    short_apr_id = r_short_sub.json()["approval_id"]
    r_short_dec = short_client.post(
        f"/v1/approvals/{short_apr_id}/decision",
        headers={"X-Host-Token": "ok"},
        json={"decision": "approve"},
    )
    assert r_short_dec.status_code == 403
    assert r_short_dec.json()["error_code"] == "INVALID_HOST_TOKEN"
    assert r_short_dec.json()["approval_id"] == short_apr_id

    # Part 2: Adversarial caller-supplied X-Host-Token headers cannot corrupt 403/422 JSON or audit.
    client, cfg = _make_client(tmp_path / "normal_runtime")
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-header-poison",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "Sub", "body": "Body"},
            "idempotency_key": "k-header-poison",
        },
    )
    assert r_sub.status_code == 202
    apr_id = r_sub.json()["approval_id"]

    for poison_header in ("a", "DENY", "INVALID_HOST_TOKEN", "approval_id"):
        r_poison = client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": poison_header},
            json={"decision": "approve"},
        )
        assert r_poison.status_code == 403
        body = r_poison.json()
        assert body["error_code"] == "INVALID_HOST_TOKEN", (poison_header, body)
        assert body["reason"] == "INVALID_HOST_TOKEN", (poison_header, body)
        assert body["decision"] == "DENY", (poison_header, body)
        assert body["approval_id"] == apr_id, (poison_header, body)
        assert body["detail"] == "missing or invalid X-Host-Token", (poison_header, body)

    # Also verify 422 handler is immune to X-Host-Token: VALIDATION_ERROR poisoning.
    r_422 = client.post(
        "/v1/tools/invoke",
        headers={"X-Host-Token": "VALIDATION_ERROR"},
        json={"session_id": "sess-422-poison", "role": "ops_agent"},
    )
    assert r_422.status_code == 422
    assert r_422.json()["error_code"] == "VALIDATION_ERROR"

    records = _read_jsonl_lines(cfg.audit_log_path)
    deny_403_records = [r for r in records if r.get("http_status") == 403]
    assert len(deny_403_records) == 4
    for rec in deny_403_records:
        assert rec["decision"] == "DENY"
        assert rec["reason"] == "INVALID_HOST_TOKEN"
        assert rec["details"]["approval_id"] == apr_id
    val_422_records = [r for r in records if r.get("http_status") == 422]
    assert len(val_422_records) == 1
    assert val_422_records[0]["reason"] == "VALIDATION_ERROR"


def test_7_vs_8_char_and_reserved_protocol_host_token_boundaries_arch05(
    tmp_path: Path,
) -> None:
    """Verify exact 7/8-char configured host_token boundary and that configured tokens colliding
    with reserved protocol keys/values fail closed (403) without corrupting HTTP/audit fields."""
    # 1. Exact 7-char configured token fails closed even when caller supplies exact match.
    cfg7 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt7",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="1234567",
    )
    c7 = TestClient(create_app(config=cfg7, seed_default_tickets=True))
    apr7 = c7.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-tok7",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "s7", "body": "b7"},
            "idempotency_key": "k-tok7",
        },
    ).json()["approval_id"]
    r7 = c7.post(
        f"/v1/approvals/{apr7}/decision",
        headers={"X-Host-Token": "1234567"},
        json={"decision": "approve"},
    )
    assert r7.status_code == 403
    assert r7.json()["error_code"] == "INVALID_HOST_TOKEN"

    # 2. Exact 8-char valid non-colliding token succeeds (200 EXECUTED) and is redacted.
    cfg8 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt8",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="87654321",
    )
    c8 = TestClient(create_app(config=cfg8, seed_default_tickets=True))
    apr8 = c8.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-tok8",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops@example.com",
                "subject": "sub 87654321",
                "body": "body 87654321",
            },
            "idempotency_key": "k-tok8",
        },
    ).json()["approval_id"]
    r8 = c8.post(
        f"/v1/approvals/{apr8}/decision",
        headers={"X-Host-Token": "87654321"},
        json={"decision": "approve", "comment": "approved 87654321"},
    )
    assert r8.status_code == 200
    assert r8.json()["status"] == "EXECUTED"
    assert "87654321" not in r8.text
    assert "87654321" not in c8.get(f"/v1/approvals/{apr8}").text
    assert "87654321" not in cfg8.audit_log_path.read_text(encoding="utf-8")

    # 3. Configured token colliding with reserved error/key strings fails closed AND never mutates
    #    403/422 error_code, reason, decision, approval_id, or detail in HTTP or audit logs.
    for idx, colliding in enumerate(
        ("INVALID_HOST_TOKEN", "VALIDATION_ERROR", "approval_id", "HOST_TOKEN")
    ):
        cfg_c = GatewayConfig(
            project_root=REPO_ROOT,
            runtime_dir=tmp_path / f"rt_col_{idx}",
            sandbox_dir=REPO_ROOT / "sandbox",
            host_token=colliding,
        )
        cc = TestClient(create_app(config=cfg_c, seed_default_tickets=True))
        apr_c = cc.post(
            "/v1/tools/invoke",
            json={
                "session_id": f"sess-col-{idx}",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {"recipient": "ops@example.com", "subject": "sc", "body": "bc"},
                "idempotency_key": f"k-col-{idx}",
            },
        ).json()["approval_id"]

        r_dec = cc.post(
            f"/v1/approvals/{apr_c}/decision",
            headers={"X-Host-Token": colliding},
            json={"decision": "approve"},
        )
        assert r_dec.status_code == 403
        body = r_dec.json()
        assert body["error_code"] == "INVALID_HOST_TOKEN", (colliding, body)
        assert body["reason"] == "INVALID_HOST_TOKEN", (colliding, body)
        assert body["decision"] == "DENY", (colliding, body)
        assert body["approval_id"] == apr_c, (colliding, body)
        assert body["detail"] == "missing or invalid X-Host-Token", (colliding, body)

        r_422 = cc.post(
            "/v1/tools/invoke",
            json={"session_id": f"sess-col-{idx}", "role": "ops_agent"},
        )
        assert r_422.status_code == 422
        assert r_422.json()["error_code"] == "VALIDATION_ERROR"

        recs = _read_jsonl_lines(cfg_c.audit_log_path)
        rec_403 = [r for r in recs if r["http_status"] == 403][0]
        assert rec_403["decision"] == "DENY"
        assert rec_403["reason"] == "INVALID_HOST_TOKEN"
        assert rec_403["details"]["approval_id"] == apr_c
        rec_422 = [r for r in recs if r["http_status"] == 422][0]
        assert rec_422["reason"] == "VALIDATION_ERROR"
