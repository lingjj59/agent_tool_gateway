"""Pytest suite for T-05 `send_email` approval isolation, sync policy recheck, and `mock_outbox`."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.app import create_app
from src.config import GatewayConfig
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
