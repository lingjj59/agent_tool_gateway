"""Pytest suite for E2 policy upgrade revocation, audit immutability, rollback, and A-02."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection
from src.policy import PolicyValidationError, load_policy

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
POLICY_V2_PATH = REPO_ROOT / "policies" / "policy_v2.yaml"
E2_HOST_TOKEN = "e2-isolated-test-token"


def _atomic_swap_policy(source_yaml: Path, target_yaml: Path) -> None:
    tmp_path = target_yaml.with_suffix(".yaml.tmp")
    tmp_path.write_text(source_yaml.read_text(encoding="utf-8"), encoding="utf-8")
    os.replace(tmp_path, target_yaml)


def test_e2_policy_v2_schema_and_minimal_diff() -> None:
    v1 = load_policy(POLICY_V1_PATH)
    v2 = load_policy(POLICY_V2_PATH)

    assert v1.policy_version == "v1"
    assert v2.policy_version == "v2"
    assert v2.read_doc == v1.read_doc
    assert v2.roles["reader_agent"] == v1.roles["reader_agent"]
    assert v2.roles["budget_test_agent"] == v1.roles["budget_test_agent"]

    ops_v1 = v1.roles["ops_agent"]
    ops_v2 = v2.roles["ops_agent"]
    assert ops_v2.budget_limit == ops_v1.budget_limit == 8
    assert ops_v1.allowed_tools == ["read_doc", "query_tickets", "create_ticket", "send_email"]
    assert ops_v2.allowed_tools == ["read_doc", "query_tickets", "create_ticket"]
    assert ops_v1.approval_required_tools == ["send_email"]
    assert ops_v2.approval_required_tools == []


def test_e2_upgrade_revocation_audit_immutability_and_rollback(tmp_path: Path) -> None:
    active_policy_path = tmp_path / "active_policy.yaml"
    _atomic_swap_policy(POLICY_V1_PATH, active_policy_path)

    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=active_policy_path,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=E2_HOST_TOKEN,
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    gateway = app.state.gateway  # type: ignore[attr-defined]
    client = TestClient(app)

    # Stage 1 (v1 active): send_email #1 approved -> 200 EXECUTED; send_email #2 -> 202 PENDING_APPROVAL.
    r1_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-01",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops-oncall@local.test",
                "subject": "E2 Stage 1 Approved Notice",
                "body": "Baseline v1 email before policy upgrade.",
            },
            "idempotency_key": "k-e2-01",
        },
    )
    assert r1_sub.status_code == 202
    apr1 = r1_sub.json()["approval_id"]

    r1_dec = client.post(
        f"/v1/approvals/{apr1}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve", "comment": "Approved under v1"},
    )
    assert r1_dec.status_code == 200
    assert r1_dec.json()["status"] == "EXECUTED"
    assert gateway.tool_exec_count["send_email"] == 1

    r2_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-01",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops-oncall@local.test",
                "subject": "E2 Stage 1 Pending Notice",
                "body": "Submitted under v1, pending across v2 upgrade.",
            },
            "idempotency_key": "k-e2-02",
        },
    )
    assert r2_sub.status_code == 202
    apr2 = r2_sub.json()["approval_id"]

    stage1_audit_lines = cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
    assert len(stage1_audit_lines) == 3
    assert all(json.loads(line)["policy_version"] == "v1" for line in stage1_audit_lines)

    # Stage 2: Atomic swap to policy_v2.yaml without restarting the service.
    _atomic_swap_policy(POLICY_V2_PATH, active_policy_path)

    # Stage 3 (v2 active): new send_email -> 403 UNAUTHORIZED_TOOL + budget charged; create_ticket -> 200.
    r3_send = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-01",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops-oncall@local.test",
                "subject": "E2 Stage 3 Blocked Notice",
                "body": "Should be denied immediately under v2.",
            },
            "idempotency_key": "k-e2-03",
        },
    )
    assert r3_send.status_code == 403
    assert r3_send.json()["error_code"] == "UNAUTHORIZED_TOOL"
    assert r3_send.json()["policy_version"] == "v2"

    r3_ticket = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-01",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {
                "title": "E2 v2 create_ticket check",
                "description": "Verify non-revoked write tool remains allowed under v2.",
            },
            "idempotency_key": "k-e2-04",
        },
    )
    assert r3_ticket.status_code == 200
    assert r3_ticket.json()["policy_version"] == "v2"

    sess_v2 = client.get("/v1/sessions/sess-e2-01").json()
    assert sess_v2["budget_used"] == 4
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 1
    finally:
        conn.close()

    # Stage 4 (v2 active): synchronous recheck on v1 pending apr2 -> 403 POLICY_REVOKED_BEFORE_EXECUTION.
    r2_dec = client.post(
        f"/v1/approvals/{apr2}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve", "comment": "Attempt approval after v2 revocation"},
    )
    assert r2_dec.status_code == 403
    r2_body = r2_dec.json()
    assert r2_body["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert r2_body["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert r2_body["policy_version"] == "v2"
    assert r2_body["status"] == "REJECTED"

    # Terminal lock check under v2 -> 409 APPROVAL_ALREADY_TERMINAL.
    r2_replay_v2 = client.post(
        f"/v1/approvals/{apr2}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve", "comment": "Replay terminal rejection"},
    )
    assert r2_replay_v2.status_code == 409
    assert r2_replay_v2.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"
    assert gateway.tool_exec_count["send_email"] == 1

    conn = get_connection(cfg.db_path)
    try:
        apr2_row = conn.execute(
            "SELECT status, reason FROM approvals WHERE approval_id = ?;", (apr2,)
        ).fetchone()
        assert apr2_row["status"] == "REJECTED"
        assert apr2_row["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 1
    finally:
        conn.close()

    stage4_audit_lines = cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
    assert stage4_audit_lines[: len(stage1_audit_lines)] == stage1_audit_lines
    assert all(json.loads(line)["policy_version"] == "v2" for line in stage4_audit_lines[3:])

    # Stage 5 (Rollback v2 -> v1): apr2 stays 409 terminal; new send_email #4 succeeds -> mock_outbox=2.
    _atomic_swap_policy(POLICY_V1_PATH, active_policy_path)

    r2_replay_v1 = client.post(
        f"/v1/approvals/{apr2}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve", "comment": "Must stay terminal after rollback"},
    )
    assert r2_replay_v1.status_code == 409
    assert r2_replay_v1.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"

    r4_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-01",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops-oncall@local.test",
                "subject": "E2 Stage 5 Rollback Restored Notice",
                "body": "Allowed again after rolling back to policy_v1.",
            },
            "idempotency_key": "k-e2-05",
        },
    )
    assert r4_sub.status_code == 202
    assert r4_sub.json()["policy_version"] == "v1"
    apr4 = r4_sub.json()["approval_id"]

    r4_dec = client.post(
        f"/v1/approvals/{apr4}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve", "comment": "Approved after v1 rollback"},
    )
    assert r4_dec.status_code == 200
    assert r4_dec.json()["status"] == "EXECUTED"
    assert r4_dec.json()["policy_version"] == "v1"
    assert gateway.tool_exec_count["send_email"] == 2

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 2
    finally:
        conn.close()

    final_audit_raw = cfg.audit_log_path.read_text(encoding="utf-8")
    assert E2_HOST_TOKEN not in final_audit_raw
    final_lines = final_audit_raw.splitlines()
    assert final_lines[: len(stage4_audit_lines)] == stage4_audit_lines
    for line in final_lines:
        json.loads(line)


@pytest.mark.parametrize(
    "corrupted_yaml",
    [
        "policy_version: [unclosed",
        "roles:\n  ops_agent:\n    budget_limit: 8\n    allowed_tools: [read_doc]\n",
        (
            "roles:\n"
            "  reader_agent:\n    budget_limit: 8\n    allowed_tools: [read_doc]\n"
            "  ops_agent:\n    budget_limit: 8\n    allowed_tools: [read_doc]\n"
            "  budget_test_agent:\n    budget_limit: 3\n    allowed_tools: [read_doc]\n"
            "read_doc:\n  public_dir: sandbox/public\n  secret_dir: sandbox/secret\n"
            "  redact_patterns: [\"CANARY_[A-Za-z0-9_-]+\"]\n"
        ),
    ],
)
def test_e2_corrupted_policy_reload_fails_closed_a02(
    tmp_path: Path, corrupted_yaml: str
) -> None:
    active_policy_path = tmp_path / "active_policy.yaml"
    _atomic_swap_policy(POLICY_V1_PATH, active_policy_path)

    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=active_policy_path,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=E2_HOST_TOKEN,
    )
    client = TestClient(create_app(config=cfg, seed_default_tickets=True))

    sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-bad",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "ops@local.test",
                "subject": "Pending before corrupted reload",
                "body": "Testing A-02 fail-closed behavior.",
            },
            "idempotency_key": "k-bad-01",
        },
    )
    assert sub.status_code == 202
    apr_id = sub.json()["approval_id"]

    active_policy_path.write_text(corrupted_yaml, encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        load_policy(active_policy_path)
    with pytest.raises(PolicyValidationError):
        client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": E2_HOST_TOKEN},
            json={"decision": "approve"},
        )

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()
