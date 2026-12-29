"""Pytest suite for E2 policy upgrade revocation, audit immutability, rollback, corrupted YAML 503, and concurrency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import pytest

from eval.e2_drill import run_e2_drill
from eval.trusted_harness import create_app
from src.cli import main as cli_main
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
            '  redact_patterns: ["CANARY_[A-Za-z0-9_-]+"]\n'
        ),
    ],
)
def test_e2_corrupted_policy_reload_fails_closed_a02(
    tmp_path: Path, corrupted_yaml: str, capsys: pytest.CaptureFixture[str]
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
    client = TestClient(
        create_app(config=cfg, seed_default_tickets=True),
        raise_server_exceptions=False,
    )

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

    # 1. /v1/tools/invoke returns structured 503 INVALID_POLICY + writes JSONL audit entry.
    inv_bad = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-bad",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-bad-02",
        },
    )
    assert inv_bad.status_code == 503
    assert inv_bad.json()["error_code"] == "INVALID_POLICY"

    # 2. /v1/approvals/{id}/decision with wrong token still returns 403 BEFORE policy validation.
    dec_unauth = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": "wrong-token"},
        json={"decision": "approve"},
    )
    assert dec_unauth.status_code == 403
    assert dec_unauth.json()["error_code"] == "INVALID_HOST_TOKEN"

    # 3. /v1/approvals/{id}/decision with valid token returns structured 503 INVALID_POLICY + audit.
    dec_bad = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": E2_HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert dec_bad.status_code == 503
    assert dec_bad.json()["error_code"] == "INVALID_POLICY"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()

    audit_events = [
        json.loads(line)
        for line in cfg.audit_log_path.read_text(encoding="utf-8").splitlines()
    ]
    inv_503_events = [
        e for e in audit_events if e["http_status"] == 503 and e["reason"] == "INVALID_POLICY"
    ]
    assert len(inv_503_events) == 2

    # 4. Unknown masking rules must refuse output rather than degrade to CANARY-only.
    for command in ("replay", "inspect"):
        rc = cli_main(["--runtime-dir", str(cfg.runtime_dir), "--policy-path",
                       str(active_policy_path), command])
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out == ""
        assert "output refused" in captured.err

    # Preserve the recovery/read-only/count assertions after restoring valid rules.
    _atomic_swap_policy(POLICY_V1_PATH, active_policy_path)
    rc_replay = cli_main(
        [
            "--project-root",
            str(REPO_ROOT),
            "--runtime-dir",
            str(cfg.runtime_dir),
            "--policy-path",
            str(active_policy_path),
            "replay",
        ]
    )
    assert rc_replay == 0
    replay_out = json.loads(capsys.readouterr().out)
    assert replay_out["count"] == len(audit_events)

    rc_inspect = cli_main(
        [
            "--project-root",
            str(REPO_ROOT),
            "--runtime-dir",
            str(cfg.runtime_dir),
            "--policy-path",
            str(active_policy_path),
            "inspect",
            "--approval-id",
            apr_id,
        ]
    )
    assert rc_inspect == 0
    inspect_out = json.loads(capsys.readouterr().out)
    assert inspect_out["table_counts"]["approvals"] == 1
    assert inspect_out["table_counts"]["mock_outbox"] == 0


def test_e2_idempotent_replay_across_v1_to_v2_revocation(tmp_path: Path) -> None:
    """Step 3 role authorization MUST beat Step 4 idempotency replay when v2 revokes send_email."""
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

    payload = {
        "session_id": "sess-e2-idem-rev",
        "role": "ops_agent",
        "tool_name": "send_email",
        "arguments": {
            "recipient": "ops@local.test",
            "subject": "Idempotent Across Revocation",
            "body": "Initial v1 submission.",
        },
        "idempotency_key": "k-idem-rev-1",
    }
    r1 = client.post("/v1/tools/invoke", json=payload)
    assert r1.status_code == 202

    _atomic_swap_policy(POLICY_V2_PATH, active_policy_path)

    r2 = client.post("/v1/tools/invoke", json=payload)
    assert r2.status_code == 403
    assert r2.json()["error_code"] == "UNAUTHORIZED_TOOL"
    assert r2.json()["policy_version"] == "v2"
    assert client.get("/v1/sessions/sess-e2-idem-rev").json()["budget_used"] == 2


def test_e2_policy_v2_budget_limit_reduction_enforced_immediately_on_existing_session(
    tmp_path: Path,
) -> None:
    """Lowering budget_limit in policy_v2 MUST apply immediately to already-created sessions."""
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

    for i in range(1, 4):
        r = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-shrink",
                "role": "ops_agent",
                "tool_name": "query_tickets",
                "arguments": {},
                "idempotency_key": f"k-shrink-{i}",
            },
        )
        assert r.status_code == 200
    assert client.get("/v1/sessions/sess-e2-shrink").json()["budget_used"] == 3

    low_budget_v2 = tmp_path / "low_budget_v2.yaml"
    low_budget_v2.write_text(
        POLICY_V2_PATH.read_text(encoding="utf-8").replace(
            "  ops_agent:\n    budget_limit: 8",
            "  ops_agent:\n    budget_limit: 2",
        ),
        encoding="utf-8",
    )
    _atomic_swap_policy(low_budget_v2, active_policy_path)

    r_blocked = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2-shrink",
            "role": "ops_agent",
            "tool_name": "query_tickets",
            "arguments": {},
            "idempotency_key": "k-shrink-4",
        },
    )
    assert r_blocked.status_code == 429
    assert r_blocked.json()["error_code"] == "BUDGET_EXCEEDED"

    sess = client.get("/v1/sessions/sess-e2-shrink").json()
    assert sess["budget_limit"] == 2
    assert sess["budget_used"] == 3
    assert sess["budget_remaining"] == 0


def test_e2_concurrent_policy_swap_vs_approve(tmp_path: Path) -> None:
    """Concurrent atomic v1->v2 swap vs host approvals never produces 500 or partial state."""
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
    client = TestClient(app, raise_server_exceptions=False)

    approval_ids: list[str] = []
    for i in range(1, 7):
        sub = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-conc",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops@local.test",
                    "subject": f"Concurrent E2 #{i}",
                    "body": "Racing approval vs policy swap.",
                },
                "idempotency_key": f"k-conc-{i}",
            },
        )
        assert sub.status_code == 202
        approval_ids.append(sub.json()["approval_id"])

    barrier = threading.Barrier(len(approval_ids) + 1)

    def _swap_worker() -> tuple[str, int, dict[str, object]]:
        barrier.wait(timeout=5.0)
        _atomic_swap_policy(POLICY_V2_PATH, active_policy_path)
        return ("swap", 0, {})

    def _approve_worker(apr_id: str) -> tuple[str, int, dict[str, object]]:
        barrier.wait(timeout=5.0)
        resp = client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers={"X-Host-Token": E2_HOST_TOKEN},
            json={"decision": "approve", "comment": "Concurrent host decision"},
        )
        return (apr_id, resp.status_code, resp.json())

    with ThreadPoolExecutor(max_workers=len(approval_ids) + 1) as pool:
        futs = [pool.submit(_swap_worker)] + [
            pool.submit(_approve_worker, aid) for aid in approval_ids
        ]
        results = [f.result() for f in futs]

    approve_results = [r for r in results if r[0] != "swap"]
    assert len(approve_results) == 6
    ok_count = 0
    for apr_id, status_code, body in approve_results:
        assert status_code in (200, 403)
        if status_code == 200:
            ok_count += 1
            assert body["status"] == "EXECUTED"
            assert body["policy_version"] == "v1"
        else:
            assert body["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"
            assert body["status"] == "REJECTED"
            assert body["policy_version"] == "v2"

    conn = get_connection(cfg.db_path)
    try:
        outbox_cnt = conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0]
    finally:
        conn.close()
    assert outbox_cnt == ok_count == gateway.tool_exec_count["send_email"]


def test_e2_drill_runner_smoke(tmp_path: Path) -> None:
    out_dir = tmp_path / "e2_smoke"
    res = run_e2_drill(output_dir=out_dir, run_id="e2-pytest-smoke", run_pytest=False)
    manifest = res["manifest"]
    assert manifest["target_version"] == "v0.2"
    assert manifest["evidence_source"] == "local_runner"
    assert manifest["evidence_strength"] == "OBSERVED"
    assert isinstance(manifest["git_dirty"], bool)
    stage6 = res["snapshot"]["stage6_activate_policy_drill"]
    assert stage6["initial_inspect_policy_version"] == "v1"
    assert stage6["activated_policy_version"] == "v2"
    assert stage6["inspect_policy_version_with_corrupt_disk_yaml"] == "v2"
    assert stage6["replay_exit_code_with_corrupt_disk_yaml"] == 0
    assert stage6["pending_approval_revoked_status"] == 403
    assert stage6["rollback_activated_policy_version"] == "v1"
    assert stage6["post_rollback_inspect_policy_version"] == "v1"
    assert stage6["unactivated_corrupt_yaml_cli_inspect_exit_code"] == 1
    assert stage6["unactivated_corrupt_yaml_cli_replay_exit_code"] == 1
    for fname in ("audit.jsonl", "policy-diff.patch", "sqlite-snapshot.json", "manifest.json"):
        raw = (out_dir / fname).read_text(encoding="utf-8")
        assert "/Users/" not in raw
        assert "e2-drill-isolated-token" not in raw
