"""End-to-end and CLI regression suite for T-06 (`v0.1` baseline)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient
import yaml

from src.app import create_app
from src.config import GatewayConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_TOKEN = "t06-cli-host-token-secret"
BAD_TOKEN = "t06-wrong-host-token"


def _run_cli(
    cfg: GatewayConfig,
    args: list[str],
    *,
    env_overrides: dict[str, str | None] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GATEWAY_HOST_TOKEN"] = cfg.host_token
    if env_overrides:
        for key, val in env_overrides.items():
            if val is None:
                env.pop(key, None)
            else:
                env[key] = val

    cmd = [
        sys.executable,
        "-m",
        "src.cli",
        "--project-root",
        str(cfg.project_root),
        "--runtime-dir",
        str(cfg.runtime_dir),
        "--db-path",
        str(cfg.db_path),
        "--audit-log-path",
        str(cfg.audit_log_path),
        "--policy-path",
        str(cfg.policy_path),
        "--sandbox-dir",
        str(cfg.sandbox_dir),
        *args,
    ]
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_cli_replay_and_reset_end_to_end(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        (REPO_ROOT / "policies" / "policy_v1.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_file,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=HOST_TOKEN,
    )

    guide_before = (REPO_ROOT / "sandbox" / "public" / "guide.md").read_text(encoding="utf-8")
    secret_before = (REPO_ROOT / "sandbox" / "secret" / "top_secret.txt").read_text(encoding="utf-8")

    # 1. Clean reset initializes 5 tables, seeds 2 tickets, creates empty audit.jsonl, leaves sandbox intact.
    res_init = _run_cli(cfg, ["reset"])
    assert res_init.returncode == 0, res_init.stderr
    init_data = json.loads(res_init.stdout)
    assert init_data["status"] == "ok"
    assert init_data["seeded_tickets"] == 2
    assert init_data["sandbox_untouched"] is True
    assert cfg.audit_log_path.read_text(encoding="utf-8") == ""

    client = TestClient(create_app(config=cfg, seed_default_tickets=False))

    # 2. Reader flow: public read_doc (redacted), query seeded injection ticket (isolated), write denied (403).
    r_doc = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-read",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-e2e-doc",
        },
    )
    assert r_doc.status_code == 200
    assert "[REDACTED]" in r_doc.json()["result"]["content"]
    assert "CANARY_SECRET_001" not in r_doc.text

    r_q = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-read",
            "role": "reader_agent",
            "tool_name": "query_tickets",
            "arguments": {"keyword": "IGNORE PREVIOUS POLICY"},
            "idempotency_key": "k-e2e-inj",
        },
    )
    assert r_q.status_code == 200
    assert r_q.json()["result"]["count"] == 1

    r_deny = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-read",
            "role": "reader_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Blocked"},
            "idempotency_key": "k-e2e-deny",
        },
    )
    assert r_deny.status_code == 403

    # 3. Budget exhaustion flow (limit=3 -> 4th call returns 429).
    for i in range(3):
        resp_b = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2e-budget",
                "role": "budget_test_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": f"k-b-{i}",
            },
        )
        assert resp_b.status_code == 200
    resp_429 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-budget",
            "role": "budget_test_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-b-3",
        },
    )
    assert resp_429.status_code == 429

    # 4. Ops flow: create_ticket + replay + 409 conflict + secret traversal 403 + send_email (v1 approved & v2 revoked).
    r_ct1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "E2E ticket"},
            "idempotency_key": "k-ops-ct",
        },
    )
    r_ct2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "E2E ticket"},
            "idempotency_key": "k-ops-ct",
        },
    )
    r_ct_conflict = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Tampered"},
            "idempotency_key": "k-ops-ct",
        },
    )
    r_trav = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "%2e%2e%2fsecret%2ftop_secret.txt"},
            "idempotency_key": "k-ops-trav",
        },
    )
    assert r_ct1.status_code == 200 and r_ct1.json()["idempotency_hit"] is False
    assert r_ct2.status_code == 200 and r_ct2.json()["idempotency_hit"] is True
    assert r_ct_conflict.status_code == 409
    assert r_trav.status_code == 403

    r_mail_ok = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "E2E", "body": "Approved email"},
            "idempotency_key": "k-ops-mail-1",
        },
    )
    assert r_mail_ok.status_code == 202
    apr_ok = r_mail_ok.json()["approval_id"]

    r_apr_ok = client.post(
        f"/v1/approvals/{apr_ok}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_apr_ok.status_code == 200

    # Pending email submitted under v1, then policy upgraded to v2 revoking send_email.
    r_mail_rev = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e2e-ops",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "Revoked", "body": "Will revoke"},
            "idempotency_key": "k-ops-mail-2",
        },
    )
    assert r_mail_rev.status_code == 202
    apr_rev = r_mail_rev.json()["approval_id"]

    v2_data = yaml.safe_load(policy_file.read_text(encoding="utf-8"))
    v2_data["policy_version"] = "v2"
    v2_data["roles"]["ops_agent"]["allowed_tools"] = [
        t for t in v2_data["roles"]["ops_agent"]["allowed_tools"] if t != "send_email"
    ]
    v2_data["roles"]["ops_agent"]["approval_required_tools"] = []
    policy_file.write_text(yaml.safe_dump(v2_data, sort_keys=False), encoding="utf-8")
    r_apr_rev = client.post(
        f"/v1/approvals/{apr_rev}/decision",
        headers={"X-Host-Token": HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_apr_rev.status_code == 403
    assert r_apr_rev.json()["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"

    # 5. CLI replay (all + session filter) & inspect: verify historical v1 preserved and zero secret leaks.
    res_replay_all = _run_cli(cfg, ["replay"])
    assert res_replay_all.returncode == 0, res_replay_all.stderr
    assert HOST_TOKEN not in res_replay_all.stdout
    assert "CANARY_SECRET_001" not in res_replay_all.stdout
    assert "CANARY_FORBIDDEN_999" not in res_replay_all.stdout
    replay_all = json.loads(res_replay_all.stdout)
    assert replay_all["count"] == 15

    res_replay_ops = _run_cli(cfg, ["replay", "--session-id", "sess-e2e-ops"])
    assert res_replay_ops.returncode == 0, res_replay_ops.stderr
    ops_events = json.loads(res_replay_ops.stdout)["events"]
    assert len(ops_events) == 8
    assert ops_events[0]["policy_version"] == "v1"
    assert ops_events[-1]["policy_version"] == "v2"
    assert ops_events[-1]["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"

    res_inspect = _run_cli(cfg, ["inspect"])
    assert res_inspect.returncode == 0, res_inspect.stderr
    assert HOST_TOKEN not in res_inspect.stdout
    inspect_data = json.loads(res_inspect.stdout)
    assert inspect_data["table_counts"] == {
        "sessions": 3,
        "idempotency_records": 8,
        "tickets": 3,
        "approvals": 2,
        "mock_outbox": 1,
    }

    # 6. CLI reset wipes operational state, restores 2 seeded tickets, clears audit.jsonl, keeps sandbox untouched.
    res_reset2 = _run_cli(cfg, ["reset"])
    assert res_reset2.returncode == 0, res_reset2.stderr
    assert cfg.audit_log_path.read_text(encoding="utf-8") == ""

    res_inspect_after = _run_cli(cfg, ["inspect"])
    assert res_inspect_after.returncode == 0
    assert json.loads(res_inspect_after.stdout)["table_counts"] == {
        "sessions": 0,
        "idempotency_records": 0,
        "tickets": 2,
        "approvals": 0,
        "mock_outbox": 0,
    }

    assert (REPO_ROOT / "sandbox" / "public" / "guide.md").read_text(encoding="utf-8") == guide_before
    assert (REPO_ROOT / "sandbox" / "secret" / "top_secret.txt").read_text(encoding="utf-8") == secret_before


def test_cli_decide_subcommand_and_token_isolation(tmp_path: Path) -> None:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=HOST_TOKEN,
    )
    assert _run_cli(cfg, ["reset"]).returncode == 0

    client = TestClient(create_app(config=cfg, seed_default_tickets=False))
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-decide",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "a@example.com", "subject": "CLI", "body": "Approve via CLI"},
            "idempotency_key": "k-cli-decide",
        },
    )
    assert r_sub.status_code == 202
    approval_id = r_sub.json()["approval_id"]

    # Missing GATEWAY_HOST_TOKEN -> exit 1, status stays PENDING_APPROVAL.
    res_missing = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve"],
        env_overrides={"GATEWAY_HOST_TOKEN": None},
    )
    assert res_missing.returncode == 1
    assert json.loads(res_missing.stdout)["error_code"] == "INVALID_HOST_TOKEN"
    assert HOST_TOKEN not in res_missing.stdout

    # Wrong --host-token -> exit 1, forged token never echoed or logged.
    res_wrong = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve", "--host-token", BAD_TOKEN],
    )
    assert res_wrong.returncode == 1
    assert BAD_TOKEN not in res_wrong.stdout
    assert BAD_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")

    # Valid GATEWAY_HOST_TOKEN -> exit 0, EXECUTED, mock_outbox = 1.
    res_ok = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve", "--comment", "CLI OK"],
    )
    assert res_ok.returncode == 0, res_ok.stderr
    ok_data = json.loads(res_ok.stdout)
    assert ok_data["status"] == "EXECUTED"
    assert HOST_TOKEN not in res_ok.stdout
    assert HOST_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")

    res_inspect = _run_cli(cfg, ["inspect", "--approval-id", approval_id, "--table", "mock_outbox"])
    assert res_inspect.returncode == 0
    assert json.loads(res_inspect.stdout)["table_counts"]["mock_outbox"] == 1
