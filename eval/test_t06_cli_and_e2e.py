"""End-to-end and CLI regression suite for T-06 (`v0.1` baseline)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

from fastapi.testclient import TestClient
import uvicorn
import yaml

from eval.trusted_harness import create_app
from src.config import GatewayConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_TOKEN = "t06-cli-host-token-secret"
BAD_TOKEN = "t06-wrong-host-token"


def _run_cli(
    cfg: GatewayConfig,
    args: list[str],
    *,
    env_overrides: dict[str, str | None] | None = None,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GATEWAY_HOST_TOKEN"] = cfg.host_token
    env.pop("GATEWAY_CALLER_HOST_TOKEN", None)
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
        input=stdin_text,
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

    # 1. Plaintext --host-token argv flag is removed and rejected (AUD-01).
    res_argv_flag = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve", "--host-token", BAD_TOKEN],
    )
    assert res_argv_flag.returncode == 2
    assert "--host-token" in res_argv_flag.stderr

    # 2. Setting ONLY GATEWAY_HOST_TOKEN without caller token fails (no self-comparison, AUD-01).
    res_no_caller = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve"],
    )
    assert res_no_caller.returncode == 1
    assert json.loads(res_no_caller.stdout)["error_code"] == "INVALID_HOST_TOKEN"
    assert HOST_TOKEN not in res_no_caller.stdout

    # 3. Unset GATEWAY_HOST_TOKEN fails closed even if caller provides a token.
    res_unset_server = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve"],
        env_overrides={"GATEWAY_HOST_TOKEN": None, "GATEWAY_CALLER_HOST_TOKEN": BAD_TOKEN},
    )
    assert res_unset_server.returncode == 1
    assert json.loads(res_unset_server.stdout)["error_code"] == "INVALID_HOST_TOKEN"

    # 4. Mismatched --host-token-stdin -> exit 1, forged token never echoed or logged.
    res_wrong_stdin = _run_cli(
        cfg,
        ["decide", "--approval-id", approval_id, "--decision", "approve", "--host-token-stdin"],
        stdin_text=BAD_TOKEN + "\n",
    )
    assert res_wrong_stdin.returncode == 1
    assert json.loads(res_wrong_stdin.stdout)["error_code"] == "INVALID_HOST_TOKEN"
    assert BAD_TOKEN not in res_wrong_stdin.stdout
    assert BAD_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")

    # 5. Matching caller token via --host-token-stdin -> exit 0, EXECUTED, mock_outbox = 1.
    res_ok = _run_cli(
        cfg,
        [
            "decide",
            "--approval-id",
            approval_id,
            "--decision",
            "approve",
            "--comment",
            "CLI OK",
            "--host-token-stdin",
        ],
        stdin_text=HOST_TOKEN + "\n",
    )
    assert res_ok.returncode == 0, res_ok.stderr
    ok_data = json.loads(res_ok.stdout)
    assert ok_data["status"] == "EXECUTED"
    assert HOST_TOKEN not in res_ok.stdout
    assert HOST_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")

    # 6. cli inspect --approval-id without --table scopes to approvals + mock_outbox (AUD-14).
    res_inspect_scoped = _run_cli(cfg, ["inspect", "--approval-id", approval_id])
    assert res_inspect_scoped.returncode == 0
    scoped_data = json.loads(res_inspect_scoped.stdout)
    assert set(scoped_data["tables"].keys()) == {"approvals", "mock_outbox"}
    assert scoped_data["table_counts"] == {"approvals": 1, "mock_outbox": 1}

    # 7. Matching caller token via GATEWAY_CALLER_HOST_TOKEN also works in local mode.
    r_sub2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-decide",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "b@example.com", "subject": "CLI2", "body": "Env caller"},
            "idempotency_key": "k-cli-decide-2",
        },
    )
    assert r_sub2.status_code == 202
    apr2 = r_sub2.json()["approval_id"]
    res_ok_env = _run_cli(
        cfg,
        ["decide", "--approval-id", apr2, "--decision", "reject", "--comment", "Rejected via env"],
        env_overrides={"GATEWAY_CALLER_HOST_TOKEN": HOST_TOKEN},
    )
    assert res_ok_env.returncode == 0, res_ok_env.stderr
    assert json.loads(res_ok_env.stdout)["status"] == "REJECTED"


def test_cli_decide_api_url_mode_aud01(tmp_path: Path) -> None:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=HOST_TOKEN,
    )
    app = create_app(config=cfg)

    # Pick an available ephemeral port on 127.0.0.1 and launch real uvicorn in background thread.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn test server failed to start"

    try:
        api_url = f"http://127.0.0.1:{port}"
        client = TestClient(app)
        r_sub = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-api-cli",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {"recipient": "ops@example.com", "subject": "HTTP CLI", "body": "Hi"},
                "idempotency_key": "k-api-cli",
            },
        )
        assert r_sub.status_code == 202
        apr_id = r_sub.json()["approval_id"]

        # Wrong token over --api-url -> 403 -> exit 1.
        res_bad = _run_cli(
            cfg,
            [
                "decide",
                "--api-url",
                api_url,
                "--approval-id",
                apr_id,
                "--decision",
                "approve",
                "--host-token-stdin",
            ],
            env_overrides={
                "GATEWAY_HOST_TOKEN": None,
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "ALL_PROXY": "http://127.0.0.1:1",
            },
            stdin_text=BAD_TOKEN + "\n",
        )
        assert res_bad.returncode == 1
        assert json.loads(res_bad.stdout)["error_code"] == "INVALID_HOST_TOKEN"

        # Valid token over --api-url -> 200 EXECUTED -> exit 0 (even with dead proxy env set).
        res_ok = _run_cli(
            cfg,
            [
                "decide",
                "--api-url",
                api_url,
                "--approval-id",
                apr_id,
                "--decision",
                "approve",
                "--comment",
                "Remote OK",
                "--host-token-stdin",
            ],
            env_overrides={
                "GATEWAY_HOST_TOKEN": None,
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "ALL_PROXY": "http://127.0.0.1:1",
            },
            stdin_text=HOST_TOKEN + "\n",
        )
        assert res_ok.returncode == 0, res_ok.stderr
        assert json.loads(res_ok.stdout)["status"] == "EXECUTED"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_cli_nel_replay_corrupted_policy_readonly_db_and_reset_inode_aud02_aud05_aud10_aud14(
    tmp_path: Path,
) -> None:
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
    assert _run_cli(cfg, ["reset"]).returncode == 0
    inode_before = cfg.db_path.stat().st_ino

    client = TestClient(create_app(config=cfg, seed_default_tickets=False))
    nel_title = f"NEL\u0085payload CANARY_CLI_01 {HOST_TOKEN}"
    r_ct = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-resilience",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": nel_title, "description": "line\u0085split"},
            "idempotency_key": "k-nel-cli",
        },
    )
    assert r_ct.status_code == 200

    # 1. AUD-02: cli replay exits 0 with U+0085 NEL payload as 1 single JSONL record.
    res_replay = _run_cli(cfg, ["replay"])
    assert res_replay.returncode == 0, res_replay.stderr
    replay_data = json.loads(res_replay.stdout)
    assert replay_data["count"] == 1
    assert "CANARY_CLI_01" not in res_replay.stdout
    assert HOST_TOKEN not in res_replay.stdout

    # 2. Unavailable current masking rules must fail closed without printing data.
    policy_file.write_text("policy_version: [corrupted", encoding="utf-8")
    res_replay_bad_yaml = _run_cli(cfg, ["replay"])
    assert res_replay_bad_yaml.returncode == 1
    assert res_replay_bad_yaml.stdout == ""
    assert "output refused" in res_replay_bad_yaml.stderr
    assert "CANARY_CLI_01" not in res_replay_bad_yaml.stdout
    assert HOST_TOKEN not in res_replay_bad_yaml.stdout

    res_inspect_bad_yaml = _run_cli(cfg, ["inspect"])
    assert res_inspect_bad_yaml.returncode == 1
    assert res_inspect_bad_yaml.stdout == ""
    assert "output refused" in res_inspect_bad_yaml.stderr

    # 3. Restore the policy and preserve the read-only chmod 444 DB check.
    policy_file.write_text((REPO_ROOT / "policies/policy_v1.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(cfg.db_path, 0o444)
    try:
        res_inspect_ro = _run_cli(cfg, ["inspect"])
        assert res_inspect_ro.returncode == 0, res_inspect_ro.stderr
        assert json.loads(res_inspect_ro.stdout)["table_counts"]["sessions"] == 1
    finally:
        os.chmod(cfg.db_path, 0o644)

    # 4. AUD-14: cli reset clears tables transactionally without unlinking/replacing DB inode.
    res_reset = _run_cli(cfg, ["reset"])
    assert res_reset.returncode == 0, res_reset.stderr
    assert cfg.db_path.stat().st_ino == inode_before
    assert json.loads(_run_cli(cfg, ["inspect"]).stdout)["table_counts"]["sessions"] == 0

    # 5. AUD-14: Installed console scripts exist and run cleanly.
    venv_bin = Path(sys.executable).parent
    for script_name in ("agent-tool-gateway", "gateway-evaluator"):
        script_path = venv_bin / script_name
        assert script_path.exists(), f"missing installed script {script_path}"
        res_help = subprocess.run(
            [str(script_path), "--help"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        assert res_help.returncode == 0, res_help.stderr


def test_cli_output_with_7_vs_8_char_and_reserved_host_token_arch05(tmp_path: Path) -> None:
    """Verify CLI replay, inspect, and decide honor 7/8-char & reserved-token collision guards
    without corrupting protocol keys or error codes."""
    # 1. Reserved colliding configured token ("INVALID_HOST_TOKEN"): cli decide fails closed (403)
    #    and cli replay/inspect output preserves exact protocol fields unmutated.
    cfg_col = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt_cli_col",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="INVALID_HOST_TOKEN",
    )
    client_col = TestClient(create_app(config=cfg_col, seed_default_tickets=True))
    apr_col = client_col.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-col",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "S", "body": "B"},
            "idempotency_key": "k-cli-col",
        },
    ).json()["approval_id"]

    res_dec_col = _run_cli(
        cfg_col,
        ["decide", "--approval-id", apr_col, "--decision", "approve", "--host-token-stdin"],
        stdin_text="INVALID_HOST_TOKEN\n",
    )
    assert res_dec_col.returncode == 1
    dec_body = json.loads(res_dec_col.stdout)
    assert dec_body["error_code"] == "INVALID_HOST_TOKEN"
    assert dec_body["reason"] == "INVALID_HOST_TOKEN"
    assert dec_body["approval_id"] == apr_col

    res_rep_col = _run_cli(cfg_col, ["replay"])
    assert res_rep_col.returncode == 0, res_rep_col.stderr
    rep_events = json.loads(res_rep_col.stdout)["events"]
    assert any(ev["reason"] == "INVALID_HOST_TOKEN" for ev in rep_events)

    res_ins_col = _run_cli(cfg_col, ["inspect", "--approval-id", apr_col])
    assert res_ins_col.returncode == 0, res_ins_col.stderr
    assert json.loads(res_ins_col.stdout)["tables"]["approvals"][0]["status"] == "PENDING_APPROVAL"

    # 2. Exact 7-char token fails closed in cli decide; 8-char valid token succeeds & redacts.
    cfg7 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt_cli_7",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="1234567",
    )
    c7 = TestClient(create_app(config=cfg7, seed_default_tickets=True))
    apr7 = c7.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-7",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "S7", "body": "B7"},
            "idempotency_key": "k-cli-7",
        },
    ).json()["approval_id"]
    res_dec_7 = _run_cli(
        cfg7,
        ["decide", "--approval-id", apr7, "--decision", "approve", "--host-token-stdin"],
        stdin_text="1234567\n",
    )
    assert res_dec_7.returncode == 1
    assert json.loads(res_dec_7.stdout)["error_code"] == "INVALID_HOST_TOKEN"

    cfg8 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt_cli_8",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="87654321",
    )
    c8 = TestClient(create_app(config=cfg8, seed_default_tickets=True))
    apr8 = c8.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-cli-8",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "ops@example.com", "subject": "S 87654321", "body": "B"},
            "idempotency_key": "k-cli-8",
        },
    ).json()["approval_id"]
    res_dec_8 = _run_cli(
        cfg8,
        ["decide", "--approval-id", apr8, "--decision", "approve", "--host-token-stdin"],
        stdin_text="87654321\n",
    )
    assert res_dec_8.returncode == 0, res_dec_8.stderr
    assert json.loads(res_dec_8.stdout)["status"] == "EXECUTED"
    assert "87654321" not in res_dec_8.stdout
    res_ins_8 = _run_cli(cfg8, ["inspect", "--approval-id", apr8])
    assert res_ins_8.returncode == 0
    assert "87654321" not in res_ins_8.stdout
    res_rep_8 = _run_cli(cfg8, ["replay"])
    assert res_rep_8.returncode == 0
    assert "87654321" not in res_rep_8.stdout
