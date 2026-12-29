"""Independent production-entry regressions (no trusted_harness or model transport)."""
from dataclasses import replace
import json
import multiprocessing
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
import yaml

from src.app import create_app
from src.audit import export_committed_events
from src.config import GatewayConfig, LEGACY_WEAK_HOST_TOKEN
from src.db import get_connection, transaction
from src.gateway import GatewayService, ToolInvokeRequest
from src.approvals import ApprovalDecisionRequest
from src.policy import activate_policy, load_current_policy

ROOT = Path(__file__).resolve().parents[1]
HOST = "independent-host-credential-5286"
ALICE = "independent-reader-credential-5290"
ROTATED = "independent-reader-rotated-5291"
BOB = "independent-ops-credential-5292"
CAROL = "independent-other-ops-5293"


def config_at(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_bytes((ROOT / "policies/policy_v1.yaml").read_bytes())
    return GatewayConfig(runtime_dir=tmp_path / "runtime", policy_path=policy,
        host_token=HOST, agent_credentials={
            ALICE: {"principal_id": "alice", "role": "reader_agent", "budget_limit": 3},
            ROTATED: {"principal_id": "alice", "role": "reader_agent", "budget_limit": 3},
            BOB: {"principal_id": "bob", "role": "ops_agent", "budget_limit": 50},
            CAROL: {"principal_id": "carol", "role": "ops_agent", "budget_limit": 50},
        })


def auth(token=BOB):
    return {"Authorization": "Bearer " + token}


def payload(session="one", key="key", role="ops_agent", tool="create_ticket", arguments=None):
    return {"session_id": session, "role": role, "tool_name": tool,
            "arguments": arguments if arguments is not None else {"title": "example", "description": "test"},
            "idempotency_key": key}


def invoke(client, **kwargs):
    token = kwargs.pop("token", BOB)
    return client.post("/v1/tools/invoke", headers=auth(token), json=payload(**kwargs))


@pytest.mark.parametrize(
    "token",
    ["", "1234567", "INVALID_HOST_TOKEN", LEGACY_WEAK_HOST_TOKEN, "<set-a-local-random-host-token>"],
    # Verbose pytest node IDs are published in the course evidence.
    ids=["empty", "short", "reserved", "legacy", "placeholder"],
)
def test_startup_rejects_invalid_host(tmp_path, token):
    cfg = config_at(tmp_path)
    with pytest.raises(ValueError, match="HOST_TOKEN"):
        create_app(replace(cfg, host_token=token))
    assert not cfg.db_path.exists()


def test_startup_requires_consistent_trusted_identity_configuration(tmp_path):
    cfg = config_at(tmp_path)
    for credentials in ({}, {"short": cfg.agent_credentials[BOB]},
                        {BOB: {"principal_id": "bob", "role": "admin", "budget_limit": 1}},
                        {BOB: cfg.agent_credentials[BOB], CAROL: {"principal_id": "bob", "role": "ops_agent", "budget_limit": 100}}):
        with pytest.raises(ValueError):
            create_app(replace(cfg, agent_credentials=credentials))


def test_forgery_ownership_rotation_and_cross_session_budget(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    assert client.post("/v1/tools/invoke", json=payload()).status_code == 403
    forged = invoke(client, token=ALICE)
    assert forged.status_code == 403
    assert forged.json()["error_code"] == "ROLE_CLAIM_MISMATCH"
    good = dict(role="reader_agent", tool="query_tickets", arguments={})
    assert invoke(client, token=ALICE, **good).status_code == 200
    assert invoke(client, token=BOB, **good).status_code == 403
    assert client.get("/v1/sessions/one", headers=auth(BOB)).status_code == 403
    assert client.get("/v1/sessions/one", headers=auth(ALICE)).status_code == 200
    assert invoke(client, token=ROTATED, session="two", **good).status_code == 200
    assert invoke(client, token=ALICE, session="three", **good).status_code == 429
    assert invoke(client, token=ROTATED, session="four", **good).status_code == 429
    # Restarting the service preserves the subject budget and ownership.
    assert invoke(TestClient(create_app(cfg)), token=ROTATED, session="five", **good).status_code == 429
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT budget_used FROM principal_budgets WHERE principal_id='alice'").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded=0").fetchone()[0] == 0
    finally:
        conn.close()
    events = [json.loads(line) for line in cfg.audit_log_path.read_text().splitlines()]
    forged_event = next(event for event in events if event["reason"] == "ROLE_CLAIM_MISMATCH")
    assert forged_event["role"] == "reader_agent"
    assert forged_event["principal_id"] == "alice"
    assert forged_event["details"]["claimed_role"] == "ops_agent"


def test_ticket_and_approval_queries_enforce_owner(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    own = invoke(client, session="bob-query", tool="query_tickets", arguments={}).json()["result"]
    other = invoke(client, token=CAROL, session="carol-query", tool="query_tickets", arguments={}).json()["result"]
    assert any(t["title"] == "example" for t in own["tickets"])
    assert all(t["is_seeded"] for t in other["tickets"])
    pending = invoke(client, session="mail", tool="send_email",
        arguments={"recipient": "ops@local.test", "subject": "test", "body": "test"})
    assert pending.status_code == 202
    aid = pending.json()["approval_id"]
    assert client.get(f"/v1/approvals/{aid}", headers=auth(CAROL)).status_code == 403
    assert client.get(f"/v1/approvals/{aid}", headers=auth(BOB)).status_code == 200


def test_audit_export_failure_commit_recovery_and_deduplication(tmp_path):
    cfg = config_at(tmp_path)
    cfg.audit_log_path.mkdir(parents=True)
    client = TestClient(create_app(cfg))
    result = invoke(client)
    assert result.status_code == 200
    assert result.json()["audit_export_pending"] is True
    replay = invoke(client)
    assert replay.status_code == 200 and replay.json()["idempotency_hit"] is True
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded=0").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 2
    finally:
        conn.close()
    cfg.audit_log_path.rmdir()
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 2
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    with cfg.audit_log_path.open("ab") as stream:
        stream.write(b'{"event_id":"interrupted')
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    events = [json.loads(line) for line in cfg.audit_log_path.read_text().splitlines()]
    assert len(events) == len({e["event_id"] for e in events}) == 2


def test_audit_ledger_failure_rolls_back_business_and_diagnostics(tmp_path):
    cfg = config_at(tmp_path)
    app = create_app(cfg)
    conn = get_connection(cfg.db_path)
    conn.execute("CREATE TRIGGER unwritable_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
    conn.close()
    response = invoke(TestClient(app, raise_server_exceptions=False))
    assert response.status_code == 500
    conn = get_connection(cfg.db_path)
    try:
        for table in ("sessions", "session_owners", "principal_budgets", "idempotency_records", "audit_events"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded=0").fetchone()[0] == 0
    finally:
        conn.close()
    assert app.state.gateway.tool_exec_count["create_ticket"] == 0


def test_interrupt_after_commit_retry_has_one_side_effect(tmp_path, monkeypatch):
    import src.audit as audit_module
    cfg = config_at(tmp_path)
    gateway = GatewayService(cfg)
    request = ToolInvokeRequest(**payload())
    original_export = audit_module.export_committed_events
    def interrupted(*args):
        raise KeyboardInterrupt("process lost after SQLite commit")
    monkeypatch.setattr(audit_module, "export_committed_events", interrupted)
    with pytest.raises(KeyboardInterrupt):
        gateway.invoke_tool(request, principal=cfg.agent_credentials[BOB])
    monkeypatch.setattr(audit_module, "export_committed_events", original_export)
    status, body = GatewayService(cfg).invoke_tool(request, principal=cfg.agent_credentials[BOB])
    assert status == 200 and body["idempotency_hit"] is True
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded=0").fetchone()[0] == 1
    finally:
        conn.close()
    assert len(cfg.audit_log_path.read_text().splitlines()) == 2


def test_approval_ledger_failure_rolls_back_and_projection_failure_remains_executed(tmp_path):
    cfg = config_at(tmp_path)
    app = create_app(cfg)
    client = TestClient(app, raise_server_exceptions=False)
    submitted = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})
    aid = submitted.json()["approval_id"]
    conn = get_connection(cfg.db_path)
    conn.execute("CREATE TRIGGER unwritable_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'ledger unavailable'); END")
    conn.close()
    def decide():
        return client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
    assert decide().status_code == 500
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (aid,)).fetchone()[0] == "PENDING_APPROVAL"
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 1
        conn.execute("DROP TRIGGER unwritable_audit")
    finally:
        conn.close()
    assert app.state.gateway.tool_exec_count["send_email"] == 0
    cfg.audit_log_path.unlink()
    cfg.audit_log_path.mkdir()
    executed = decide()
    assert executed.status_code == 200
    assert executed.json()["status"] == "EXECUTED"
    assert executed.json()["audit_export_pending"] is True
    assert decide().status_code == 409
    cfg.audit_log_path.rmdir()
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 3
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox").fetchone()[0] == 1
    finally:
        conn.close()


def _waiting_worker(cfg, operation, aid, channel):
    import src.db as db_module
    gateway = GatewayService(cfg)
    channel.send(("old_policy", load_current_policy(cfg).policy_version))
    channel.recv()
    original = db_module.get_connection
    def traced(*args, **kwargs):
        conn = original(*args, **kwargs)
        def trace(sql):
            if sql.startswith("BEGIN IMMEDIATE"):
                channel.send(("waiting", None))
        conn.set_trace_callback(trace)
        return conn
    db_module.get_connection = traced
    if operation == "approval":
        result = gateway.decide_approval(aid, ApprovalDecisionRequest(decision="approve"), host_token=HOST)
    else:
        result = gateway.invoke_tool(ToolInvokeRequest(**payload(tool="send_email",
            arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})),
            principal=cfg.agent_credentials[BOB])
    channel.send(("result", result))


@pytest.mark.parametrize("operation", ["invoke", "approval"])
def test_cross_process_old_read_wait_revoke_acquire(tmp_path, operation):
    cfg = config_at(tmp_path)
    gateway = GatewayService(cfg)
    aid = None
    if operation == "approval":
        _, body = gateway.invoke_tool(ToolInvokeRequest(**payload(tool="send_email",
            arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})),
            principal=cfg.agent_credentials[BOB])
        aid = body["approval_id"]
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    proc = context.Process(target=_waiting_worker, args=(cfg, operation, aid, child))
    proc.start()
    try:
        assert parent.poll(10)
        assert parent.recv() == ("old_policy", "v1")
        with transaction(cfg.db_path):
            parent.send("start")
            assert parent.poll(10)
            assert parent.recv()[0] == "waiting"
            activate_policy(cfg, ROOT / "policies/policy_v2.yaml")
        assert parent.poll(10)
        message, (status, body) = parent.recv()
        assert message == "result"
        assert status == 403
        assert body["policy_version"] == "v2"
        assert body["error_code"] == ("POLICY_REVOKED_BEFORE_EXECUTION" if operation == "approval" else "UNAUTHORIZED_TOOL")
        proc.join(10)
        assert proc.exitcode == 0
        conn = get_connection(cfg.db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM mock_outbox").fetchone()[0] == 0
            if aid:
                assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (aid,)).fetchone()[0] == "REJECTED"
        finally:
            conn.close()
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
        parent.close()
        child.close()


def test_output_cache_latest_masking_authorization_and_approval_state(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    marker = "INTERNAL_CUSTOM_84920"
    text = f"{marker} CANARY_PRIVATE {HOST} {BOB}"
    first = invoke(client, arguments={"title": text, "description": text})
    assert first.status_code == 200 and marker in first.text
    for secret in ("CANARY_PRIVATE", HOST, BOB):
        assert secret not in first.text
    policy = yaml.safe_load(cfg.policy_path.read_text())
    policy["policy_version"] = "mask-v3"
    policy["read_doc"]["redact_patterns"].append(r"INTERNAL_CUSTOM_\d+")
    upgraded = tmp_path / "mask-v3.yaml"
    upgraded.write_text(yaml.safe_dump(policy))
    activate_policy(cfg, upgraded)
    replay = invoke(client, arguments={"title": text, "description": text})
    query = invoke(client, key="query", tool="query_tickets", arguments={})
    invalid = invoke(client, key="invalid", arguments={text: text})
    validation = client.post("/v1/tools/invoke", headers=auth(), json={marker: text})
    for response in (replay, query, invalid, validation):
        assert marker not in response.text
        assert all(s not in response.text for s in ("CANARY_PRIVATE", HOST, BOB))
    assert replay.json()["idempotency_hit"] is True
    assert replay.json()["policy_version"] == "mask-v3"
    assert replay.json()["initial_policy_version"] == "v1"
    assert invalid.status_code == 400 and validation.status_code == 422
    mail = dict(session="mail", tool="send_email", arguments={"recipient": "ops@local.test", "subject": text, "body": text})
    pending = invoke(client, **mail)
    assert pending.status_code == 202
    aid = pending.json()["approval_id"]
    decision = client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve", "comment": text})
    assert decision.status_code == 200
    current = invoke(client, **mail)
    assert current.json()["initial_receipt"]["status"] == "PENDING_APPROVAL"
    assert current.json()["result"]["status"] == "EXECUTED"
    assert current.json()["decision"] == "EXECUTED"
    lookup = client.get(f"/v1/approvals/{aid}", headers=auth())
    assert lookup.json()["status"] == "EXECUTED" and marker not in lookup.text
    activate_policy(cfg, ROOT / "policies/policy_v2.yaml")
    revoked = invoke(client, **mail)
    assert revoked.status_code == 403 and revoked.json()["error_code"] == "UNAUTHORIZED_TOOL"
    assert client.get(f"/v1/approvals/{aid}", headers=auth()).status_code == 403


def test_unexpected_exception_text_never_reaches_response_or_logs(tmp_path, monkeypatch, caplog):
    cfg = config_at(tmp_path)
    app = create_app(cfg)
    def failing_tool(*args, **kwargs):
        raise RuntimeError(f"CANARY_EXCEPTION {HOST} {BOB}")
    monkeypatch.setattr(app.state.gateway, "_step5_execute_tool", failing_tool)
    result = invoke(TestClient(app))
    assert result.status_code == 500
    assert result.json() == {"error_code": "INTERNAL_ERROR"}
    text = result.text + cfg.audit_log_path.read_text() + caplog.text
    assert all(secret not in text for secret in ("CANARY_EXCEPTION", HOST, BOB))
    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded=0").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0] == 0
    finally:
        conn.close()


def test_legacy_state_preserved_without_first_caller_takeover(tmp_path):
    from src.db import AUXILIARY_TABLES, init_db
    cfg = config_at(tmp_path)
    init_db(cfg.db_path)
    conn = get_connection(cfg.db_path)
    try:
        conn.execute("INSERT INTO sessions VALUES ('legacy', 'ops_agent', 8, 7, 'before', 'before')")
        for table in AUXILIARY_TABLES:
            conn.execute(f"DROP TABLE {table}")
    finally:
        conn.close()
    client = TestClient(create_app(cfg))
    assert invoke(client, session="legacy").status_code == 403
    assert client.get("/v1/sessions/legacy", headers=auth()).status_code == 403
    conn = get_connection(cfg.db_path)
    try:
        row = conn.execute("SELECT budget_used, created_at FROM sessions WHERE session_id='legacy'").fetchone()
        assert tuple(row) == (7, "before")
        assert conn.execute("SELECT COUNT(*) FROM session_owners WHERE session_id='legacy'").fetchone()[0] == 0
    finally:
        conn.close()


def test_dual_layer_budget_consistency_and_empty_credentials_env(tmp_path, monkeypatch):
    # Empty .env.example default must parse safely to {} and allow CLI reset.
    monkeypatch.setenv("GATEWAY_AGENT_CREDENTIALS", "")
    assert GatewayConfig().agent_credentials == {}

    cfg = config_at(tmp_path)
    good = dict(role="reader_agent", tool="query_tickets", arguments={})
    # Fill alice's reader_agent session budget (8) via 7 valid + 1 role-claim mismatch on owned session.
    # Both ALICE and ROTATED share principal_id="alice", so update both to keep principal identity consistent.
    alice_cfg = replace(
        cfg,
        agent_credentials={
            **cfg.agent_credentials,
            ALICE: {"principal_id": "alice", "role": "reader_agent", "budget_limit": 20},
            ROTATED: {"principal_id": "alice", "role": "reader_agent", "budget_limit": 20},
        },
    )
    rt = tmp_path / "rt_budget"
    client = TestClient(create_app(replace(alice_cfg, runtime_dir=rt, db_path=rt / "gateway.db", audit_log_path=rt / "audit.jsonl")))

    assert invoke(client, token=ALICE, session="s-alice", key="k0", **good).status_code == 200
    # ROLE_CLAIM_MISMATCH on owned session must charge BOTH session and principal budgets.
    mismatch = invoke(client, token=ALICE, session="s-alice", key="k-bad-role", role="ops_agent", tool="query_tickets", arguments={})
    assert mismatch.status_code == 403 and mismatch.json()["error_code"] == "ROLE_CLAIM_MISMATCH"
    # SESSION_OWNER_MISMATCH must NOT charge attacker (bob) or victim (alice).
    hijack = invoke(client, token=BOB, session="s-alice", key="k-hijack", role="ops_agent", tool="query_tickets", arguments={})
    assert hijack.status_code == 403 and hijack.json()["error_code"] == "SESSION_OWNER_MISMATCH"

    for i in range(6):
        assert invoke(client, token=ALICE, session="s-alice", key=f"k-{i+1}", **good).status_code == 200
    # Session is now at 8/8; repeated 429s must NOT keep draining alice's principal budget.
    assert invoke(client, token=ALICE, session="s-alice", key="k-over-1", **good).status_code == 429
    assert invoke(client, token=ALICE, session="s-alice", key="k-over-2", **good).status_code == 429

    conn = get_connection(rt / "gateway.db", read_only=True)
    try:
        sess_used = conn.execute("SELECT budget_used FROM sessions WHERE session_id='s-alice'").fetchone()[0]
        alice_used = conn.execute("SELECT budget_used FROM principal_budgets WHERE principal_id='alice'").fetchone()[0]
        bob_row = conn.execute("SELECT budget_used FROM principal_budgets WHERE principal_id='bob'").fetchone()
        assert sess_used == 8
        assert alice_used == 8
        assert (bob_row[0] if bob_row is not None else 0) == 0
    finally:
        conn.close()

    # Empty GATEWAY_AGENT_CREDENTIALS allows CLI reset and --help cleanly.
    from src.cli import main as cli_main
    assert cli_main(["--help"]) == 0
    assert cli_main(["--runtime-dir", str(tmp_path / "empty_env_rt"), "--policy-path", str(cfg.policy_path), "reset"]) == 0
