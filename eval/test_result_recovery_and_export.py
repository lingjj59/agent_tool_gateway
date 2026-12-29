"""Production-entry regressions for CLI masking, committed exports and read-only recovery."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest
import yaml

from eval.test_security_boundaries import ROOT, HOST, ALICE, BOB, CAROL, auth, config_at, invoke, payload
from src.app import create_app
from src.approvals import ApprovalDecisionRequest
from src.audit import AuditLogger, export_committed_events
from src.cli import main as cli_main
from src.db import get_connection
from src.gateway import GatewayService, ToolInvokeRequest
from src.policy import activate_policy, load_current_policy


def _cli(cfg, *args):
    env = dict(os.environ, GATEWAY_HOST_TOKEN=cfg.host_token,
               GATEWAY_AGENT_CREDENTIALS=json.dumps(cfg.agent_credentials))
    return subprocess.run([sys.executable, "-m", "src.cli", "--project-root", str(cfg.project_root),
        "--runtime-dir", str(cfg.runtime_dir), "--policy-path", str(cfg.policy_path), *args],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=15)


def _lookup(client, session="one", key="key", token=BOB):
    return client.get(f"/v1/sessions/{session}/results", params={"idempotency_key": key}, headers=auth(token))


def _snapshot(cfg):
    conn = get_connection(cfg.db_path, read_only=True)
    try:
        return {table: [tuple(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                for table in ("sessions", "session_owners", "principal_budgets", "tickets",
                              "approvals", "mock_outbox", "idempotency_records", "audit_events")}
    finally:
        conn.close()


def _add_mask_policy(cfg, tmp_path, marker):
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "mask-recovery-v3"
    policy["read_doc"]["redact_patterns"].append(marker)
    path = tmp_path / "mask-policy.yaml"
    path.write_text(yaml.safe_dump(policy))
    return path


def test_cli_activated_rules_survive_deleted_bootstrap(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    marker = "INTERNAL_RECOVERY_79426"
    created = invoke(client, arguments={"title": marker, "description": marker})
    assert created.status_code == 200 and marker in created.text
    assert marker in cfg.audit_log_path.read_text()
    activate_policy(cfg, _add_mask_policy(cfg, tmp_path, marker))
    cfg.policy_path.unlink()
    inspect = _cli(cfg, "inspect", "--table", "tickets")
    replay = _cli(cfg, "replay")
    for result in (inspect, replay):
        assert result.returncode == 0, result.stderr
        assert marker not in result.stdout
        assert "[REDACTED]" in result.stdout
    tickets = json.loads(inspect.stdout)["tables"]["tickets"]
    assert next(t for t in tickets if not t["is_seeded"])["title"] == "[REDACTED]"
    events = json.loads(replay.stdout)["events"]
    assert len(events) == 2
    assert events[0]["details"]["arguments"]["title"] == "[REDACTED]"
    assert marker in cfg.audit_log_path.read_text()  # Historical bytes were not rewritten.


@pytest.mark.parametrize("failure", ["invalid_active", "missing_bootstrap", "unreadable_database"])
def test_cli_policy_failure_refuses_output_without_weaker_fallback(tmp_path, capsys, monkeypatch, failure):
    import src.cli as cli_module
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    if failure == "invalid_active":
        activate_policy(cfg, cfg.policy_path)
        conn = get_connection(cfg.db_path)
        conn.execute("UPDATE active_policy SET policy_json = '{'")
        conn.close()
    elif failure == "missing_bootstrap":
        cfg.policy_path.unlink()
    else:
        def unavailable(_):
            raise sqlite3.OperationalError("policy read failed")
        monkeypatch.setattr(cli_module, "load_current_policy", unavailable)
    for command in ("inspect", "replay"):
        rc = cli_main(["--runtime-dir", str(cfg.runtime_dir), "--policy-path", str(cfg.policy_path), command])
        output = capsys.readouterr()
        assert rc == 1
        assert output.out == ""
        assert "output refused" in output.err
        assert "example" not in output.err


def _broken_export(monkeypatch, error_type=sqlite3.OperationalError):
    import src.audit as audit_module
    import src.db as db_module
    original_export = audit_module.export_committed_events
    original_connection = db_module.get_connection
    def broken(db_path, log_path):
        # Fault in the real export's SQLite read, strictly after the business commit.
        assert db_module.current_connection(db_path) is None
        def connection(path, *, read_only=False):
            if read_only:
                raise error_type("export reader unavailable")
            return original_connection(path, read_only=read_only)
        with monkeypatch.context() as patch:
            patch.setattr(db_module, "get_connection", connection)
            return original_export(db_path, log_path)
    monkeypatch.setattr(audit_module, "export_committed_events", broken)
    return original_export


@pytest.mark.parametrize("error_type", [sqlite3.OperationalError, sqlite3.DatabaseError, sqlite3.IntegrityError])
def test_committed_tool_export_sqlite_error_keeps_success_and_retry_deduplicates(tmp_path, monkeypatch, error_type):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    exporter = _broken_export(monkeypatch, error_type)
    first = invoke(client)
    replay = invoke(client)
    assert first.status_code == replay.status_code == 200
    assert first.json()["audit_export_pending"] is replay.json()["audit_export_pending"] is True
    assert replay.json()["idempotency_hit"] is True
    assert first.json()["result"]["ticket_id"] == replay.json()["result"]["ticket_id"]
    snap = _snapshot(cfg)
    assert len([t for t in snap["tickets"] if not t[5]]) == 1
    assert len(snap["idempotency_records"]) == 1
    assert len(snap["audit_events"]) == 2
    assert exporter(cfg.db_path, cfg.audit_log_path) == 2
    assert exporter(cfg.db_path, cfg.audit_log_path) == 0
    events = [json.loads(line) for line in cfg.audit_log_path.read_text().splitlines()]
    assert len(events) == len({e["event_id"] for e in events}) == 2


def test_committed_approval_export_sqlite_error_stays_executed(tmp_path, monkeypatch):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    pending = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})
    aid = pending.json()["approval_id"]
    exporter = _broken_export(monkeypatch)
    executed = client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
    assert executed.status_code == 200
    assert executed.json()["status"] == "EXECUTED" and executed.json()["audit_export_pending"] is True
    terminal = client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
    assert terminal.status_code == 409
    assert len(_snapshot(cfg)["mock_outbox"]) == 1
    assert exporter(cfg.db_path, cfg.audit_log_path) == 2
    assert exporter(cfg.db_path, cfg.audit_log_path) == 0


@pytest.mark.parametrize("operation", ["invoke", "approval"])
def test_post_commit_read_connection_outage_does_not_turn_success_into_http_500(tmp_path, monkeypatch, operation):
    import src.db as db_module
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    aid = None
    if operation == "approval":
        pending = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})
        aid = pending.json()["approval_id"]
    original = db_module.get_connection
    def unavailable_read(path, *, read_only=False):
        if read_only:
            raise sqlite3.OperationalError("all post-commit readers unavailable")
        return original(path, read_only=read_only)
    with monkeypatch.context() as patch:
        patch.setattr(db_module, "get_connection", unavailable_read)
        if operation == "invoke":
            result = invoke(client)
        else:
            result = client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
    assert result.status_code == 200
    assert result.json()["audit_export_pending"] is True
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 1
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    snapshot = _snapshot(cfg)
    if operation == "invoke":
        assert len([t for t in snapshot["tickets"] if not t[5]]) == 1
    else:
        assert len(snapshot["mock_outbox"]) == 1
        assert result.json()["status"] == "EXECUTED"


def test_standalone_committed_audit_and_activation_report_pending(tmp_path, monkeypatch, capsys):
    cfg = config_at(tmp_path)
    GatewayService(cfg)
    exporter = _broken_export(monkeypatch)
    event = AuditLogger(cfg.audit_log_path, db_path=cfg.db_path).log_event(
        request_id="one", session_id="one", role="ops_agent", tool_name="create_ticket",
        policy_version="v1", http_status=200, decision="ALLOW", reason="OK")
    assert event["audit_export_pending"] is True
    activation = activate_policy(cfg, ROOT / "policies/policy_v2.yaml")
    assert activation == "v2" and activation.audit_export_pending is True
    assert load_current_policy(cfg).policy_version == "v2"
    rc = cli_main(["--runtime-dir", str(cfg.runtime_dir), "--policy-path", str(cfg.policy_path),
                   "activate-policy", "--source", str(ROOT / "policies/policy_v1.yaml")])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"policy_version": "v1", "audit_export_pending": True}
    assert exporter(cfg.db_path, cfg.audit_log_path) == 3
    assert exporter(cfg.db_path, cfg.audit_log_path) == 0


def test_explicit_export_command_reports_sqlite_error_and_recovers(tmp_path, monkeypatch, capsys):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    before = _snapshot(cfg)
    with monkeypatch.context() as patch:
        _broken_export(patch)
        assert cli_main(["--runtime-dir", str(cfg.runtime_dir), "export-audit"]) == 1
    assert json.loads(capsys.readouterr().out) == {"command": "export-audit", "audit_export_pending": True}
    assert cli_main(["--runtime-dir", str(cfg.runtime_dir), "export-audit"]) == 0
    assert json.loads(capsys.readouterr().out) == {"exported": 0}
    assert _snapshot(cfg) == before


@pytest.mark.parametrize("operation", ["invoke", "approval", "activation", "audit"])
def test_transaction_sqlite_error_is_not_swallowed_or_exported(tmp_path, monkeypatch, operation):
    import src.audit as audit_module
    cfg = config_at(tmp_path)
    service = GatewayService(cfg)
    aid = None
    if operation == "approval":
        _, result = service.invoke_tool(ToolInvokeRequest(**payload(tool="send_email",
            arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})), principal=cfg.agent_credentials[BOB])
        aid = result["approval_id"]
    before = _snapshot(cfg)
    conn = get_connection(cfg.db_path)
    conn.execute("CREATE TRIGGER deny_ledger BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'ledger unavailable'); END")
    conn.close()
    calls = []
    monkeypatch.setattr(audit_module, "export_committed_events", lambda *args: calls.append(args))
    with pytest.raises(sqlite3.Error, match="ledger unavailable"):
        if operation == "invoke":
            service.invoke_tool(ToolInvokeRequest(**payload()), principal=cfg.agent_credentials[BOB])
        elif operation == "approval":
            service.decide_approval(aid, ApprovalDecisionRequest(decision="approve"), host_token=HOST)
        elif operation == "activation":
            activate_policy(cfg, ROOT / "policies/policy_v2.yaml")
        else:
            AuditLogger(cfg.audit_log_path, db_path=cfg.db_path).log_event(
                request_id="fail", session_id="one", role="ops_agent", tool_name="create_ticket",
                policy_version="v1", http_status=200, decision="ALLOW", reason="OK")
    assert _snapshot(cfg) == before
    assert calls == []
    assert load_current_policy(cfg).policy_version == "v1"


def _last_slot_config(tmp_path, **overrides):
    cfg = config_at(tmp_path)
    policy = yaml.safe_load(cfg.policy_path.read_text())
    policy["roles"]["ops_agent"]["budget_limit"] = 1
    cfg.policy_path.write_text(yaml.safe_dump(policy))
    credentials = {token: dict(p) for token, p in cfg.agent_credentials.items()}
    credentials[BOB]["budget_limit"] = 1
    return replace(cfg, agent_credentials=credentials, **overrides)


def test_final_budget_commit_lost_response_restart_lookup_only_one_effect(tmp_path, monkeypatch):
    import src.audit as audit_module
    cfg = _last_slot_config(tmp_path)
    service = GatewayService(cfg)
    def interrupted(*args):
        raise KeyboardInterrupt("response lost after commit")
    with monkeypatch.context() as patch:
        patch.setattr(audit_module, "export_committed_events", interrupted)
        with pytest.raises(KeyboardInterrupt):
            service.invoke_tool(ToolInvokeRequest(**payload()), principal=cfg.agent_credentials[BOB])
    before = _snapshot(cfg)
    assert before["sessions"][0][3] == 1
    assert before["principal_budgets"][0][1] == 1
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 429
    before_lookup = _snapshot(cfg)
    def never_execute(*args, **kwargs):
        raise AssertionError("lookup must not execute a tool")
    monkeypatch.setattr(client.app.state.gateway, "_step5_execute_tool", never_execute)
    original = json.loads(before["idempotency_records"][0][6])
    recovered = _lookup(client)
    assert recovered.status_code == 200
    assert recovered.json()["result"] == original["result"]
    assert recovered.json()["result_lookup"] is True
    assert recovered.json()["original_http_status"] == 200
    assert _lookup(client, token=CAROL).status_code == 403
    assert client.get("/v1/sessions/one/results", params={"idempotency_key": "key"}).status_code == 403
    assert _snapshot(cfg) == before_lookup  # Business, execution budgets and event ledger are read-only.
    assert client.app.state.gateway.tool_exec_count["create_ticket"] == 0
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    assert len(_snapshot(cfg)["idempotency_records"]) == 1
    assert len([t for t in _snapshot(cfg)["tickets"] if not t[5]]) == 1


@pytest.mark.parametrize("decision, expected, outboxes", [("approve", "EXECUTED", 1), ("reject", "REJECTED", 0)])
def test_exhausted_budget_approval_lookup_distinguishes_receipt_and_live_state(tmp_path, decision, expected, outboxes):
    cfg = _last_slot_config(tmp_path)
    client = TestClient(create_app(cfg))
    pending = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})
    assert pending.status_code == 202
    receipt = _lookup(client)
    assert receipt.status_code == 200 and receipt.json()["original_http_status"] == 202
    assert receipt.json()["initial_receipt"]["status"] == receipt.json()["result"]["status"] == "PENDING_APPROVAL"
    aid = pending.json()["approval_id"]
    assert client.post(f"/v1/approvals/{aid}/decision", headers={"X-Host-Token": HOST}, json={"decision": decision}).status_code == 200
    restarted = TestClient(create_app(cfg))
    before = _snapshot(cfg)
    current = _lookup(restarted)
    assert current.status_code == 200
    assert current.json()["initial_receipt"]["status"] == "PENDING_APPROVAL"
    assert current.json()["result"]["status"] == current.json()["decision"] == expected
    assert _snapshot(cfg) == before
    assert len(before["mock_outbox"]) == outboxes
    assert len(before["approvals"]) == len(before["idempotency_records"]) == 1
    assert _lookup(restarted, token=ALICE).status_code == 403


def test_lookup_obeys_current_permissions_masking_and_policy_unavailability(tmp_path):
    cfg = _last_slot_config(tmp_path)
    client = TestClient(create_app(cfg))
    marker = "PRIVATE_RESULT_21874"
    assert invoke(client, arguments={"title": marker, "description": marker}).status_code == 200
    activate_policy(cfg, _add_mask_policy(cfg, tmp_path, marker))
    cfg.policy_path.unlink()
    masked = _lookup(client)
    assert masked.status_code == 200 and marker not in masked.text
    assert masked.json()["policy_version"] == "mask-recovery-v3"
    assert masked.json()["initial_policy_version"] == "v1"
    credentials = {token: dict(p) for token, p in cfg.agent_credentials.items()}
    credentials[BOB]["role"] = "reader_agent"
    downgraded = TestClient(create_app(replace(cfg, agent_credentials=credentials)))
    assert _lookup(downgraded).status_code == 403
    revoked = load_current_policy(cfg).model_dump()
    revoked["policy_version"] = "revoke-ticket"
    revoked["roles"]["ops_agent"]["allowed_tools"].remove("create_ticket")
    policy_path = tmp_path / "revoke.yaml"
    policy_path.write_text(yaml.safe_dump(revoked))
    activate_policy(cfg, policy_path)
    denied = _lookup(client)
    assert denied.status_code == 403 and denied.json()["error_code"] == "UNAUTHORIZED_TOOL"
    conn = get_connection(cfg.db_path)
    conn.execute("UPDATE active_policy SET policy_json = '{'")
    conn.close()
    unavailable = _lookup(client)
    assert unavailable.status_code == 503
    assert unavailable.json() == {"error_code": "INVALID_POLICY"}


def test_result_query_rate_limit_is_separate_persistent_and_shared(tmp_path, monkeypatch):
    import src.gateway as gateway_module
    clock = [1000.0]
    monkeypatch.setattr(gateway_module, "_result_query_now", lambda: clock[0])
    cfg = _last_slot_config(tmp_path, result_query_limit=2, result_query_window_seconds=60)
    rotated = "independent-ops-rotated-lookup-7750"
    credentials = dict(cfg.agent_credentials, **{rotated: dict(cfg.agent_credentials[BOB])})
    cfg = replace(cfg, agent_credentials=credentials)
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    before = _snapshot(cfg)
    assert _lookup(client).status_code == 200
    assert _lookup(client, key="not-found", token=rotated).status_code == 404
    restarted = TestClient(create_app(cfg))
    limited = _lookup(restarted, token=rotated)
    assert limited.status_code == 429
    assert limited.json()["error_code"] == "RESULT_QUERY_RATE_EXCEEDED"
    assert limited.headers["retry-after"] == "60"
    assert _lookup(restarted, session="another-session").status_code == 429
    assert _snapshot(cfg) == before
    clock[0] = 1061.0
    assert _lookup(restarted).status_code == 200
    assert _snapshot(cfg) == before


def test_missing_key_and_foreign_session_probes_count_against_lookup_limit(tmp_path):
    cfg = _last_slot_config(tmp_path, result_query_limit=2)
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    assert _lookup(client, session="foreign").status_code == 403
    assert client.get("/v1/sessions/one/results", headers=auth()).status_code == 400
    assert _lookup(client).status_code == 429


def test_lookup_limit_serializes_across_independent_service_instances(tmp_path):
    cfg = _last_slot_config(tmp_path, result_query_limit=3)
    clients = [TestClient(create_app(cfg)), TestClient(create_app(cfg))]
    assert invoke(clients[0]).status_code == 200
    before = _snapshot(cfg)
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(lambda index: _lookup(clients[index % 2]), range(6)))
    assert sorted(r.status_code for r in responses) == [200, 200, 200, 429, 429, 429]
    assert _snapshot(cfg) == before


def test_document_lookup_rechecks_resource_and_denies_unverifiable_legacy_record(tmp_path):
    cfg = _last_slot_config(tmp_path)
    sandbox = tmp_path / "sandbox"
    (sandbox / "public").mkdir(parents=True)
    (sandbox / "secret").mkdir()
    (sandbox / "public/doc.txt").write_text("Historical authorized document")
    cfg = replace(cfg, sandbox_dir=sandbox)
    client = TestClient(create_app(cfg))
    assert invoke(client, tool="read_doc", arguments={"path": "doc.txt"}).status_code == 200
    assert _lookup(client).status_code == 200
    original = load_current_policy(cfg).model_dump()
    changed = json.loads(json.dumps(original))
    changed["policy_version"] = "new-public-root"
    changed["read_doc"]["public_dir"] = "sandbox/public/alternative"
    (sandbox / "public/alternative").mkdir()
    (sandbox / "public/alternative/doc.txt").write_text("Different resource")
    path = tmp_path / "root-change.yaml"
    path.write_text(yaml.safe_dump(changed))
    activate_policy(cfg, path)
    denied = _lookup(client)
    assert denied.status_code == 403 and denied.json()["error_code"] == "PATH_ACCESS_DENIED"
    path.write_text(yaml.safe_dump(original))
    activate_policy(cfg, path)
    conn = get_connection(cfg.db_path)
    conn.execute("UPDATE idempotency_records SET authorization_json = NULL")
    conn.close()
    unverifiable = _lookup(client)
    assert unverifiable.status_code == 503 and unverifiable.json()["error_code"] == "RESULT_RESOURCE_UNVERIFIED"


def test_lookup_rate_configuration_is_validated(tmp_path):
    cfg = config_at(tmp_path)
    for limit in (0, -1, True, 0.5):
        with pytest.raises(ValueError):
            replace(cfg, result_query_limit=limit)
    for window in (0, -1, float("inf"), float("nan"), True):
        with pytest.raises(ValueError):
            replace(cfg, result_query_window_seconds=window)


def test_lookup_preserves_opaque_session_and_idempotency_identifiers(tmp_path):
    from urllib.parse import quote
    cfg = _last_slot_config(tmp_path)
    client = TestClient(create_app(cfg))
    session, key = "session/segment", "opaque/key ? # 字符"
    first = invoke(client, session=session, key=key)
    assert first.status_code == 200
    response = client.get(f"/v1/sessions/{quote(session, safe='')}/results", params={"idempotency_key": key}, headers=auth())
    assert response.status_code == 200
    assert response.json()["result"] == first.json()["result"]


def test_additive_migration_preserves_existing_committed_result(tmp_path):
    from src.db import SCHEMA_SQL
    cfg = config_at(tmp_path)
    cfg.runtime_dir.mkdir(parents=True)
    conn = get_connection(cfg.db_path)
    legacy_schema = SCHEMA_SQL.replace("    authorization_json TEXT,\n", "")
    assert legacy_schema != SCHEMA_SQL
    conn.executescript(legacy_schema)
    conn.execute("INSERT INTO sessions VALUES ('legacy', 'ops_agent', 8, 8, 'before', 'before')")
    conn.execute("INSERT INTO session_owners VALUES ('legacy', 'bob')")
    conn.execute("INSERT INTO principal_budgets VALUES ('bob', 50)")
    body = {"policy_version": "v1", "result": {"ticket_id": 718, "title": "Existing record"}, "http_status": 200}
    conn.execute("INSERT INTO idempotency_records (session_id, idempotency_key, tool_name, params_hash, http_status, response_json, created_at) "
                 "VALUES ('legacy', 'old-key', 'create_ticket', 'old-hash', 200, ?, 'before')", (json.dumps(body),))
    conn.close()
    client = TestClient(create_app(cfg, seed_default_tickets=False))
    response = _lookup(client, session="legacy", key="old-key")
    assert response.status_code == 200 and response.json()["result"] == body["result"]
    snapshot = _snapshot(cfg)
    assert snapshot["sessions"][0][3] == 8
    assert snapshot["principal_budgets"][0][1] == 50
    assert snapshot["idempotency_records"][0][-1] is None
    assert snapshot["tickets"] == snapshot["mock_outbox"] == []
