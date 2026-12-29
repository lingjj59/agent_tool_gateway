"""Regression coverage for all cache exits, malformed projections and final CLI output."""
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient
import httpx
import pytest
import yaml

from eval.test_security_boundaries import ROOT, HOST, BOB, auth, config_at, invoke, payload
from eval.test_result_recovery_and_export import _lookup, _snapshot
from src.app import create_app
from src.audit import AuditExportError, AuditLogger, export_committed_events
from src.cli import main as cli_main
from src.db import get_connection
from src.gateway import GatewayService, ToolInvokeRequest
from src.policy import activate_policy, load_current_policy


def _doc_client(tmp_path, route):
    cfg = config_at(tmp_path)
    sandbox = tmp_path / "sandbox"
    (sandbox / "public/alternative").mkdir(parents=True)
    (sandbox / "secret").mkdir()
    (sandbox / "public/doc.txt").write_text("Historical document content")
    (sandbox / "public/alternative/doc.txt").write_text("Newly authorized document content")
    cfg = replace(cfg, sandbox_dir=sandbox)
    def no_semantic_review_for_read(*args):
        raise AssertionError("read_doc must not enter the write-tool semantic reviewer")
    client = TestClient(create_app(cfg, semantic_review_hook=no_semantic_review_for_read if route == "pre_review" else None))
    first = invoke(client, tool="read_doc", arguments={"path": "doc.txt"})
    assert first.status_code == 200
    assert first.json()["result"]["content"] == "Historical document content"
    return cfg, client


def _cached_read(client, route):
    return _lookup(client) if route == "lookup" else invoke(client, tool="read_doc", arguments={"path": "doc.txt"})


@pytest.mark.parametrize("route", ["normal", "pre_review", "lookup"])
@pytest.mark.parametrize("case", ["directory_changed", "missing_hash", "invalid_context"])
def test_every_cache_exit_rechecks_current_resource_and_preserves_budget_semantics(tmp_path, route, case):
    cfg, client = _doc_client(tmp_path, route)
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "resource-policy-upgrade"
    if case == "directory_changed":
        policy["read_doc"]["public_dir"] = "sandbox/public/alternative"
    source = tmp_path / "upgraded.yaml"
    source.write_text(yaml.safe_dump(policy))
    activate_policy(cfg, source)
    if case != "directory_changed":
        conn = get_connection(cfg.db_path)
        conn.execute("UPDATE idempotency_records SET authorization_json = ?", (None if case == "missing_hash" else "[]",))
        conn.close()
    before = _snapshot(cfg)
    response = _cached_read(client, route)
    assert response.status_code == (403 if case == "directory_changed" else 503)
    assert response.json()["error_code"] == ("PATH_ACCESS_DENIED" if case == "directory_changed" else "RESULT_RESOURCE_UNVERIFIED")
    assert "Historical document content" not in response.text
    assert "Newly authorized document content" not in response.text
    assert client.app.state.gateway.tool_exec_count["read_doc"] == 1
    after = _snapshot(cfg)
    assert after["idempotency_records"] == before["idempotency_records"]
    if route == "lookup":
        assert after == before
    else:
        assert after["sessions"][0][3] == before["sessions"][0][3] + 1
        assert after["principal_budgets"][0][1] == before["principal_budgets"][0][1] + 1
        assert len(after["audit_events"]) == len(before["audit_events"]) + 1
        assert json.loads(after["audit_events"][-1][2])["http_status"] == response.status_code
    if case == "directory_changed":
        fresh = invoke(client, key="fresh", tool="read_doc", arguments={"path": "doc.txt"})
        assert fresh.status_code == 200
        assert fresh.json()["result"]["content"] == "Newly authorized document content"


@pytest.mark.parametrize("route", ["normal", "pre_review", "lookup"])
def test_cache_authorization_uses_resource_identity_instead_of_version_equality(tmp_path, route):
    cfg, client = _doc_client(tmp_path, route)
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "same-resource-new-policy"
    source = tmp_path / "same-resource.yaml"
    source.write_text(yaml.safe_dump(policy))
    activate_policy(cfg, source)
    response = _cached_read(client, route)
    assert response.status_code == 200
    assert response.json()["result"]["content"] == "Historical document content"
    assert client.app.state.gateway.tool_exec_count["read_doc"] == 1


def _seed_event(cfg):
    return AuditLogger(cfg.audit_log_path, db_path=cfg.db_path).log_event(
        request_id="setup", session_id="setup", role="ops_agent", tool_name="create_ticket",
        policy_version="v1", http_status=200, decision="ALLOW", reason="OK")


BAD_EVENTS = ["null", "array", "string", "number", "empty_object", "missing_id", "null_id", "array_id",
              "object_id", "numeric_id", "boolean_id", "empty_id", "whitespace_id", "status_string",
              "status_bool", "details_array", "missing_reason", "unknown_id", "changed_content", "duplicate_id",
              "duplicate_json_member", "nonfinite_number", "null_without_newline"]


def _malformed_event(case, event):
    value = dict(event)
    if case == "null" or case == "null_without_newline":
        value = None
    elif case == "array":
        value = [event]
    elif case == "string":
        value = "not an audit object"
    elif case == "number":
        value = 42
    elif case == "empty_object":
        value = {}
    elif case == "missing_id":
        value.pop("event_id")
    elif case.endswith("_id") and case not in {"unknown_id", "duplicate_id"}:
        value["event_id"] = {"null_id": None, "array_id": [], "object_id": {}, "numeric_id": 5,
                             "boolean_id": True, "empty_id": "", "whitespace_id": "id with spaces"}[case]
    elif case == "status_string":
        value["http_status"] = "200"
    elif case == "status_bool":
        value["http_status"] = True
    elif case == "details_array":
        value["details"] = []
    elif case == "missing_reason":
        value.pop("reason")
    elif case == "unknown_id":
        value["event_id"] = "uncommitted-event"
    elif case == "changed_content":
        value["reason"] = "different committed fact"
    elif case == "duplicate_json_member":
        return ('{"event_id":"first",' + json.dumps(event)[1:]).encode() + b"\n"
    elif case == "nonfinite_number":
        value["details"] = {"duration": float("nan")}
    return json.dumps(value).encode() + (b"" if case == "null_without_newline" else b"\n")


@pytest.mark.parametrize("case", BAD_EVENTS)
def test_malformed_projection_is_an_explicit_error_without_false_business_failure_or_duplicate_effect(tmp_path, case):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    event = _seed_event(cfg)
    original = cfg.audit_log_path.read_bytes()
    corrupted = _malformed_event(case, event) if case == "changed_content" else original + _malformed_event(case, event)
    cfg.audit_log_path.write_bytes(corrupted)
    with pytest.raises(AuditExportError):
        export_committed_events(cfg.db_path, cfg.audit_log_path)
    assert cfg.audit_log_path.read_bytes() == corrupted
    first, replay = invoke(client), invoke(client)
    assert first.status_code == replay.status_code == 200
    assert first.json()["audit_export_pending"] is replay.json()["audit_export_pending"] is True
    assert replay.json()["idempotency_hit"] is True
    assert first.json()["result"]["ticket_id"] == replay.json()["result"]["ticket_id"]
    assert cfg.audit_log_path.read_bytes() == corrupted
    snapshot = _snapshot(cfg)
    assert len(snapshot["idempotency_records"]) == 1
    assert len([ticket for ticket in snapshot["tickets"] if not ticket[5]]) == 1
    assert len(snapshot["audit_events"]) == 3
    cfg.audit_log_path.write_bytes(original)  # Explicit operator repair of the invalid suffix.
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 2
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    events = [json.loads(line) for line in cfg.audit_log_path.read_text().splitlines()]
    assert len(events) == len({event["event_id"] for event in events}) == 3


@pytest.mark.parametrize("tail", [b'{"event_id":"interrupted', None])
def test_interrupted_tail_recovery_and_complete_record_without_lf_are_not_corruption(tmp_path, tail):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    _seed_event(cfg)
    original = cfg.audit_log_path.read_bytes()
    cfg.audit_log_path.write_bytes(original + tail if tail else original.rstrip(b"\n"))
    response = invoke(client)
    assert response.status_code == 200
    assert not response.json().get("audit_export_pending", False)
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    assert len(cfg.audit_log_path.read_text().splitlines()) == 2


@pytest.mark.parametrize("bad_json", ["null", "[]", '{"event_id":[]}', '{"event_id":"wrong-row-key"}'])
def test_invalid_committed_event_shape_is_isolated_and_repairable(tmp_path, bad_json):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    event = _seed_event(cfg)
    conn = get_connection(cfg.db_path)
    original = conn.execute("SELECT event_json FROM audit_events WHERE event_id=?", (event["event_id"],)).fetchone()[0]
    conn.execute("UPDATE audit_events SET event_json=? WHERE event_id=?", (bad_json, event["event_id"]))
    conn.close()
    with pytest.raises(AuditExportError):
        export_committed_events(cfg.db_path, cfg.audit_log_path)
    assert invoke(client).json()["audit_export_pending"] is True
    assert invoke(client).json()["idempotency_hit"] is True
    conn = get_connection(cfg.db_path)
    conn.execute("UPDATE audit_events SET event_json=? WHERE event_id=?", (original, event["event_id"]))
    conn.close()
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 2
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    assert len([ticket for ticket in _snapshot(cfg)["tickets"] if not ticket[5]]) == 1


def test_format_error_before_commit_rolls_back_business_and_budget(tmp_path, monkeypatch):
    cfg = config_at(tmp_path)
    service = GatewayService(cfg)
    before = _snapshot(cfg)
    original = AuditLogger.log_event
    def malformed(self, **kwargs):
        kwargs["http_status"] = "200"
        return original(self, **kwargs)
    monkeypatch.setattr(AuditLogger, "log_event", malformed)
    with pytest.raises(AuditExportError):
        service.invoke_tool(ToolInvokeRequest(**payload()), principal=cfg.agent_credentials[BOB])
    assert _snapshot(cfg) == before
    assert service.tool_exec_count["create_ticket"] == 0


def test_auditing_rejected_whitespace_tool_names_does_not_refund_execution_budget(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    for _ in range(8):
        response = invoke(client, tool=" ", arguments={})
        assert response.status_code == 403
        assert response.json()["error_code"] == "UNAUTHORIZED_TOOL"
        assert not response.json().get("audit_export_pending", False)
    assert invoke(client, tool=" ", arguments={}).status_code == 429
    snapshot = _snapshot(cfg)
    assert snapshot["sessions"][0][3] == 8
    # Session-exhausted 429 does not consume principal budget; both stay aligned at 8.
    assert snapshot["principal_budgets"][0][1] == 8
    assert snapshot["idempotency_records"] == []
    assert len(snapshot["audit_events"]) == 8 + 1
    assert all(value == 0 for value in client.app.state.gateway.tool_exec_count.values())


@pytest.mark.parametrize("operation", ["approval", "activation", "standalone_audit"])
def test_malformed_jsonl_is_isolated_at_every_other_post_commit_export_callsite(tmp_path, operation):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    _seed_event(cfg)
    approval = None
    if operation == "approval":
        pending = invoke(client, tool="send_email", arguments={"recipient": "ops@local.test", "subject": "s", "body": "b"})
        assert pending.status_code == 202
        approval = pending.json()["approval_id"]
    original = cfg.audit_log_path.read_bytes()
    corrupted = original + b"null\n"
    cfg.audit_log_path.write_bytes(corrupted)
    if operation == "approval":
        result = client.post(f"/v1/approvals/{approval}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
        assert result.status_code == 200
        assert result.json()["status"] == "EXECUTED" and result.json()["audit_export_pending"] is True
        repeated = client.post(f"/v1/approvals/{approval}/decision", headers={"X-Host-Token": HOST}, json={"decision": "approve"})
        assert repeated.status_code == 409
        assert len(_snapshot(cfg)["mock_outbox"]) == 1
        expected_exported = 2
    elif operation == "activation":
        result = activate_policy(cfg, ROOT / "policies/policy_v2.yaml")
        assert result == "v2" and result.audit_export_pending is True
        assert load_current_policy(cfg).policy_version == "v2"
        expected_exported = 1
    else:
        result = _seed_event(cfg)
        assert result["audit_export_pending"] is True
        expected_exported = 1
    assert cfg.audit_log_path.read_bytes() == corrupted
    cfg.audit_log_path.write_bytes(original)
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == expected_exported
    assert export_committed_events(cfg.db_path, cfg.audit_log_path) == 0
    events = [json.loads(line) for line in cfg.audit_log_path.read_text().splitlines()]
    assert len(events) == len({event["event_id"] for event in events})


def _cli_args(cfg, *command):
    return ["--project-root", str(cfg.project_root), "--runtime-dir", str(cfg.runtime_dir),
            "--db-path", str(cfg.db_path), "--audit-log-path", str(cfg.audit_log_path),
            "--policy-path", str(cfg.policy_path), "--sandbox-dir", str(cfg.sandbox_dir), *command]


def _cli(cfg, *command):
    env = dict(os.environ, GATEWAY_HOST_TOKEN=cfg.host_token,
               GATEWAY_AGENT_CREDENTIALS=json.dumps(cfg.agent_credentials))
    env.pop("GATEWAY_CALLER_HOST_TOKEN", None)
    return subprocess.run([sys.executable, "-m", "src.cli", *_cli_args(cfg, *command)],
        cwd=ROOT, env=env, input="", capture_output=True, text=True, timeout=15)


def _sensitive_cli_setup(tmp_path):
    base = config_at(tmp_path)
    marker = "INTERNAL_META_29380"
    runtime = tmp_path / f"runtime-{marker}-CANARY_RUNTIME"
    cfg = replace(base, runtime_dir=runtime, db_path=runtime / f"db-{HOST}-{marker}.db",
                  audit_log_path=runtime / f"audit-{marker}-CANARY_PATH.jsonl")
    client = TestClient(create_app(cfg))
    session = f"session-{marker}-{HOST}-CANARY_SESSION"
    assert invoke(client, session=session, arguments={"title": marker, "description": "ordinary text"}).status_code == 200
    mail = invoke(client, session=session, key="mail", tool="send_email",
        arguments={"recipient": "ops@local.test", "subject": marker, "body": "ordinary text"})
    assert mail.status_code == 202
    approval = mail.json()["approval_id"]
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "mask-cli-metadata"
    # The second rule would re-mask generated placeholders in a sequential/double pass.
    policy["read_doc"]["redact_patterns"].extend([re.escape(marker), "REDACTED", re.escape(approval)])
    source = tmp_path / "metadata-policy.yaml"
    source.write_text(yaml.safe_dump(policy))
    activate_policy(cfg, source)
    return cfg, marker, session, approval, source


def _assert_protected_absent(output, marker, approval):
    for secret in (marker, approval, HOST, BOB, "CANARY_RUNTIME", "CANARY_SESSION", "CANARY_PATH"):
        assert secret not in output
    assert "[[REDACTED]]" not in output


def test_all_cli_outputs_mask_filters_paths_business_data_and_already_masked_results(tmp_path):
    cfg, marker, session, approval, source = _sensitive_cli_setup(tmp_path)
    for command in (("inspect", "--session-id", session), ("inspect", "--approval-id", approval),
                    ("replay", "--session-id", session), ("replay",)):
        result = _cli(cfg, *command)
        assert result.returncode == 0, result.stderr
        _assert_protected_absent(result.stdout + result.stderr, marker, approval)
        body = json.loads(result.stdout)
        if command[:2] == ("inspect", "--session-id"):
            assert body["table_counts"]["sessions"] == 1
            assert body["table_counts"]["tickets"] == 1
            assert body["tables"]["tickets"][0]["description"] == "ordinary text"
        elif command[:2] == ("inspect", "--approval-id"):
            assert body["table_counts"]["approvals"] == 1
            assert body["approval_id"] == "[REDACTED]"
        elif command == ("replay",):
            assert body["count"] == 3
            assert body["events"][0]["details"]["arguments"]["description"] == "ordinary text"

    approved = _cli(cfg, "decide", "--approval-id", approval, "--decision", "approve", "--host-token-stdin")
    # No stdin token was supplied: the error result still passes the same final boundary.
    assert approved.returncode == 1
    _assert_protected_absent(approved.stdout + approved.stderr, marker, approval)
    assert json.loads(approved.stdout)["error_code"] == "INVALID_HOST_TOKEN"

    env = dict(os.environ, GATEWAY_HOST_TOKEN=HOST, GATEWAY_AGENT_CREDENTIALS=json.dumps(cfg.agent_credentials))
    approved = subprocess.run([sys.executable, "-m", "src.cli", *_cli_args(cfg, "decide", "--approval-id", approval,
        "--decision", "approve", "--host-token-stdin")], cwd=ROOT, env=env, input=HOST,
        capture_output=True, text=True, timeout=15)
    assert approved.returncode == 0, approved.stderr
    _assert_protected_absent(approved.stdout + approved.stderr, marker, approval)
    assert json.loads(approved.stdout)["status"] == "EXECUTED"

    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = f"version-{marker}-CANARY_VERSION"
    source.write_text(yaml.safe_dump(policy))
    activated = _cli(cfg, "activate-policy", "--source", str(source))
    assert activated.returncode == 0
    _assert_protected_absent(activated.stdout + activated.stderr, marker, approval)
    assert "CANARY_VERSION" not in activated.stdout
    assert _cli(cfg, "export-audit").returncode == 0
    reset = _cli(cfg, "reset")
    assert reset.returncode == 0, reset.stderr
    _assert_protected_absent(reset.stdout + reset.stderr, marker, approval)
    assert json.loads(reset.stdout)["seeded_tickets"] == 2
    assert cfg.db_path.exists() and cfg.audit_log_path.exists()


@pytest.mark.parametrize("command_kind", ["parser_choice", "parser_unknown", "missing_database", "activation_error", "invalid_jsonl"])
def test_cli_errors_and_parser_diagnostics_are_masked_at_the_final_boundary(tmp_path, command_kind):
    cfg, marker, session, approval, source = _sensitive_cli_setup(tmp_path)
    if command_kind == "parser_choice":
        result = _cli(cfg, "inspect", "--table", f"bad-{marker}-{HOST}-CANARY_FILTER")
        assert result.returncode == 2
        assert "invalid choice" in result.stderr
    elif command_kind == "parser_unknown":
        result = _cli(cfg, "inspect", f"--{marker}-CANARY_FILTER", HOST)
        assert result.returncode == 2
    elif command_kind == "missing_database":
        # Without a DB the bootstrap policy supplies the same custom masking rules.
        cfg.policy_path.write_bytes(source.read_bytes())
        cfg = replace(cfg, db_path=cfg.runtime_dir / f"missing-{marker}-CANARY_DB-{HOST}.db")
        result = _cli(cfg, "inspect")
        assert result.returncode == 1
        assert "database not found" in result.stderr
    elif command_kind == "activation_error":
        result = _cli(cfg, "activate-policy", "--source", str(tmp_path / f"missing-{marker}-CANARY_SOURCE-{HOST}.yaml"))
        assert result.returncode == 1
    else:
        cfg.audit_log_path.write_text("null\n")
        result = _cli(cfg, "replay", "--session-id", session)
        assert result.returncode == 1
        assert "malformed JSONL" in result.stderr
    assert result.stdout == ""
    _assert_protected_absent(result.stdout + result.stderr, marker, approval)
    assert "CANARY_FILTER" not in result.stderr and "CANARY_SOURCE" not in result.stderr


@pytest.mark.parametrize("failure", ["database", "http"])
def test_cli_runtime_exception_messages_do_not_leak_configured_credentials_or_metadata(tmp_path, monkeypatch, capsys, failure):
    import src.cli as cli_module
    cfg, marker, session, approval, _ = _sensitive_cli_setup(tmp_path)
    monkeypatch.setenv("GATEWAY_HOST_TOKEN", HOST)
    monkeypatch.setenv("GATEWAY_AGENT_CREDENTIALS", json.dumps(cfg.agent_credentials))
    if failure == "database":
        def unavailable(*args, **kwargs):
            raise sqlite3.OperationalError(f"database unavailable {marker} {HOST} CANARY_EXCEPTION")
        monkeypatch.setattr(cli_module, "get_connection", unavailable)
        rc = cli_main(_cli_args(cfg, "inspect", "--session-id", session))
    else:
        class UnavailableClient:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def post(self, *args, **kwargs):
                raise httpx.ConnectError(f"network unavailable {marker} {HOST} {BOB} CANARY_EXCEPTION")
        monkeypatch.setattr(cli_module.httpx, "Client", UnavailableClient)
        rc = cli_main(_cli_args(cfg, "decide", "--approval-id", approval, "--decision", "approve", "--api-url", "http://127.0.0.1"))
    output = capsys.readouterr()
    assert rc == 1 and output.out == ""
    assert "unavailable" in output.err
    _assert_protected_absent(output.err, marker, approval)
    assert "CANARY_EXCEPTION" not in output.err


def test_static_help_remains_safe_with_an_unavailable_runtime(tmp_path, monkeypatch):
    cfg = config_at(tmp_path)
    cfg.runtime_dir.mkdir(parents=True)
    cfg.db_path.write_bytes(b"not a database")
    for env_creds, env_limit in (("", "30"), ("not-json", "30"), ("", "not-an-int")):
        monkeypatch.setenv("GATEWAY_AGENT_CREDENTIALS", env_creds)
        monkeypatch.setenv("GATEWAY_RESULT_QUERY_LIMIT", env_limit)
        result = _cli(cfg, "--help")
        assert result.returncode == 0, result.stderr
        assert "usage:" in result.stdout
        assert HOST not in result.stdout + result.stderr
    assert cfg.db_path.read_bytes() == b"not a database"


def test_cli_credentials_spanning_an_existing_placeholder_are_fully_masked(tmp_path):
    base = config_at(tmp_path)
    credential = "operator-[REDACTED]-long-credential"
    cfg = replace(base, host_token=credential, db_path=base.runtime_dir / f"{credential}.db")
    client = TestClient(create_app(cfg))
    assert invoke(client).status_code == 200
    result = _cli(cfg, "inspect")
    assert result.returncode == 0
    assert credential not in result.stdout + result.stderr
    assert "[REDACTED].db" in json.loads(result.stdout)["db_path"]
    assert "[[REDACTED]]" not in result.stdout


def test_cli_new_rule_spanning_part_of_a_placeholder_keeps_a_single_canonical_mask(tmp_path):
    cfg = config_at(tmp_path)
    client = TestClient(create_app(cfg))
    assert invoke(client, arguments={"title": "[REDACTED]-sensitive", "description": "ordinary text"}).status_code == 200
    policy = load_current_policy(cfg).model_dump()
    policy["policy_version"] = "stronger-mask"
    policy["read_doc"]["redact_patterns"].append(r"REDACTED\]-sensitive")
    source = tmp_path / "stronger.yaml"
    source.write_text(yaml.safe_dump(policy))
    activate_policy(cfg, source)
    result = _cli(cfg, "inspect", "--table", "tickets")
    assert result.returncode == 0
    rows = json.loads(result.stdout)["tables"]["tickets"]
    row = next(row for row in rows if not row["is_seeded"])
    assert row["title"] == "[REDACTED]"
    assert row["description"] == "ordinary text"


@pytest.mark.parametrize("bad_mapping", ["null", "not-json"])
def test_fixed_refusal_diagnostics_also_protect_configured_literals_when_config_is_invalid(tmp_path, monkeypatch, capsys, bad_mapping):
    cfg = config_at(tmp_path)
    credential = "current redaction policy"
    monkeypatch.setenv("GATEWAY_HOST_TOKEN", credential)
    monkeypatch.setenv("GATEWAY_AGENT_CREDENTIALS", bad_mapping)
    assert cli_main(_cli_args(cfg, "inspect")) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert credential not in output.err
    assert "[REDACTED]" in output.err
    assert "Traceback" not in output.err
