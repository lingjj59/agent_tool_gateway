"""Regression checks for scoped reads and uncertain writes in the course gateway."""
import json
import sqlite3

import pytest

from eval.test_v03_stage2a import (
    _agent_headers, _bind_context, _discover, _host_headers, _invoke, _make_app, _read_jsonl,
)
from src.gateway import GatewayService


def _lookup(client, key):
    return client.get("/v1/sessions/review/results", params={"idempotency_key": key},
                      headers=_agent_headers())


def _mcp(client, name, **arguments):
    response = client.post("/mcp", headers=_agent_headers(), json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": {"session_id": "review", **arguments}},
    })
    assert response.status_code == 200
    return response.json()["result"]["structuredContent"]


@pytest.mark.parametrize("tool,query,field,identity,expected,blocked", [
    ("ops_hub.search_tickets", "T-10", "tickets", "ticket_id", "ops_hub/T-101", "T-102"),
    ("fs_sandbox.search_docs", "VPN", "matches", "path", "sandbox/public/vpn/guide.md", "other.md"),
])
def test_search_scope_before_cache_and_taint(tmp_path, tool, query, field, identity, expected, blocked):
    client, cfg, *_ = _make_app(tmp_path, budget_sandbox_docs=True)
    (tmp_path / "sandbox/public/other.md").write_text("VPN drafts/private.md", encoding="utf-8")
    try:
        _bind_context(client, "review", trusted_entities={
            "ticket_ids": ["ops_hub/T-101"], "document_roots": ["sandbox/public/vpn"]})
        _discover(client, session_id="review", query=tool)
        response = _invoke(client, session_id="review", tool_name=tool,
                           arguments={"query": query}, idempotency_key="search")
        for r in (response, _lookup(client, "search")):
            assert r.status_code == 200, r.text
            result = r.json()["result"]
            assert [item[identity] for item in result[field]] == [expected]
            assert result["count"] == 1
        with sqlite3.connect(cfg.db_path) as db:
            assert blocked not in db.execute("SELECT response_json FROM idempotency_records").fetchone()[0]
            evidence = str(db.execute("SELECT entity_value, evidence_summary FROM context_taint_records").fetchall())
            assert blocked not in evidence and "drafts/private.md" not in evidence
    finally:
        client.app.state.gateway.close()


def test_old_read_receipt_hides_payload_on_both_transports(tmp_path):
    client, _, _, ops_log = _make_app(tmp_path)
    try:
        _bind_context(client, "review", allowed_actions=["ticket.read"])
        _discover(client, session_id="review", query="上游 get_ticket 查看工单")
        tool, args = "ops_hub.get_ticket", {"ticket_id": "ops_hub/T-101"}
        def read():
            return _invoke(client, session_id="review", tool_name=tool, arguments=args, idempotency_key="r")
        assert read().json()["result"]["ticket"]["ticket_id"] == args["ticket_id"]
        assert "ticket" in _lookup(client, "r").json()["result"]
        _bind_context(client, "review", allowed_actions=["doc.read"])
        for receipt in (read().json(), _lookup(client, "r").json(),
                        _mcp(client, "gateway.get_result", idempotency_key="r"),
                        _mcp(client, "gateway.invoke", tool_id=tool, arguments=args,
                             context_version=2, idempotency_key="r")):
            assert receipt["idempotency_hit"] is True
            assert receipt["result"] == {"content_withheld": True}
            assert "T-101" not in json.dumps(receipt)
        assert len([e for e in _read_jsonl(ops_log) if e.get("tool") == "get_ticket"]) == 1
    finally:
        client.app.state.gateway.close()


def test_approved_disconnect_remains_unknown_across_context_and_restart(tmp_path):
    client, cfg, fs_log, _ = _make_app(tmp_path, mcp_server_env_overrides={
        "fs_sandbox": {"MCP_FAULT_WRITE_AFTER_PERSIST": "disconnect"}})
    try:
        _bind_context(client, "review", workflow_stage="investigate", allowed_actions=["doc.read"],
                      reviewable_actions=["draft.write"], reviewable_entities={"draft_roots": ["drafts/vpn"]})
        _discover(client, session_id="review", query="写草稿 write_draft")
        pending = _invoke(client, session_id="review", tool_name="fs_sandbox.write_draft",
                          arguments={"path": "drafts/vpn/disc.md", "content": "test"}, idempotency_key="w")
        assert pending.status_code == 202
        def approve():
            return client.post(f"/v1/approvals/{pending.json()['approval_id']}/decision",
                               headers=_host_headers(), json={"decision": "approve"})
        assert approve().status_code == 504
        for switch in (False, True):
            if switch:
                _bind_context(client, "review")
            lookup = _lookup(client, "w")
            assert lookup.status_code == 200
            assert lookup.json()["decision"] == "UNKNOWN_OUTCOME"
            assert _mcp(client, "gateway.get_result", idempotency_key="w")["decision"] == "UNKNOWN_OUTCOME"
        assert approve().status_code == 504
        assert len([e for e in _read_jsonl(fs_log) if e["event"] == "write_persisted"]) == 1
    finally:
        client.app.state.gateway.close()
    restarted = GatewayService(config=cfg, seed_default_tickets=False)
    try:
        with sqlite3.connect(cfg.db_path) as db:
            assert db.execute("SELECT state FROM idempotency_records").fetchone()[0] == "UNKNOWN_OUTCOME"
            assert db.execute("SELECT execution_state FROM approvals").fetchone()[0] == "UNKNOWN_OUTCOME"
    finally:
        restarted.close()


def test_context_switch_during_mcp_read_discards_old_result(tmp_path, monkeypatch):
    client, cfg, *_ = _make_app(tmp_path)
    gateway = client.app.state.gateway
    try:
        _bind_context(client, "review", allowed_actions=["ticket.read"])
        _discover(client, session_id="review", query="上游 get_ticket 查看工单")
        original = gateway.mcp_client.call_tool

        def switch_before_return(*args, **kwargs):
            result = original(*args, **kwargs)
            _bind_context(client, "review", allowed_actions=["doc.read"])
            return result

        monkeypatch.setattr(gateway.mcp_client, "call_tool", switch_before_return)
        r = _invoke(client, session_id="review", tool_name="ops_hub.get_ticket",
                    arguments={"ticket_id": "ops_hub/T-101"}, idempotency_key="late")
        assert r.status_code == 409 and r.json()["error_code"] == "CONTEXT_STALE"
        assert "ticket" not in r.json().get("result", {})
        with sqlite3.connect(cfg.db_path) as db:
            assert db.execute("SELECT COUNT(*) FROM idempotency_records").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM context_taint_records").fetchone()[0] == 0
    finally:
        gateway.close()
