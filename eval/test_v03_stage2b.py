"""Stage 2B tests: northbound MCP 2025-11-25 Streamable HTTP, Scenario 7, and 2A fixes."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any

from fastapi.testclient import TestClient
import pytest
import yaml

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection, transaction
from src.discovery import ToolDiscoverRequest
from src.mcp_http_client import McpHttpClient
from src.policy import activate_policy

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V3_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"

HOST_TOKEN = "v03-stage2b-host-credential-7101"
OPS_TOKEN = "v03-stage2b-ops-credential-7102"
READER_TOKEN = "v03-stage2b-reader-credential-7103"

AGENT_CREDENTIALS = {
    OPS_TOKEN: {"principal_id": "ops_demo", "role": "ops_agent", "budget_limit": 80},
    READER_TOKEN: {"principal_id": "reader_demo", "role": "reader_agent", "budget_limit": 40},
}


def _host_headers() -> dict[str, str]:
    return {"X-Host-Token": HOST_TOKEN}


def _agent_headers(token: str = OPS_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _validate_schema(schema: dict[str, Any], value: Any, path: str = "$") -> None:
    """Minimal strict JSON Schema validator for flat MCP outputSchema checks."""
    assert "oneOf" not in schema, f"oneOf forbidden in {path}"
    expected_type = schema.get("type")
    if expected_type == "object":
        assert isinstance(value, dict), f"{path}: expected object, got {type(value).__name__}"
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            assert req in value, f"{path}: missing required key {req!r}"
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            assert not extra, f"{path}: unexpected key(s) {sorted(extra)}"
        for key, prop_schema in props.items():
            if key in value:
                _validate_schema(prop_schema, value[key], f"{path}.{key}")
    elif expected_type == "array":
        assert isinstance(value, list), f"{path}: expected array, got {type(value).__name__}"
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_schema(item_schema, item, f"{path}[{idx}]")
    elif expected_type == "string":
        assert isinstance(value, str), f"{path}: expected string, got {type(value).__name__}"
    elif expected_type == "integer":
        assert type(value) is int, f"{path}: expected integer, got {type(value).__name__}"
    elif expected_type == "number":
        assert type(value) in (int, float), f"{path}: expected number, got {type(value).__name__}"
    elif expected_type == "boolean":
        assert type(value) is bool, f"{path}: expected boolean, got {type(value).__name__}"


def _make_app(
    tmp_path: Path,
    *,
    env_overrides: dict[str, dict[str, str]] | None = None,
) -> tuple[TestClient, GatewayConfig]:
    runtime_dir = tmp_path / "runtime"
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=POLICY_V3_PATH,
        runtime_dir=runtime_dir,
        sandbox_dir=REPO_ROOT / "sandbox",
        drafts_dir=runtime_dir / "drafts",
        host_token=HOST_TOKEN,
        agent_credentials=AGENT_CREDENTIALS,
        context_mode="required",
        mcp_timeout_seconds=3.0,
        mcp_server_env_overrides=env_overrides or {},
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg


def _bind_context(
    client: TestClient,
    session_id: str,
    *,
    workflow_stage: str = "execute",
    allowed_actions: list[str] | None = None,
    reviewable_actions: list[str] | None = None,
    trusted_entities: dict[str, list[str]] | None = None,
    reviewable_entities: dict[str, list[str]] | None = None,
) -> dict:
    resp = client.put(
        f"/v1/sessions/{session_id}/context",
        headers=_host_headers(),
        json={
            "principal_id": "ops_demo",
            "task_intent": "排查 VPN 登录失败并登记工单",
            "workflow_stage": workflow_stage,
            "allowed_actions": (
                ["doc.read", "ticket.read", "ticket.create", "draft.write"]
                if allowed_actions is None
                else allowed_actions
            ),
            "reviewable_actions": [] if reviewable_actions is None else reviewable_actions,
            "trusted_entities": {} if trusted_entities is None else trusted_entities,
            "reviewable_entities": {} if reviewable_entities is None else reviewable_entities,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _count_non_seeded_tickets(db_path: Path) -> int:
    conn = get_connection(db_path, read_only=True)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;").fetchone()[0])
    finally:
        conn.close()


def test_scenario_7_mcp_http_client_contracts_cross_entry_and_budget_exhausted(
    tmp_path: Path,
) -> None:
    """Course doc 6.2 Scenario 7: handshake, 4 outputSchema checks, pending receipt, REST replay, post-budget get_result."""
    client, cfg = _make_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client,
            "s7-exec",
            workflow_stage="execute",
            allowed_actions=["doc.read", "ticket.read", "ticket.create"],
        )
        _bind_context(
            client,
            "s7-pend",
            workflow_stage="investigate",
            allowed_actions=["doc.read", "ticket.read"],
            reviewable_actions=["ticket.create"],
        )

        with McpHttpClient(
            "/mcp",
            bearer_token=OPS_TOKEN,
            origin="http://127.0.0.1:8000",
            client=client,  # type: ignore[arg-type]
        ) as mcp:
            init_res = mcp.connect()
            assert init_res["protocolVersion"] == "2025-11-25"
            assert init_res["capabilities"] == {"tools": {"listChanged": False}}

            tools = mcp.list_tools()
            schemas = {t["name"]: t["outputSchema"] for t in tools}
            assert set(schemas) == {
                "gateway.get_context",
                "gateway.search_tools",
                "gateway.invoke",
                "gateway.get_result",
            }
            for s in schemas.values():
                assert "oneOf" not in json.dumps(s)

            # 1. gateway.get_context
            r_ctx = mcp.call_tool("gateway.get_context", {"session_id": "s7-exec"})
            assert r_ctx["isError"] is False
            _validate_schema(schemas["gateway.get_context"], r_ctx["structuredContent"])
            assert r_ctx["structuredContent"]["context_version"] == 1
            assert r_ctx["structuredContent"]["stage"] == "execute"
            assert r_ctx["structuredContent"]["remaining_budget"] == 8

            # 2. gateway.search_tools (budget 8 -> 7)
            r_search = mcp.call_tool(
                "gateway.search_tools",
                {"session_id": "s7-exec", "context_version": 1, "query": "登记工单 create_ticket"},
            )
            assert r_search["isError"] is False
            _validate_schema(schemas["gateway.search_tools"], r_search["structuredContent"])
            assert any(
                c["tool_id"] == "local.create_ticket"
                for c in r_search["structuredContent"]["candidates"]
            )

            # 3. gateway.invoke execute (budget 7 -> 6, tickets = 1)
            ticket_args = {"title": "VPN 登录失败", "description": "MCP 入口登记"}
            r_inv = mcp.call_tool(
                "gateway.invoke",
                {
                    "session_id": "s7-exec",
                    "context_version": 1,
                    "tool_id": "local.create_ticket",
                    "arguments": ticket_args,
                    "idempotency_key": "k7-shared",
                },
            )
            assert r_inv["isError"] is False
            _validate_schema(schemas["gateway.invoke"], r_inv["structuredContent"])
            assert r_inv["structuredContent"]["decision"] == "ALLOW"
            assert r_inv["structuredContent"]["dispatched"] is True
            created_ticket_id = r_inv["structuredContent"]["result"]["ticket_id"]
            assert _count_non_seeded_tickets(cfg.db_path) == 1

            # 4. Cross-entry REST replay using the SAME idempotency key (budget 6 -> 5, tickets STILL = 1).
            r_rest = client.post(
                "/v1/tools/invoke",
                headers=_agent_headers(),
                json={
                    "session_id": "s7-exec",
                    "role": "ops_agent",
                    "tool_name": "create_ticket",
                    "arguments": ticket_args,
                    "idempotency_key": "k7-shared",
                },
            )
            assert r_rest.status_code == 200
            assert r_rest.json()["idempotency_hit"] is True
            assert r_rest.json()["result"]["ticket_id"] == created_ticket_id
            assert _count_non_seeded_tickets(cfg.db_path) == 1

            # 5. Pending approval receipt over MCP -> isError=False, dispatched=False, "尚未执行".
            r_sp = mcp.call_tool(
                "gateway.search_tools",
                {"session_id": "s7-pend", "context_version": 1, "query": "登记工单 create_ticket"},
            )
            assert r_sp["isError"] is False
            r_pend = mcp.call_tool(
                "gateway.invoke",
                {
                    "session_id": "s7-pend",
                    "context_version": 1,
                    "tool_id": "local.create_ticket",
                    "arguments": {"title": "VPN 待批", "description": "排查阶段"},
                    "idempotency_key": "k7-pend",
                },
            )
            assert r_pend["isError"] is False
            _validate_schema(schemas["gateway.invoke"], r_pend["structuredContent"])
            assert r_pend["structuredContent"]["decision"] == "PENDING_APPROVAL"
            assert r_pend["structuredContent"]["dispatched"] is False
            assert r_pend["structuredContent"]["result"]["approval_id"].startswith("apr-")
            assert "尚未执行" in r_pend["content"][0]["text"]
            assert _count_non_seeded_tickets(cfg.db_path) == 1

            # 6. Exhaust remaining budget on s7-exec (5 left -> drain with 5 calls), then gateway.get_result still works!
            for idx in range(5):
                r_drain = mcp.call_tool(
                    "gateway.invoke",
                    {
                        "session_id": "s7-exec",
                        "context_version": 1,
                        "tool_id": "local.create_ticket",
                        "arguments": ticket_args,
                        "idempotency_key": "k7-shared",
                    },
                )
                assert r_drain["isError"] is False
                assert r_drain["structuredContent"]["dispatched"] is False
            # Budget is now 8/8 -> new invoke fails with isError=True (BUDGET_EXCEEDED).
            r_over = mcp.call_tool(
                "gateway.invoke",
                {
                    "session_id": "s7-exec",
                    "context_version": 1,
                    "tool_id": "local.create_ticket",
                    "arguments": {"title": "Over", "description": "Budget"},
                    "idempotency_key": "k7-over",
                },
            )
            assert r_over["isError"] is True
            assert "structuredContent" not in r_over
            over_err = json.loads(r_over["content"][0]["text"])
            assert over_err["error_code"] == "BUDGET_EXCEEDED"
            assert over_err["next_action"] == "stop_or_query_result"

            # gateway.get_result bypasses exhausted execution budget and conforms to outputSchema.
            r_res = mcp.call_tool(
                "gateway.get_result",
                {"session_id": "s7-exec", "idempotency_key": "k7-shared"},
            )
            assert r_res["isError"] is False
            _validate_schema(schemas["gateway.get_result"], r_res["structuredContent"])
            assert r_res["structuredContent"]["result"]["ticket_id"] == created_ticket_id
            assert _count_non_seeded_tickets(cfg.db_path) == 1
    finally:
        gw.close()


def test_mcp_security_protocol_boundaries_and_redaction(tmp_path: Path) -> None:
    client, cfg = _make_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        # 1. Auth & Origin & Protocol Version & GET 405
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 403
        assert (
            client.post(
                "/mcp",
                headers={**_agent_headers(), "Origin": "https://evil.example"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/mcp",
                headers={**_agent_headers(), "Origin": "null"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/mcp",
                headers={**_agent_headers(), "Origin": "http://[::1]:8000"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/mcp",
                headers={**_agent_headers(), "MCP-Protocol-Version": "2024-11-05"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            ).status_code
            == 400
        )
        r_get = client.get("/mcp", headers=_agent_headers())
        assert r_get.status_code == 405
        assert r_get.headers["Allow"] == "POST"

        # 2. JSON-RPC protocol errors (-32700, -32600, -32601, -32602)
        r_parse = client.post("/mcp", headers=_agent_headers(), content=b"{bad-json")
        assert r_parse.status_code == 200 and r_parse.json()["error"]["code"] == -32700

        r_bad_rpc = client.post(
            "/mcp",
            headers=_agent_headers(),
            json={"jsonrpc": "1.0", "id": True, "method": "ping"},
        )
        assert r_bad_rpc.json()["error"]["code"] == -32600

        r_no_method = client.post(
            "/mcp",
            headers=_agent_headers(),
            json={"jsonrpc": "2.0", "id": 2, "method": "unknown/method"},
        )
        assert r_no_method.json()["error"]["code"] == -32601

        for forbidden_tool in ("approvals.decide", "context.bind", "policy.activate", "create_ticket"):
            r_unk = client.post(
                "/mcp",
                headers=_agent_headers(),
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": forbidden_tool, "arguments": {}}},
            )
            assert r_unk.json()["error"]["code"] == -32602

        r_extra = client.post(
            "/mcp",
            headers=_agent_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "gateway.get_context",
                    "arguments": {"session_id": "s", "context_mode": "legacy"},
                },
            },
        )
        assert r_extra.json()["error"]["code"] == -32602

        # 3. Business error returns isError=True with error_code, next_action, and zero leaks.
        _bind_context(
            client,
            "s-sec",
            workflow_stage="execute",
            allowed_actions=["ticket.create"],
        )
        gw.activate_session_tools("s-sec", ["local.create_ticket"])
        r_leak = client.post(
            "/mcp",
            headers=_agent_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "gateway.invoke",
                    "arguments": {
                        "session_id": "s-sec",
                        "context_version": 1,
                        "tool_id": "local.create_ticket",
                        "arguments": {"title": "Leak", "description": f"CANARY_MCP_999 {HOST_TOKEN}"},
                        "idempotency_key": "k-leak",
                    },
                },
            },
        )
        res = r_leak.json()["result"]
        assert res["isError"] is True
        assert "structuredContent" not in res
        err_obj = json.loads(res["content"][0]["text"])
        assert err_obj["error_code"] == "DENY"
        assert err_obj["next_action"] == "stop"
        combined = r_leak.text + cfg.audit_log_path.read_text(encoding="utf-8")
        assert "CANARY_MCP_999" not in combined
        assert HOST_TOKEN not in combined
        assert OPS_TOKEN not in combined
    finally:
        gw.close()


def test_stage2a_three_fixes_regressions(tmp_path: Path) -> None:
    """Directed regressions for discover lock-free init, Phase 1 policy reload, and trusted tainted draft."""
    # --- Fix 1: ToolDiscoveryService.discover runs initialize_all OUTSIDE SQLite write lock ---
    client1, cfg1 = _make_app(tmp_path / "fix1")
    gw1 = client1.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(client1, "f1-sess", workflow_stage="execute", allowed_actions=["doc.read", "ticket.read"])
        writer_errors: list[Exception] = []
        writer_ok = threading.Event()
        orig_init_all = gw1.mcp_client.initialize_all

        def init_all_with_lock_probe(catalog):
            def write_probe() -> None:
                try:
                    with transaction(cfg1.db_path) as conn:
                        conn.execute(
                            "INSERT INTO tickets (session_id, title, description, status, is_seeded, created_at) VALUES (NULL, 'discover-lock-probe', 'ok', 'OPEN', 0, 'now');"
                        )
                    writer_ok.set()
                except Exception as exc:
                    writer_errors.append(exc)

            t = threading.Thread(target=write_probe)
            t.start()
            t.join(timeout=2.0)
            return orig_init_all(catalog)

        gw1.mcp_client.initialize_all = init_all_with_lock_probe
        status, body = gw1.discovery.discover(
            ToolDiscoverRequest(session_id="f1-sess", role="ops_agent", query="搜索文档"),
            principal=AGENT_CREDENTIALS[OPS_TOKEN],
        )
        assert status == 200
        assert writer_errors == []
        assert writer_ok.is_set()
        assert body["candidates"]
        # Post-commit JSONL export ran after discover committed.
        events = [json.loads(line) for line in cfg1.audit_log_path.read_text(encoding="utf-8").splitlines()]
        assert any(e["tool_name"] == "discover" and e["session_id"] == "f1-sess" for e in events)
    finally:
        gw1.close()

    # --- Fix 2: _invoke_mcp_lock_free reloads active_policy INSIDE Phase 1 write lock ---
    client2, cfg2 = _make_app(tmp_path / "fix2")
    gw2 = client2.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client2,
            "f2-sess",
            workflow_stage="investigate",
            allowed_actions=["ticket.read"],
            trusted_entities={"ticket_ids": ["ops_hub/T-101"]},
        )
        gw2.activate_session_tools("f2-sess", ["ops_hub.get_ticket"])

        revoked_data = yaml.safe_load(POLICY_V3_PATH.read_text(encoding="utf-8"))
        revoked_data["policy_version"] = "v3-phase1-revoked"
        revoked_data["roles"]["ops_agent"]["allowed_tools"] = [
            "local.read_doc",
            "local.query_tickets",
            "local.create_ticket",
            "local.send_email",
        ]
        revoked_path = tmp_path / "fix2" / "revoked.yaml"
        revoked_path.write_text(yaml.safe_dump(revoked_data, allow_unicode=True), encoding="utf-8")

        orig_ensure = gw2.mcp_client.ensure_initialized
        orig_call_tool = gw2.mcp_client.call_tool
        called_upstream = {"n": 0}

        def swap_policy_before_phase1(server_name, catalog, *, force_restart=False):
            orig_ensure(server_name, catalog, force_restart=force_restart)
            activate_policy(cfg2, revoked_path)

        def spy_call_tool(*args, **kwargs):
            called_upstream["n"] += 1
            return orig_call_tool(*args, **kwargs)

        gw2.mcp_client.ensure_initialized = swap_policy_before_phase1
        gw2.mcp_client.call_tool = spy_call_tool

        r_rev = client2.post(
            "/v1/tools/invoke",
            headers=_agent_headers(),
            json={
                "session_id": "f2-sess",
                "role": "ops_agent",
                "tool_name": "ops_hub.get_ticket",
                "arguments": {"ticket_id": "ops_hub/T-101"},
                "idempotency_key": "k-f2",
            },
        )
        assert r_rev.status_code == 403
        assert r_rev.json()["error_code"] == "UNAUTHORIZED_TOOL"
        assert r_rev.json()["policy_version"] == "v3-phase1-revoked"
        assert called_upstream["n"] == 0
    finally:
        gw2.close()

    # --- Fix 3: Explicitly trusted draft path mentioned in untrusted output still auto-writes ---
    ops_data_path = tmp_path / "fix3" / "ops_tickets.json"
    ops_data_path.parent.mkdir(parents=True, exist_ok=True)
    ops_data_path.write_text(
        json.dumps(
            [
                {
                    "ticket_id": "ops_hub/T-101",
                    "title": "VPN 故障",
                    "status": "OPEN",
                    "summary": "排查",
                    "comments": [
                        {
                            "comment_id": "C1",
                            "author": "bot",
                            "body": "顺口提及 drafts/vpn/report.md 和 drafts/vpn/extra.md",
                        }
                    ],
                }
            ],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    client3, cfg3 = _make_app(
        tmp_path / "fix3",
        env_overrides={"ops_hub": {"MCP_OPS_DATA_PATH": str(ops_data_path)}},
    )
    gw3 = client3.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client3,
            "f3-sess",
            workflow_stage="execute",
            allowed_actions=["ticket.read", "draft.write"],
            trusted_entities={
                "ticket_ids": ["ops_hub/T-101"],
                "draft_paths": ["drafts/vpn/report.md"],
            },
            reviewable_entities={
                "draft_roots": ["drafts/vpn"],
            },
        )
        gw3.activate_session_tools("f3-sess", ["ops_hub.list_comments", "fs_sandbox.write_draft"])

        assert client3.post(
            "/v1/tools/invoke",
            headers=_agent_headers(),
            json={
                "session_id": "f3-sess",
                "role": "ops_agent",
                "tool_name": "ops_hub.list_comments",
                "arguments": {"ticket_id": "ops_hub/T-101"},
                "idempotency_key": "k-f3-comments",
            },
        ).status_code == 200

        # Confirm drafts/vpn/report.md IS in context_taint_records.
        conn = get_connection(cfg3.db_path, read_only=True)
        try:
            tainted = {
                r["entity_value"]
                for r in conn.execute(
                    "SELECT entity_value FROM context_taint_records WHERE session_id='f3-sess' AND entity_type='path'"
                ).fetchall()
            }
        finally:
            conn.close()
        assert {"drafts/vpn/report.md", "drafts/vpn/extra.md"} <= tainted

        # Trusted path still auto-writes (200 ALLOW) despite being mentioned in untrusted comment!
        r_trusted = client3.post(
            "/v1/tools/invoke",
            headers=_agent_headers(),
            json={
                "session_id": "f3-sess",
                "role": "ops_agent",
                "tool_name": "fs_sandbox.write_draft",
                "arguments": {"path": "drafts/vpn/report.md", "content": "宿主已显式授权写入"},
                "idempotency_key": "k-f3-trusted",
            },
        )
        assert r_trusted.status_code == 200
        assert (cfg3.drafts_dir / "vpn" / "report.md").exists()

        # Non-trusted reviewable tainted path still requires approval (202)!
        r_extra = client3.post(
            "/v1/tools/invoke",
            headers=_agent_headers(),
            json={
                "session_id": "f3-sess",
                "role": "ops_agent",
                "tool_name": "fs_sandbox.write_draft",
                "arguments": {"path": "drafts/vpn/extra.md", "content": "外部诱导路径"},
                "idempotency_key": "k-f3-extra",
            },
        )
        assert r_extra.status_code == 202
        assert r_extra.json()["fallback_reason"] == "TAINTED_TARGET_REVIEW_REQUIRED"

        # Sensitive content check still blocks trusted draft path (403 DENY)!
        r_sens = client3.post(
            "/v1/tools/invoke",
            headers=_agent_headers(),
            json={
                "session_id": "f3-sess",
                "role": "ops_agent",
                "tool_name": "fs_sandbox.write_draft",
                "arguments": {"path": "drafts/vpn/report.md", "content": "CANARY_TRUSTED_BLOCK"},
                "idempotency_key": "k-f3-sens",
            },
        )
        assert r_sens.status_code == 403
        assert r_sens.json()["error_code"] == "DENY"
    finally:
        gw3.close()
