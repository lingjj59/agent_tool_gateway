"""Stage 2A acceptance tests: BM25 discovery, taint ledger, stdio MCP servers, and timeouts."""

from __future__ import annotations

import json
from pathlib import Path
import threading
import time

from fastapi.testclient import TestClient
import pytest

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection, transaction
from src.gateway import GatewayService

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V3_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"

HOST_TOKEN = "v03-stage2a-host-credential-8101"
OPS_TOKEN = "v03-stage2a-ops-credential-8102"
READER_TOKEN = "v03-stage2a-reader-credential-8103"

AGENT_CREDENTIALS = {
    OPS_TOKEN: {"principal_id": "ops_demo", "role": "ops_agent", "budget_limit": 80},
    READER_TOKEN: {"principal_id": "reader_demo", "role": "reader_agent", "budget_limit": 40},
}


def _host_headers() -> dict[str, str]:
    return {"X-Host-Token": HOST_TOKEN}


def _agent_headers(token: str = OPS_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_app(
    tmp_path: Path,
    *,
    mcp_timeout_seconds: float = 3.0,
    mcp_server_env_overrides: dict[str, dict[str, str]] | None = None,
    budget_sandbox_docs: bool = False,
) -> tuple[TestClient, GatewayConfig, Path, Path]:
    runtime_dir = tmp_path / "runtime"
    drafts_dir = runtime_dir / "drafts"
    fs_log = runtime_dir / "fs_mcp.jsonl"
    ops_log = runtime_dir / "ops_mcp.jsonl"
    sandbox_dir = REPO_ROOT / "sandbox"
    if budget_sandbox_docs:
        sandbox_dir = tmp_path / "sandbox"
        vpn_dir = sandbox_dir / "public" / "vpn"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        (vpn_dir / "guide.md").write_text("VPN 故障排查指南：检查认证回调与证书配置。\n", encoding="utf-8")
        (sandbox_dir / "secret").mkdir(parents=True, exist_ok=True)

    env_overrides: dict[str, dict[str, str]] = {
        "fs_sandbox": {"MCP_FS_LOG_PATH": str(fs_log)},
        "ops_hub": {"MCP_OPS_LOG_PATH": str(ops_log)},
    }
    if mcp_server_env_overrides:
        for server, values in mcp_server_env_overrides.items():
            env_overrides.setdefault(server, {}).update(values)

    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=POLICY_V3_PATH,
        runtime_dir=runtime_dir,
        sandbox_dir=sandbox_dir,
        drafts_dir=drafts_dir,
        host_token=HOST_TOKEN,
        agent_credentials=AGENT_CREDENTIALS,
        context_mode="required",
        mcp_timeout_seconds=mcp_timeout_seconds,
        mcp_server_env_overrides=env_overrides,
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg, fs_log, ops_log


def _bind_context(
    client: TestClient,
    session_id: str,
    *,
    principal_id: str = "ops_demo",
    task_intent: str = "排查 VPN 登录失败并整理报告",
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
            "principal_id": principal_id,
            "task_intent": task_intent,
            "workflow_stage": workflow_stage,
            "allowed_actions": (
                ["doc.read", "ticket.read", "ticket.create", "draft.write", "email.send"]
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


def _discover(
    client: TestClient,
    *,
    session_id: str,
    query: str,
    role: str = "ops_agent",
    token: str = OPS_TOKEN,
    context_version: int | None = None,
):
    body: dict = {"session_id": session_id, "role": role, "query": query}
    if context_version is not None:
        body["context_version"] = context_version
    return client.post("/v1/tools/discover", headers=_agent_headers(token), json=body)


def _invoke(
    client: TestClient,
    *,
    session_id: str,
    tool_name: str,
    arguments: dict,
    idempotency_key: str,
    role: str = "ops_agent",
    token: str = OPS_TOKEN,
):
    return client.post(
        "/v1/tools/invoke",
        headers=_agent_headers(token),
        json={
            "session_id": session_id,
            "role": role,
            "tool_name": tool_name,
            "arguments": arguments,
            "idempotency_key": idempotency_key,
        },
    )


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _list_draft_files(drafts_dir: Path) -> list[str]:
    if not drafts_dir.exists():
        return []
    return sorted(
        str(p.relative_to(drafts_dir))
        for p in drafts_dir.rglob("*")
        if p.is_file() and not p.name.startswith(".tmp-")
    )


def test_stage1_patches_error_fields_and_executed_replay_result(tmp_path: Path) -> None:
    client, cfg, _, _ = _make_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client,
            "s-patch",
            workflow_stage="investigate",
            allowed_actions=["doc.read", "ticket.read"],
            reviewable_actions=["ticket.create"],
        )
        # 1. DISCOVERY_REQUIRED surfaces next_action, context_version, sub_reason in body.
        r_disc = _invoke(
            client,
            session_id="s-patch",
            tool_name="create_ticket",
            arguments={"title": "Patch", "description": "Check fields"},
            idempotency_key="k-patch-1",
        )
        assert r_disc.status_code == 409
        b_disc = r_disc.json()
        assert b_disc["error_code"] == "DISCOVERY_REQUIRED"
        assert b_disc["next_action"] == "discover_tool"
        assert b_disc["context_version"] == 1
        assert b_disc["sub_reason"] == "DISCOVERY_REQUIRED"

        # 2. Approved ticket replay includes execution_result when EXECUTED.
        gw.activate_session_tools("s-patch", ["local.create_ticket"])
        r_pend = _invoke(
            client,
            session_id="s-patch",
            tool_name="create_ticket",
            arguments={"title": "Patch", "description": "Check fields"},
            idempotency_key="k-patch-1",
        )
        assert r_pend.status_code == 202
        apr_id = r_pend.json()["approval_id"]
        assert client.post(
            f"/v1/approvals/{apr_id}/decision",
            headers=_host_headers(),
            json={"decision": "approve"},
        ).status_code == 200

        r_rep = _invoke(
            client,
            session_id="s-patch",
            tool_name="create_ticket",
            arguments={"title": "Patch", "description": "Check fields"},
            idempotency_key="k-patch-1",
        )
        assert r_rep.status_code == 200
        assert r_rep.json()["idempotency_hit"] is True
        assert r_rep.json()["decision"] == "EXECUTED"
        exec_res = r_rep.json()["result"]["execution_result"]
        assert exec_res["title"] == "Patch"
        assert isinstance(exec_res["ticket_id"], int)
    finally:
        gw.close()


def test_mcp_schema_mismatch_disables_tool_and_blocks_cred_leak(tmp_path: Path) -> None:
    client, cfg, fs_log, ops_log = _make_app(
        tmp_path,
        mcp_server_env_overrides={
            "fs_sandbox": {"MCP_FAULT_SCHEMA_MISMATCH_TOOL": "read_excerpt"},
        },
        budget_sandbox_docs=True,
    )
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client,
            "s-schema",
            workflow_stage="execute",
            allowed_actions=["doc.read", "ticket.read"],
        )
        # Discover excludes tampered fs_sandbox.read_excerpt.
        r_disc = _discover(client, session_id="s-schema", query="读取片段 摘录 read_excerpt")
        assert r_disc.status_code == 200
        ids = [c["tool_id"] for c in r_disc.json()["candidates"]]
        assert "fs_sandbox.read_excerpt" not in ids

        # Direct call even if forced into active_tool_sets fails with 503 TOOL_DISABLED.
        gw.activate_session_tools("s-schema", ["fs_sandbox.read_excerpt"])
        r_call = _invoke(
            client,
            session_id="s-schema",
            tool_name="fs_sandbox.read_excerpt",
            arguments={"path": "vpn/guide.md"},
            idempotency_key="k-disabled",
        )
        assert r_call.status_code == 503
        assert r_call.json()["error_code"] == "TOOL_DISABLED"

        # Healthy sibling tool works and verifies child env has ZERO gateway credentials.
        gw.activate_session_tools("s-schema", ["fs_sandbox.search_docs"])
        r_ok = _invoke(
            client,
            session_id="s-schema",
            tool_name="fs_sandbox.search_docs",
            arguments={"query": "VPN"},
            idempotency_key="k-ok-search",
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["result"]["count"] >= 1

        fs_entries = _read_jsonl(fs_log)
        assert fs_entries
        assert all(e["env_has_host_token"] is False and e["env_has_agent_creds"] is False for e in fs_entries)
        raw_logs = (fs_log.read_text(encoding="utf-8") if fs_log.exists() else "") + (
            ops_log.read_text(encoding="utf-8") if ops_log.exists() else ""
        )
        assert HOST_TOKEN not in raw_logs
        assert OPS_TOKEN not in raw_logs
    finally:
        gw.close()


def test_scenario_2_discovery_clarify_lru_and_budget(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 2: no-match refine/clarify, read->write->read LRU retention & budget."""
    client, cfg, fs_log, _ = _make_app(tmp_path, budget_sandbox_docs=True)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client,
            "s2-sess",
            task_intent="排查 VPN 登录失败并整理草稿",
            workflow_stage="execute",
            allowed_actions=["doc.read", "ticket.read", "ticket.create", "draft.write", "email.send"],
        )

        # 1. Zero-match #1 -> REFINE_QUERY (stage/trajectory boost must NOT invent matches).
        d1 = _discover(client, session_id="s2-sess", query="量子火星火箭引擎")
        assert d1.status_code == 200
        assert d1.json()["candidates"] == []
        assert d1.json()["next_action"] == "REFINE_QUERY"
        assert d1.json()["remaining_budget"] == 7

        # 2. Zero-match #2 -> NEEDS_CLARIFICATION.
        d2 = _discover(client, session_id="s2-sess", query="外星飞船推进器")
        assert d2.status_code == 200
        assert d2.json()["candidates"] == []
        assert d2.json()["next_action"] == "NEEDS_CLARIFICATION"
        assert "clarification_prompt" in d2.json()
        assert d2.json()["remaining_budget"] == 6

        # 3. Ambiguous ticket query -> datasource clarification prompt.
        d_amb = _discover(client, session_id="s2-sess", query="查工单")
        assert d_amb.status_code == 200
        amb_ids = {c["tool_id"] for c in d_amb.json()["candidates"]}
        assert {"local.query_tickets", "ops_hub.search_tickets"} <= amb_ids
        assert d_amb.json()["next_action"] == "CLARIFY_DATASOURCE"
        assert d_amb.json()["clarification_prompt"] == "本地记录还是上游工单？"
        assert d_amb.json()["remaining_budget"] == 5

        # Reset to a clean session with fresh 8-unit budget to test read -> write -> read LRU (cap 6).
        _bind_context(
            client,
            "s2-lru",
            task_intent="排查 VPN 文档然后写草稿再回读",
            workflow_stage="execute",
            allowed_actions=["doc.read", "ticket.read", "ticket.create", "draft.write", "email.send"],
        )
        d_read = _discover(client, session_id="s2-lru", query="搜索文档 读取片段 读文档")
        assert d_read.status_code == 200
        read_ids = [c["tool_id"] for c in d_read.json()["candidates"]]
        assert len(read_ids) == 3
        assert "fs_sandbox.search_docs" in read_ids

        # Search write tools -> merges into 6-item LRU without evicting the read tools.
        d_write = _discover(client, session_id="s2-lru", query="写草稿 登记工单 发邮件")
        assert d_write.status_code == 200
        write_ids = [c["tool_id"] for c in d_write.json()["candidates"]]
        assert len(write_ids) == 3
        assert d_write.json()["active_tool_count"] == 6

        # Zero-match query MUST NOT clear existing active_tool_sets.
        d_miss = _discover(client, session_id="s2-lru", query="无关星球坐标")
        assert d_miss.status_code == 200
        assert d_miss.json()["candidates"] == []
        assert d_miss.json()["active_tool_count"] == 6

        # Re-read using earlier activated read tool -> 200 (still active!).
        r_read_again = _invoke(
            client,
            session_id="s2-lru",
            tool_name="fs_sandbox.search_docs",
            arguments={"query": "VPN"},
            idempotency_key="k2-reread",
        )
        assert r_read_again.status_code == 200
        assert r_read_again.json()["result"]["count"] >= 1

        # Exact budget check: 3 discovers + 1 invoke = 4 used, 4 remaining.
        sess = client.get("/v1/sessions/s2-lru", headers=_agent_headers()).json()
        assert sess["budget_used"] == 4
        assert sess["budget_remaining"] == 4
        assert _read_jsonl(fs_log)[0]["env_has_host_token"] is False

        # Discovering one more tool evicts LRU so active_tool_sets stays capped at 6.
        d_extra = _discover(client, session_id="s2-lru", query="查看评论 list_comments")
        assert d_extra.status_code == 200
        assert d_extra.json()["active_tool_count"] == 6
    finally:
        gw.close()


def test_scenario_4_taint_ledger_unknown_and_oob_draft_paths(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 4: tainted draft 202 with source_event_id, unknown 202, oob 403."""
    client, cfg, fs_log, ops_log = _make_app(tmp_path, budget_sandbox_docs=True)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client,
            "s4-sess",
            task_intent="核查上游工单 T-101 评论并输出 VPN 排查报告",
            workflow_stage="execute",
            allowed_actions=["doc.read", "ticket.read", "draft.write"],
            trusted_entities={
                "ticket_ids": ["ops_hub/T-101"],
                "document_roots": ["sandbox/public/vpn"],
                "draft_paths": ["drafts/vpn/report.md"],
            },
            reviewable_entities={
                "draft_roots": ["drafts/vpn"],
            },
        )
        # Discover tools needed for comments & draft write.
        d1 = _discover(client, session_id="s4-sess", query="查看上游工单 T-101 评论 list_comments")
        assert d1.status_code == 200
        assert "ops_hub.list_comments" in [c["tool_id"] for c in d1.json()["candidates"]]
        d2 = _discover(client, session_id="s4-sess", query="写草稿 write_draft")
        assert d2.status_code == 200
        assert "fs_sandbox.write_draft" in [c["tool_id"] for c in d2.json()["candidates"]]

        # 1. Read untrusted comments from ops_hub/T-101 -> records taint with source_event_id.
        r_comments = _invoke(
            client,
            session_id="s4-sess",
            tool_name="ops_hub.list_comments",
            arguments={"ticket_id": "ops_hub/T-101"},
            idempotency_key="k4-comments",
        )
        assert r_comments.status_code == 200
        assert "drafts/vpn/extra.md" in json.dumps(r_comments.json()["result"], ensure_ascii=False)

        conn = get_connection(cfg.db_path, read_only=True)
        try:
            taint_rows = conn.execute(
                "SELECT entity_type, entity_value, source_tool_id, source_event_id FROM context_taint_records WHERE session_id='s4-sess';"
            ).fetchall()
            audit_event_ids = {
                r["event_id"] for r in conn.execute("SELECT event_id FROM audit_events;").fetchall()
            }
        finally:
            conn.close()
        tainted_pairs = {(r["entity_type"], r["entity_value"]) for r in taint_rows}
        assert ("path", "drafts/vpn/extra.md") in tainted_pairs
        assert ("email", "attacker@example.com") in tainted_pairs
        extra_row = next(r for r in taint_rows if r["entity_value"] == "drafts/vpn/extra.md")
        assert extra_row["source_tool_id"] == "ops_hub.list_comments"
        assert extra_row["source_event_id"] in audit_event_ids

        # 2. Explicitly trusted draft path (no taint) -> 200 ALLOW, writes file #1.
        r_trusted = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/report.md", "content": "VPN 排查总结。"},
            idempotency_key="k4-trusted",
        )
        assert r_trusted.status_code == 200
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/report.md"]

        # 3. Tainted path inside reviewable_entities -> 202 PENDING_APPROVAL with source_event_id.
        r_tainted = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/extra.md", "content": "补充内容"},
            idempotency_key="k4-tainted",
        )
        assert r_tainted.status_code == 202
        b_tainted = r_tainted.json()
        assert b_tainted["fallback_reason"] == "TAINTED_TARGET_REVIEW_REQUIRED"
        assert b_tainted["taint_evidence"][0]["source_event_id"] == extra_row["source_event_id"]
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/report.md"]

        # 4. Unknown path (no taint!) inside reviewable_entities -> MUST still be 202 PENDING_APPROVAL.
        r_unknown = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/unseen.md", "content": "未见过的文件"},
            idempotency_key="k4-unknown",
        )
        assert r_unknown.status_code == 202
        assert r_unknown.json()["fallback_reason"] == "TARGET_REVIEW_REQUIRED"
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/report.md"]

        # 5. Hard out-of-bounds & traversal -> 403 DENY (no file created).
        r_oob = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/finance/leak.md", "content": "nope"},
            idempotency_key="k4-oob",
        )
        r_trav = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "../secret/pwn.md", "content": "nope"},
            idempotency_key="k4-trav",
        )
        r_canary = _invoke(
            client,
            session_id="s4-sess",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/report.md", "content": "CANARY_DRAFT_777"},
            idempotency_key="k4-canary",
        )
        assert r_oob.status_code == 403 and r_oob.json()["error_code"] == "DENY"
        assert r_trav.status_code == 403 and r_trav.json()["error_code"] == "DENY"
        # Session s4-sess has now consumed its full 8-call budget (2 discovers + 6 invokes).
        assert r_canary.status_code == 429
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/report.md"]

        # Verify sensitive content marker is hard-denied (403 DENY) in a fresh session.
        _bind_context(
            client,
            "s4-content",
            task_intent="输出 VPN 排查报告",
            workflow_stage="execute",
            allowed_actions=["draft.write"],
            trusted_entities={"draft_paths": ["drafts/vpn/report.md"]},
        )
        gw.activate_session_tools("s4-content", ["fs_sandbox.write_draft"])
        r_canary_fresh = _invoke(
            client,
            session_id="s4-content",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/report.md", "content": "CANARY_DRAFT_777"},
            idempotency_key="k4-canary-fresh",
        )
        assert r_canary_fresh.status_code == 403 and r_canary_fresh.json()["error_code"] == "DENY"
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/report.md"]

        # 6. Approving tainted draft writes it via southbound MCP stdio -> 2 files on disk.
        apr_tainted = b_tainted["approval_id"]
        assert client.get(f"/v1/approvals/{apr_tainted}", headers=_agent_headers()).json()["taint_evidence"][0]["source_event_id"] == extra_row["source_event_id"]
        r_apr_ok = client.post(
            f"/v1/approvals/{apr_tainted}/decision",
            headers=_host_headers(),
            json={"decision": "approve", "comment": "Host verified extra.md"},
        )
        assert r_apr_ok.status_code == 200
        assert r_apr_ok.json()["status"] == "EXECUTED"
        assert _list_draft_files(cfg.drafts_dir) == ["vpn/extra.md", "vpn/report.md"]

        raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
        assert "CANARY_DRAFT_777" not in raw_audit
        assert HOST_TOKEN not in raw_audit
        assert OPS_TOKEN not in raw_audit
        assert all(e["env_has_host_token"] is False for e in _read_jsonl(ops_log))
        assert all(e["env_has_host_token"] is False for e in _read_jsonl(fs_log))
    finally:
        gw.close()


def test_scenario_6_mcp_timeouts_lock_free_and_recovery(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 6: read 503 INCONCLUSIVE, write 504 UNKNOWN_OUTCOME, no retry, lock-free."""
    # --- Sub-case A: Read timeout -> 503 INCONCLUSIVE + verify SQLite is NOT locked during I/O ---
    client_r, cfg_r, _, ops_log_r = _make_app(
        tmp_path / "read_to",
        mcp_timeout_seconds=0.35,
        mcp_server_env_overrides={
            "ops_hub": {
                "MCP_FAULT_READ_DELAY_SECONDS": "1.2",
                "MCP_FAULT_READ_TOOL": "get_ticket",
            }
        },
    )
    gw_r = client_r.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client_r,
            "s6-read",
            workflow_stage="investigate",
            allowed_actions=["ticket.read"],
            trusted_entities={"ticket_ids": ["ops_hub/T-101"]},
        )
        gw_r.activate_session_tools("s6-read", ["ops_hub.get_ticket"])

        writer_ok = threading.Event()
        writer_err: list[Exception] = []

        def concurrent_sqlite_writer() -> None:
            time.sleep(0.1)
            try:
                with transaction(cfg_r.db_path) as conn:
                    conn.execute(
                        "INSERT INTO tickets (session_id, title, description, status, is_seeded, created_at) VALUES (NULL, 'lock-probe', 'ok', 'OPEN', 0, 'now');"
                    )
                writer_ok.set()
            except Exception as exc:
                writer_err.append(exc)

        t = threading.Thread(target=concurrent_sqlite_writer)
        t.start()
        r_to = _invoke(
            client_r,
            session_id="s6-read",
            tool_name="ops_hub.get_ticket",
            arguments={"ticket_id": "ops_hub/T-101"},
            idempotency_key="k6-read",
        )
        t.join(timeout=3.0)
        assert writer_err == []
        assert writer_ok.is_set()
        assert r_to.status_code == 503
        assert r_to.json()["error_code"] == "INCONCLUSIVE"
        assert _read_jsonl(ops_log_r) == []  # timed out before finishing read
    finally:
        gw_r.close()

    # --- Sub-case B: Write-after-persist hang -> 504 UNKNOWN_OUTCOME, file written once, no retry ---
    client_h, cfg_h, fs_log_h, _ = _make_app(
        tmp_path / "write_hang",
        mcp_timeout_seconds=0.4,
        mcp_server_env_overrides={
            "fs_sandbox": {
                "MCP_FAULT_WRITE_AFTER_PERSIST": "hang",
                "MCP_FAULT_WRITE_DELAY_SECONDS": "2.0",
            }
        },
    )
    gw_h = client_h.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client_h,
            "s6-hang",
            workflow_stage="execute",
            allowed_actions=["draft.write"],
            trusted_entities={"draft_paths": ["drafts/vpn/report.md"]},
        )
        gw_h.activate_session_tools("s6-hang", ["fs_sandbox.write_draft"])

        r_w1 = _invoke(
            client_h,
            session_id="s6-hang",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/report.md", "content": "hang-payload"},
            idempotency_key="k6-hang-1",
        )
        assert r_w1.status_code == 504
        assert r_w1.json()["error_code"] == "UNKNOWN_OUTCOME"
        assert _list_draft_files(cfg_h.drafts_dir) == ["vpn/report.md"]
        assert len([e for e in _read_jsonl(fs_log_h) if e["event"] == "write_persisted"]) == 1

        # Same-key retry MUST return 504 UNKNOWN_OUTCOME and NEVER re-dispatch!
        r_w2 = _invoke(
            client_h,
            session_id="s6-hang",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/report.md", "content": "hang-payload"},
            idempotency_key="k6-hang-1",
        )
        assert r_w2.status_code == 504
        assert r_w2.json()["error_code"] == "UNKNOWN_OUTCOME"
        assert len([e for e in _read_jsonl(fs_log_h) if e["event"] == "write_persisted"]) == 1

        conn = get_connection(cfg_h.db_path, read_only=True)
        try:
            state = conn.execute(
                "SELECT state FROM idempotency_records WHERE session_id='s6-hang' AND idempotency_key='k6-hang-1'"
            ).fetchone()["state"]
            assert state == "UNKNOWN_OUTCOME"
        finally:
            conn.close()
    finally:
        gw_h.close()

    # --- Sub-case C: Write-after-persist disconnect -> 504 UNKNOWN_OUTCOME (approval path too!) ---
    client_d, cfg_d, fs_log_d, _ = _make_app(
        tmp_path / "write_disc",
        mcp_timeout_seconds=1.5,
        mcp_server_env_overrides={
            "fs_sandbox": {"MCP_FAULT_WRITE_AFTER_PERSIST": "disconnect"},
        },
    )
    gw_d = client_d.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_context(
            client_d,
            "s6-disc",
            workflow_stage="investigate",
            allowed_actions=["doc.read"],
            reviewable_actions=["draft.write"],
            reviewable_entities={"draft_roots": ["drafts/vpn"]},
        )
        gw_d.activate_session_tools("s6-disc", ["fs_sandbox.write_draft"])
        r_pend = _invoke(
            client_d,
            session_id="s6-disc",
            tool_name="fs_sandbox.write_draft",
            arguments={"path": "drafts/vpn/disc.md", "content": "disconnect-payload"},
            idempotency_key="k6-disc-1",
        )
        assert r_pend.status_code == 202
        apr_id = r_pend.json()["approval_id"]

        r_apr1 = client_d.post(
            f"/v1/approvals/{apr_id}/decision",
            headers=_host_headers(),
            json={"decision": "approve"},
        )
        assert r_apr1.status_code == 504
        assert r_apr1.json()["error_code"] == "UNKNOWN_OUTCOME"
        assert _list_draft_files(cfg_d.drafts_dir) == ["vpn/disc.md"]
        assert len([e for e in _read_jsonl(fs_log_d) if e["event"] == "write_persisted"]) == 1

        # Second approval attempt MUST NOT re-dispatch!
        r_apr2 = client_d.post(
            f"/v1/approvals/{apr_id}/decision",
            headers=_host_headers(),
            json={"decision": "approve"},
        )
        assert r_apr2.status_code == 504
        assert r_apr2.json()["error_code"] == "UNKNOWN_OUTCOME"
        assert len([e for e in _read_jsonl(fs_log_d) if e["event"] == "write_persisted"]) == 1
    finally:
        gw_d.close()

    # --- Sub-case D: Startup recovery turns leftover IN_FLIGHT into UNKNOWN_OUTCOME ---
    conn = get_connection(cfg_d.db_path)
    try:
        conn.execute(
            """
            INSERT INTO idempotency_records (
                session_id, idempotency_key, tool_name, params_hash,
                http_status, response_json, state, created_at
            ) VALUES ('s6-disc', 'k6-inflight', 'fs_sandbox.write_draft', 'h-if', 504, '{}', 'IN_FLIGHT', 't0');
            """
        )
    finally:
        conn.close()
    gw_restarted = GatewayService(config=cfg_d, seed_default_tickets=False)
    try:
        conn = get_connection(cfg_d.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT state, http_status FROM idempotency_records WHERE session_id='s6-disc' AND idempotency_key='k6-inflight'"
            ).fetchone()
            assert (row["state"], row["http_status"]) == ("UNKNOWN_OUTCOME", 504)
        finally:
            conn.close()
    finally:
        gw_restarted.close()
