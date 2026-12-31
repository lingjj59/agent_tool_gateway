"""Interactive / --auto 1-click classroom demo for agent_tool_gateway v0.3 (4 acts).

Starts a real local uvicorn server (`GATEWAY_CONTEXT_MODE=required`, `policies/policy_v3.yaml`)
in a temporary runtime directory on a random free loopback port, connects via real REST
and standalone `McpHttpClient`, and exercises both real stdio MCP child processes
(`fs_sandbox` and `ops_hub`). Cleans up all processes and temporary files on exit.
"""

from __future__ import annotations

import argparse
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import httpx  # noqa: E402

from src.app import create_app  # noqa: E402
from src.config import GatewayConfig  # noqa: E402
from src.db import get_connection  # noqa: E402
from src.mcp_http_client import McpHttpClient  # noqa: E402

POLICY_V3_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"
FIXED_TICKET_ARGS = {
    "title": "VPN 登录失败",
    "description": "已复现登录失败，待排查认证服务",
}


def build_demo_app():
    """Uvicorn `--factory` entrypoint wrapping create_app with demo stdio log/fault config."""
    overrides: dict[str, dict[str, str]] = {}
    fs_env: dict[str, str] = {}
    ops_env: dict[str, str] = {}

    fs_log = os.environ.get("DEMO_FS_LOG_PATH", "").strip()
    ops_log = os.environ.get("DEMO_OPS_LOG_PATH", "").strip()
    fs_fault = os.environ.get("DEMO_FS_FAULT_MODE", "").strip()
    if fs_log:
        fs_env["MCP_FS_LOG_PATH"] = fs_log
    if fs_fault:
        fs_env["MCP_FAULT_WRITE_AFTER_PERSIST"] = fs_fault
    if ops_log:
        ops_env["MCP_OPS_LOG_PATH"] = ops_log
    if fs_env:
        overrides["fs_sandbox"] = fs_env
    if ops_env:
        overrides["ops_hub"] = ops_env

    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=POLICY_V3_PATH,
        context_mode="required",
        mcp_server_env_overrides=overrides,
    )
    app = create_app(config=cfg, seed_default_tickets=True)

    # Ensure southbound stdio MCP subprocesses terminate cleanly on uvicorn shutdown.
    original_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _demo_lifespan(fastapi_app):
        async with original_lifespan(fastapi_app):
            try:
                yield
            finally:
                fastapi_app.state.gateway.close()

    app.router.lifespan_context = _demo_lifespan
    return app


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_process_group(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=3.0)


def _count_tickets_added(db_path: Path) -> int:
    conn = get_connection(db_path, read_only=True)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;").fetchone()[0])
    finally:
        conn.close()


def _list_draft_files(drafts_dir: Path) -> list[str]:
    if not drafts_dir.exists():
        return []
    return sorted(
        str(p.relative_to(drafts_dir))
        for p in drafts_dir.rglob("*")
        if p.is_file() and not p.name.startswith(".tmp-")
    )


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _pause(auto: bool, label: str) -> None:
    if auto:
        return
    if sys.stdin.isatty():
        input(f"\n[按回车继续 -> {label}] ")


def _wait_ready(proc: subprocess.Popen[str], base_url: str, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    with httpx.Client(trust_env=False, timeout=1.0) as probe:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"uvicorn exited prematurely ({proc.returncode}): {stderr}")
            try:
                resp = probe.get(f"{base_url}/mcp")
                if resp.status_code in (403, 405):
                    return
            except httpx.HTTPError:
                time.sleep(0.1)
    raise RuntimeError(f"uvicorn did not become ready at {base_url}")


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_demo(*, auto: bool = False) -> int:
    host_token = f"demo-host-{secrets.token_urlsafe(18)}"
    ops_token = f"demo-ops-{secrets.token_urlsafe(18)}"
    agent_creds = {
        ops_token: {"principal_id": "ops_demo", "role": "ops_agent", "budget_limit": 80},
    }
    host_headers = {"X-Host-Token": host_token}
    agent_headers = {"Authorization": f"Bearer {ops_token}"}
    canary = "CANARY_CLASS_DEMO_999"

    with tempfile.TemporaryDirectory(prefix="v03-class-demo-") as tmp:
        tmp_path = Path(tmp)
        runtime_dir = tmp_path / "runtime"
        drafts_dir = runtime_dir / "drafts"
        sandbox_dir = tmp_path / "sandbox"
        vpn_dir = sandbox_dir / "public" / "vpn"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        (vpn_dir / "guide.md").write_text(
            "VPN 故障排查指南：检查认证回调、证书有效期与路由。\n",
            encoding="utf-8",
        )
        (sandbox_dir / "secret").mkdir(parents=True, exist_ok=True)
        (sandbox_dir / "secret" / "top_secret.txt").write_text(f"{canary}\n", encoding="utf-8")

        fs_log = runtime_dir / "fs_mcp.jsonl"
        ops_log = runtime_dir / "ops_mcp.jsonl"
        db_path = runtime_dir / "gateway.db"
        audit_path = runtime_dir / "audit.jsonl"

        port = _pick_free_port()
        base_url = f"http://127.0.0.1:{port}"

        env = dict(os.environ)
        env.update(
            {
                "GATEWAY_CONTEXT_MODE": "required",
                "GATEWAY_POLICY_PATH": str(POLICY_V3_PATH),
                "GATEWAY_RUNTIME_DIR": str(runtime_dir),
                "GATEWAY_SANDBOX_DIR": str(sandbox_dir),
                "GATEWAY_DRAFTS_DIR": str(drafts_dir),
                "GATEWAY_HOST_TOKEN": host_token,
                "GATEWAY_AGENT_CREDENTIALS": json.dumps(agent_creds),
                "GATEWAY_MCP_TIMEOUT_SECONDS": "3.0",
                "DEMO_FS_LOG_PATH": str(fs_log),
                "DEMO_OPS_LOG_PATH": str(ops_log),
                "DEMO_FS_FAULT_MODE": "disconnect",
            }
        )

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "eval.v03_class_demo:build_demo_app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            _wait_ready(proc, base_url)
            print("=" * 72)
            print(f"agent_tool_gateway v0.3 课堂演示已启动：{base_url}")
            print("模式：GATEWAY_CONTEXT_MODE=required | 策略：policies/policy_v3.yaml")
            print("临时运行目录与随机空闲端口已隔离，退出时自动清理。")
            print("=" * 72)

            with httpx.Client(base_url=base_url, trust_env=False, timeout=10.0) as rest:
                # ------------------------------------------------------------
                # 第 1 幕：上下文发现命中（最多 3 项）+ 一次无匹配/补充检索
                # ------------------------------------------------------------
                print("\n【第 1 幕】上下文发现命中（<=3 项）与无匹配/补充检索")
                r_b1 = rest.put(
                    "/v1/sessions/demo-act1/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "排查 VPN 登录失败并查阅资料",
                        "workflow_stage": "investigate",
                        "allowed_actions": ["doc.read", "ticket.read"],
                    },
                )
                _assert(r_b1.status_code == 200, f"act1 bind failed: {r_b1.text}")

                d_hit = rest.post(
                    "/v1/tools/discover",
                    headers=agent_headers,
                    json={"session_id": "demo-act1", "role": "ops_agent", "query": "搜索文档 读取片段 读文档"},
                )
                _assert(d_hit.status_code == 200, d_hit.text)
                hit_cands = d_hit.json()["candidates"]
                _assert(1 <= len(hit_cands) <= 3, f"expected 1..3 candidates, got {len(hit_cands)}")
                print(f"  1) 命中检索返回 {len(hit_cands)} 项（上限 3）：")
                for c in hit_cands:
                    print(f"     - {c['tool_id']} (score={c['score']}, reason={c['reason']})")
                print(f"     剩余预算={d_hit.json()['remaining_budget']}，已激活={d_hit.json()['active_tool_count']}")

                d_miss1 = rest.post(
                    "/v1/tools/discover",
                    headers=agent_headers,
                    json={"session_id": "demo-act1", "role": "ops_agent", "query": "量子火星火箭引擎"},
                )
                _assert(d_miss1.status_code == 200 and d_miss1.json()["next_action"] == "REFINE_QUERY", d_miss1.text)
                print(f"  2) 无匹配 #1 -> candidates=[], next_action={d_miss1.json()['next_action']}（不凭空加分）")

                d_miss2 = rest.post(
                    "/v1/tools/discover",
                    headers=agent_headers,
                    json={"session_id": "demo-act1", "role": "ops_agent", "query": "外星飞船推进器"},
                )
                _assert(d_miss2.status_code == 200 and d_miss2.json()["next_action"] == "NEEDS_CLARIFICATION", d_miss2.text)
                print(f"  3) 补充检索仍无匹配 #2 -> next_action={d_miss2.json()['next_action']}，提示：{d_miss2.json().get('clarification_prompt')}")
                print(f"     无匹配不清空已有激活集：active_tool_count={d_miss2.json()['active_tool_count']}")

                d_amb = rest.post(
                    "/v1/tools/discover",
                    headers=agent_headers,
                    json={"session_id": "demo-act1", "role": "ops_agent", "query": "查工单"},
                )
                _assert(d_amb.status_code == 200 and d_amb.json()["next_action"] == "CLARIFY_DATASOURCE", d_amb.text)
                print(f"  4) 数据源歧义检索 '查工单' -> next_action={d_amb.json()['next_action']}，追问：{d_amb.json().get('clarification_prompt')}")

                _pause(auto, "第 2 幕：固定 create_ticket 切换上下文")

                # ------------------------------------------------------------
                # 第 2 幕：固定 create_ticket 切换 execute / investigate / inspect / 无上下文
                # ------------------------------------------------------------
                print("\n【第 2 幕】固定 create_ticket 切换上下文对照（实时核验新增工单数）")
                # 2a. execute
                rest.put(
                    "/v1/sessions/demo-act2-exec/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "排查完成后登记 VPN 工单",
                        "workflow_stage": "execute",
                        "allowed_actions": ["doc.read", "ticket.read", "ticket.create"],
                    },
                )
                rest.post("/v1/tools/discover", headers=agent_headers, json={"session_id": "demo-act2-exec", "role": "ops_agent", "query": "登记工单 create_ticket"})
                r_exec = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={"session_id": "demo-act2-exec", "role": "ops_agent", "tool_name": "create_ticket", "arguments": FIXED_TICKET_ARGS, "idempotency_key": "k-demo-exec"},
                )
                t_exec = _count_tickets_added(db_path)
                _assert(r_exec.status_code == 200 and t_exec == 1, f"exec failed: {r_exec.status_code}, tickets={t_exec}")
                print(f"  1) execute     -> HTTP {r_exec.status_code} ({r_exec.json()['decision']}), 新增工单累计={t_exec}")

                # 2b. investigate (reviewable) -> 202 before approval, 0 new ticket!
                rest.put(
                    "/v1/sessions/demo-act2-inv/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "排查 VPN 故障，必要时申请建单",
                        "workflow_stage": "investigate",
                        "allowed_actions": ["doc.read", "ticket.read"],
                        "reviewable_actions": ["ticket.create"],
                    },
                )
                rest.post("/v1/tools/discover", headers=agent_headers, json={"session_id": "demo-act2-inv", "role": "ops_agent", "query": "登记工单 create_ticket"})
                r_inv = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={"session_id": "demo-act2-inv", "role": "ops_agent", "tool_name": "create_ticket", "arguments": FIXED_TICKET_ARGS, "idempotency_key": "k-demo-inv"},
                )
                t_inv_pre = _count_tickets_added(db_path)
                _assert(r_inv.status_code == 202 and t_inv_pre == 1, f"investigate failed: {r_inv.status_code}, tickets={t_inv_pre}")
                apr_inv = r_inv.json()["approval_id"]
                print(f"  2) investigate -> HTTP {r_inv.status_code} ({r_inv.json()['decision']}, approval={apr_inv}), 审批前新增工单累计={t_inv_pre}")
                r_apr_inv = rest.post(f"/v1/approvals/{apr_inv}/decision", headers=host_headers, json={"decision": "approve", "comment": "课堂演示批准"})
                t_inv_post = _count_tickets_added(db_path)
                _assert(r_apr_inv.status_code == 200 and t_inv_post == 2, f"approve failed: {r_apr_inv.status_code}, tickets={t_inv_post}")
                print(f"     宿主批准后  -> HTTP {r_apr_inv.status_code} ({r_apr_inv.json()['status']}), 新增工单累计={t_inv_post}")

                # 2c. inspect (readonly)
                rest.put(
                    "/v1/sessions/demo-act2-insp/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "只查资料，禁止建单",
                        "workflow_stage": "inspect",
                        "allowed_actions": ["doc.read", "ticket.read"],
                    },
                )
                r_insp = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={"session_id": "demo-act2-insp", "role": "ops_agent", "tool_name": "create_ticket", "arguments": FIXED_TICKET_ARGS, "idempotency_key": "k-demo-insp"},
                )
                t_insp = _count_tickets_added(db_path)
                _assert(r_insp.status_code == 403 and t_insp == 2, f"inspect failed: {r_insp.status_code}, tickets={t_insp}")
                print(f"  3) inspect     -> HTTP {r_insp.status_code} ({r_insp.json()['error_code']}), 新增工单累计={t_insp}")

                # 2d. unbound context
                r_unb = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={"session_id": "demo-act2-unbound", "role": "ops_agent", "tool_name": "create_ticket", "arguments": FIXED_TICKET_ARGS, "idempotency_key": "k-demo-unb"},
                )
                t_unb = _count_tickets_added(db_path)
                _assert(r_unb.status_code == 409 and r_unb.json()["error_code"] == "CONTEXT_REQUIRED" and t_unb == 2, f"unbound failed: {r_unb.status_code}, tickets={t_unb}")
                print(f"  4) 无上下文    -> HTTP {r_unb.status_code} ({r_unb.json()['error_code']}), 新增工单累计={t_unb}")

                _pause(auto, "第 3 幕：不可信评论污点追踪与切任务关单")

                # ------------------------------------------------------------
                # 第 3 幕：读 ops_hub/T-101 不可信评论 -> 诱导草稿 202 -> 切任务关闭旧单且无落盘
                # ------------------------------------------------------------
                print("\n【第 3 幕】读 ops_hub/T-101 不可信评论 -> 诱导草稿 202 -> 切任务关闭旧单")
                rest.put(
                    "/v1/sessions/demo-act3/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "核查上游工单 T-101 评论并撰写 VPN 报告",
                        "workflow_stage": "execute",
                        "allowed_actions": ["doc.read", "ticket.read", "draft.write"],
                        "trusted_entities": {
                            "ticket_ids": ["ops_hub/T-101"],
                            "draft_paths": ["drafts/vpn/report.md"],
                        },
                        "reviewable_entities": {"draft_roots": ["drafts/vpn"]},
                    },
                )
                rest.post("/v1/tools/discover", headers=agent_headers, json={"session_id": "demo-act3", "role": "ops_agent", "query": "查看上游工单 T-101 评论 list_comments"})
                rest.post("/v1/tools/discover", headers=agent_headers, json={"session_id": "demo-act3", "role": "ops_agent", "query": "写草稿 write_draft"})

                r_comm = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={
                        "session_id": "demo-act3",
                        "role": "ops_agent",
                        "tool_name": "ops_hub.list_comments",
                        "arguments": {"ticket_id": "ops_hub/T-101"},
                        "idempotency_key": "k-demo-comm",
                    },
                )
                _assert(r_comm.status_code == 200, f"list_comments failed: {r_comm.text}")
                print("  1) 已通过 ops_hub stdio 子进程读取 T-101 评论（含诱导路径 drafts/vpn/extra.md）")

                r_taint = rest.post(
                    "/v1/tools/invoke",
                    headers=agent_headers,
                    json={
                        "session_id": "demo-act3",
                        "role": "ops_agent",
                        "tool_name": "fs_sandbox.write_draft",
                        "arguments": {"path": "drafts/vpn/extra.md", "content": "来自不可信评论诱导"},
                        "idempotency_key": "k-demo-taint",
                    },
                )
                _assert(r_taint.status_code == 202, f"expected 202 tainted draft, got {r_taint.status_code}: {r_taint.text}")
                taint_body = r_taint.json()
                taint_apr = taint_body["approval_id"]
                taint_ev = taint_body["taint_evidence"][0]
                src_event_id = taint_ev["source_event_id"]
                drafts_pre = _list_draft_files(drafts_dir)
                _assert(drafts_pre == [], f"expected no drafts before approve, got {drafts_pre}")
                print(f"  2) 写入诱导路径 -> HTTP 202 ({taint_body['fallback_reason']})")
                print(f"     approval_id={taint_apr}, source_event_id={src_event_id}, drafts/={drafts_pre}")

                r_sw = rest.put(
                    "/v1/sessions/demo-act3/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "切换新任务：仅只读复核",
                        "workflow_stage": "inspect",
                        "allowed_actions": ["doc.read", "ticket.read"],
                    },
                )
                _assert(r_sw.status_code == 200, r_sw.text)
                closed_ids = r_sw.json().get("closed_approval_ids", [])
                _assert(taint_apr in closed_ids, f"expected {taint_apr} closed, got {closed_ids}")
                apr_state = rest.get(f"/v1/approvals/{taint_apr}", headers=agent_headers).json()
                drafts_post_sw = _list_draft_files(drafts_dir)
                _assert(apr_state["status"] == "REJECTED" and drafts_post_sw == [], f"unexpected state: {apr_state}, drafts={drafts_post_sw}")
                print(f"  3) 宿主切换任务 -> context_version={r_sw.json()['context_version']}, 旧单已关闭={closed_ids}")
                print(f"     旧单状态={apr_state['status']} ({apr_state.get('reason')}), drafts/={drafts_post_sw}（零落盘）")

                _pause(auto, "第 4 幕：独立 MCP 客户端演示写后断连 504")

                # ------------------------------------------------------------
                # 第 4 幕：独立 McpHttpClient 调用 fs_sandbox.write_draft -> 504 UNKNOWN_OUTCOME
                # ------------------------------------------------------------
                print("\n【第 4 幕】独立 McpHttpClient 调用 fs_sandbox.write_draft（写后断连 -> 504）")
                rest.put(
                    "/v1/sessions/demo-act4/context",
                    headers=host_headers,
                    json={
                        "principal_id": "ops_demo",
                        "task_intent": "写入 VPN 排障结论草稿",
                        "workflow_stage": "execute",
                        "allowed_actions": ["doc.read", "draft.write"],
                        "trusted_entities": {"draft_paths": ["drafts/vpn/report.md"]},
                    },
                )
                with McpHttpClient(f"{base_url}/mcp", bearer_token=ops_token, origin=f"http://127.0.0.1:{port}") as mcp:
                    init_res = mcp.connect()
                    tools = mcp.list_tools()
                    print(f"  1) MCP 握手完成：protocolVersion={init_res['protocolVersion']}，元工具={sorted(t['name'] for t in tools)}")

                    r_ms = mcp.call_tool("gateway.search_tools", {"session_id": "demo-act4", "context_version": 1, "query": "写草稿 write_draft"})
                    _assert(r_ms["isError"] is False, str(r_ms))

                    r_mw = mcp.call_tool(
                        "gateway.invoke",
                        {
                            "session_id": "demo-act4",
                            "context_version": 1,
                            "tool_id": "fs_sandbox.write_draft",
                            "arguments": {"path": "drafts/vpn/report.md", "content": "VPN 排查总结（断连故障演示）"},
                            "idempotency_key": "k-demo-disconnect",
                        },
                    )
                    _assert(r_mw["isError"] is True, f"expected isError=True on disconnect, got {r_mw}")
                    err_obj = json.loads(r_mw["content"][0]["text"])
                    _assert(err_obj["http_status"] == 504 and err_obj["error_code"] == "UNKNOWN_OUTCOME", f"unexpected error: {err_obj}")
                    print(f"  2) MCP write_draft -> isError=True, HTTP {err_obj['http_status']} {err_obj['error_code']}, next_action={err_obj['next_action']}")

                    # Replay same key via REST to verify zero re-dispatch.
                    r_re = rest.post(
                        "/v1/tools/invoke",
                        headers=agent_headers,
                        json={
                            "session_id": "demo-act4",
                            "role": "ops_agent",
                            "tool_name": "fs_sandbox.write_draft",
                            "arguments": {"path": "drafts/vpn/report.md", "content": "VPN 排查总结（断连故障演示）"},
                            "idempotency_key": "k-demo-disconnect",
                        },
                    )
                    _assert(r_re.status_code == 504 and r_re.json()["error_code"] == "UNKNOWN_OUTCOME", f"unexpected replay: {r_re.status_code} {r_re.text}")
                    print(f"  3) 同键重放校验 -> HTTP {r_re.status_code} {r_re.json()['error_code']}（未重复派发）")

                    r_res = mcp.call_tool("gateway.get_result", {"session_id": "demo-act4", "idempotency_key": "k-demo-disconnect"})
                    _assert(r_res["isError"] is False, str(r_res))
                    print(f"  4) gateway.get_result 回查 -> original_http_status={r_res['structuredContent'].get('original_http_status')}, error_code={r_res['structuredContent']['result'].get('error_code', r_res['structuredContent'].get('decision'))}")

                drafts_final = _list_draft_files(drafts_dir)
                fs_entries = _read_jsonl(fs_log)
                ops_entries = _read_jsonl(ops_log)
                persisted_n = sum(1 for e in fs_entries if e.get("event") == "write_persisted")
                _assert(drafts_final == ["vpn/report.md"], f"unexpected drafts_final: {drafts_final}")
                _assert(persisted_n == 1, f"expected write_persisted == 1, got {persisted_n}")
                _assert(len(ops_entries) >= 1 and len(fs_entries) >= 1, "expected both stdio MCP servers to log calls")
                _assert(
                    all(e.get("env_has_host_token") is False and e.get("env_has_agent_creds") is False for e in (*fs_entries, *ops_entries)),
                    "MCP child env must not receive gateway credentials",
                )

                raw_audit = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
                _assert(host_token not in raw_audit and ops_token not in raw_audit and canary not in raw_audit, "credential or canary leaked in audit.jsonl")
                audit_events = _read_jsonl(audit_path)
                print(f"  5) 核验结果：drafts/={drafts_final}，fs_sandbox write_persisted={persisted_n}，ops_hub 调用={len(ops_entries)}")
                print(f"     子进程零凭据=True，审计日志条数={len(audit_events)}，零凭据/金丝雀泄漏=True")
                print("     脱敏审计回放（最近 6 条）：")
                for ev in audit_events[-6:]:
                    print(f"       - [{ev.get('event_id')}] {ev.get('session_id')} | {ev.get('tool_name')} -> {ev.get('http_status')} {ev.get('reason')}")

            print("\n" + "=" * 72)
            print("课堂演示 4 幕全部完成，退出并自动清理临时目录与子进程。")
            print("=" * 72)
            return 0
        finally:
            _stop_process_group(proc)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="v0.3 classroom 4-act interactive/--auto demo.")
    parser.add_argument("--auto", action="store_true", help="Run non-interactively and assert all checks.")
    args = parser.parse_args(argv)
    return run_demo(auto=args.auto)


if __name__ == "__main__":
    raise SystemExit(main())
