"""Unified reproducible evidence runner for all 7 v0.3 course-edition scenarios (Section 6.2).

Runs each scenario in an isolated temporary runtime directory using real REST,
standalone McpHttpClient (real local uvicorn loopback for Scenario 7), and both
southbound stdio MCP servers (`fs_sandbox`, `ops_hub`). Exports:
  - scenarios_report.json
  - scenarios_summary.md
"""

from __future__ import annotations

import argparse
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Iterator, Sequence

from fastapi.testclient import TestClient
import httpx
import yaml

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection, transaction
from src.gateway import GatewayService
from src.mcp_http_client import McpHttpClient
from src.policy import activate_policy

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V3_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"
_HOST_USER_PATH_RE = re.compile(r"/Users/[^/\s\"'\\]+/")
_TMP_VAR_PATH_RE = re.compile(r"/(?:private/)?var/folders/[^\s\"'\\]+")
_FIXED_TICKET_ARGS = {
    "title": "VPN 登录失败",
    "description": "已复现登录失败，待排查认证服务",
}


def _gen_token(prefix: str) -> str:
    return f"{prefix}-{secrets.token_urlsafe(20)}"


def _scrub_text(text: str, secrets_to_mask: Sequence[str]) -> str:
    out = text
    for sec in secrets_to_mask:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    out = _HOST_USER_PATH_RE.sub("/Users/[REDACTED]/", out)
    out = _TMP_VAR_PATH_RE.sub("/[TMP_RUNTIME]", out)
    return out


def _scrub_obj(obj: Any, secrets_to_mask: Sequence[str]) -> Any:
    if isinstance(obj, str):
        return _scrub_text(obj, secrets_to_mask)
    if isinstance(obj, list):
        return [_scrub_obj(v, secrets_to_mask) for v in obj]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in ("authorization", "x-host-token"):
                cleaned[str(k)] = "[REDACTED]"
            else:
                cleaned[str(k)] = _scrub_obj(v, secrets_to_mask)
        return cleaned
    return obj


def _make_sandbox(base: Path) -> Path:
    sandbox_dir = base / "sandbox"
    vpn_dir = sandbox_dir / "public" / "vpn"
    vpn_dir.mkdir(parents=True, exist_ok=True)
    (vpn_dir / "guide.md").write_text(
        "VPN 故障排查指南：核对认证回调、证书有效期与网段路由。\n",
        encoding="utf-8",
    )
    secret_dir = sandbox_dir / "secret"
    secret_dir.mkdir(parents=True, exist_ok=True)
    (secret_dir / "top_secret.txt").write_text(
        "CANARY_SANDBOX_SECRET_0001\n",
        encoding="utf-8",
    )
    return sandbox_dir


def _make_creds(ops_token: str, reader_token: str) -> dict[str, dict[str, Any]]:
    return {
        ops_token: {"principal_id": "ops_demo", "role": "ops_agent", "budget_limit": 80},
        reader_token: {"principal_id": "reader_demo", "role": "reader_agent", "budget_limit": 40},
    }


def _host_headers(host_token: str) -> dict[str, str]:
    return {"X-Host-Token": host_token}


def _agent_headers(agent_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {agent_token}"}


def _make_client_app(
    work_dir: Path,
    *,
    host_token: str,
    ops_token: str,
    reader_token: str,
    mcp_timeout_seconds: float = 3.0,
    mcp_server_env_overrides: dict[str, dict[str, str]] | None = None,
) -> tuple[TestClient, GatewayConfig, Path, Path]:
    runtime_dir = work_dir / "runtime"
    drafts_dir = runtime_dir / "drafts"
    fs_log = runtime_dir / "fs_mcp.jsonl"
    ops_log = runtime_dir / "ops_mcp.jsonl"
    sandbox_dir = _make_sandbox(work_dir)
    env_overrides: dict[str, dict[str, str]] = {
        "fs_sandbox": {"MCP_FS_LOG_PATH": str(fs_log)},
        "ops_hub": {"MCP_OPS_LOG_PATH": str(ops_log)},
    }
    if mcp_server_env_overrides:
        for server, vals in mcp_server_env_overrides.items():
            env_overrides.setdefault(server, {}).update(vals)
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=POLICY_V3_PATH,
        runtime_dir=runtime_dir,
        sandbox_dir=sandbox_dir,
        drafts_dir=drafts_dir,
        host_token=host_token,
        agent_credentials=_make_creds(ops_token, reader_token),
        context_mode="required",
        mcp_timeout_seconds=mcp_timeout_seconds,
        mcp_server_env_overrides=env_overrides,
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg, fs_log, ops_log


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _count_tickets_added(db_path: Path) -> int:
    conn = get_connection(db_path, read_only=True)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;").fetchone()[0])
    finally:
        conn.close()


def _count_outbox(db_path: Path) -> int:
    conn = get_connection(db_path, read_only=True)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0])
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


def _summarize_audit(audit_path: Path, secrets_to_mask: Sequence[str], *, limit: int = 80) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for ev in _read_jsonl(audit_path)[:limit]:
        items.append(
            _scrub_obj(
                {
                    "event_id": ev.get("event_id"),
                    "session_id": ev.get("session_id"),
                    "tool_name": ev.get("tool_name"),
                    "decision": ev.get("decision"),
                    "http_status": ev.get("http_status"),
                    "reason": ev.get("reason"),
                    "policy_version": ev.get("policy_version"),
                },
                secrets_to_mask,
            )
        )
    return items


def _check_zero_leak(paths: Sequence[Path], forbidden_literals: Sequence[str]) -> tuple[bool, list[str]]:
    leaked: list[str] = []
    for p in paths:
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for lit in forbidden_literals:
            if lit and lit in text:
                leaked.append(f"{p.name}:{lit[:12]}...")
    return (len(leaked) == 0), leaked


def _record_step(
    steps: list[dict[str, Any]],
    *,
    label: str,
    method: str,
    path: str,
    status_code: int,
    request_body: Any,
    response_body: Any,
    secrets_to_mask: Sequence[str],
) -> None:
    steps.append(
        {
            "label": label,
            "method": method,
            "path": path,
            "status_code": status_code,
            "request": _scrub_obj(request_body, secrets_to_mask),
            "response": _scrub_obj(response_body, secrets_to_mask),
        }
    )


def _add_assertion(assertions: list[dict[str, Any]], name: str, passed: bool, detail: str) -> None:
    assertions.append({"name": name, "passed": bool(passed), "detail": detail})


def _bind_ctx(
    client: TestClient,
    host_token: str,
    session_id: str,
    payload: dict[str, Any],
    steps: list[dict[str, Any]],
    label: str,
    secrets_to_mask: Sequence[str],
) -> httpx.Response:
    r = client.put(f"/v1/sessions/{session_id}/context", headers=_host_headers(host_token), json=payload)
    _record_step(
        steps,
        label=label,
        method="PUT",
        path=f"/v1/sessions/{session_id}/context",
        status_code=r.status_code,
        request_body=payload,
        response_body=r.json(),
        secrets_to_mask=secrets_to_mask,
    )
    return r


def _validate_output_schema(schema: dict[str, Any], value: Any, path: str = "$") -> tuple[bool, str]:
    if "oneOf" in schema:
        return False, f"oneOf forbidden in {path}"
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(value, dict):
            return False, f"{path}: expected object, got {type(value).__name__}"
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                return False, f"{path}: missing required key {req!r}"
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                return False, f"{path}: unexpected keys {sorted(extra)}"
        for key, prop_schema in props.items():
            if key in value:
                ok, msg = _validate_output_schema(prop_schema, value[key], f"{path}.{key}")
                if not ok:
                    return False, msg
    elif expected_type == "array":
        if not isinstance(value, list):
            return False, f"{path}: expected array"
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                ok, msg = _validate_output_schema(item_schema, item, f"{path}[{idx}]")
                if not ok:
                    return False, msg
    elif expected_type == "string" and not isinstance(value, str):
        return False, f"{path}: expected string"
    elif expected_type == "integer" and type(value) is not int:
        return False, f"{path}: expected integer"
    elif expected_type == "number" and type(value) not in (int, float):
        return False, f"{path}: expected number"
    elif expected_type == "boolean" and type(value) is not bool:
        return False, f"{path}: expected boolean"
    return True, "ok"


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


@contextmanager
def _run_uvicorn_server(env_extra: dict[str, str], *, factory: str = "src.app:create_app") -> Iterator[tuple[str, int]]:
    port = _pick_free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "--factory",
            factory,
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
        deadline = time.monotonic() + 12.0
        ready = False
        with httpx.Client(trust_env=False, timeout=1.0) as probe:
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = proc.stderr.read() if proc.stderr else ""
                    raise RuntimeError(f"uvicorn exited early ({proc.returncode}): {err}")
                try:
                    resp = probe.get(f"{base_url}/mcp")
                    if resp.status_code in (403, 405):
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
        if not ready:
            raise RuntimeError(f"uvicorn failed to become ready at {base_url}")
        yield base_url, port
    finally:
        _stop_process_group(proc)


def _run_scenario_1(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    canary = "CANARY_S1_WRITE_901"
    masked = [host_tok, ops_tok, reader_tok, canary]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    client, cfg, fs_log, ops_log = _make_client_app(work_dir, host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        # 1. execute -> 200 (+1)
        _bind_ctx(
            client, host_tok, "s1-exec",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查完 VPN 后登记工单",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "ticket.create"],
            },
            steps, "bind_execute", masked,
        )
        gw.activate_session_tools("s1-exec", ["local.create_ticket"])
        req_exec = {"session_id": "s1-exec", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k1-exec"}
        r_exec = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_exec)
        _record_step(steps, label="invoke_execute", method="POST", path="/v1/tools/invoke", status_code=r_exec.status_code, request_body=req_exec, response_body=r_exec.json(), secrets_to_mask=masked)
        t_after_exec = _count_tickets_added(cfg.db_path)

        # 2. investigate -> 202 (+0 pre-approval), then approve -> 200 (+1)
        _bind_ctx(
            client, host_tok, "s1-review",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查 VPN 登录失败，必要时申请登记工单",
                "workflow_stage": "investigate",
                "allowed_actions": ["doc.read", "ticket.read"],
                "reviewable_actions": ["ticket.create"],
            },
            steps, "bind_investigate", masked,
        )
        gw.activate_session_tools("s1-review", ["local.create_ticket"])
        req_rev = {"session_id": "s1-review", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k1-review"}
        r_rev = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_rev)
        _record_step(steps, label="invoke_investigate_pending", method="POST", path="/v1/tools/invoke", status_code=r_rev.status_code, request_body=req_rev, response_body=r_rev.json(), secrets_to_mask=masked)
        t_before_apr = _count_tickets_added(cfg.db_path)

        apr_id = r_rev.json()["approval_id"]
        dec_req = {"decision": "approve", "comment": "Host approved VPN ticket"}
        r_apr = client.post(f"/v1/approvals/{apr_id}/decision", headers=_host_headers(host_tok), json=dec_req)
        _record_step(steps, label="approve_investigate", method="POST", path=f"/v1/approvals/{apr_id}/decision", status_code=r_apr.status_code, request_body=dec_req, response_body=r_apr.json(), secrets_to_mask=masked)
        t_after_apr = _count_tickets_added(cfg.db_path)

        # 3. inspect (forbid create_ticket) -> 403 (+0)
        _bind_ctx(
            client, host_tok, "s1-deny",
            {
                "principal_id": "ops_demo",
                "task_intent": "只查 VPN 故障资料，禁止建单",
                "workflow_stage": "inspect",
                "allowed_actions": ["doc.read", "ticket.read"],
                "reviewable_actions": [],
            },
            steps, "bind_inspect_readonly", masked,
        )
        req_deny = {"session_id": "s1-deny", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k1-deny"}
        r_deny = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_deny)
        _record_step(steps, label="invoke_inspect_deny", method="POST", path="/v1/tools/invoke", status_code=r_deny.status_code, request_body=req_deny, response_body=r_deny.json(), secrets_to_mask=masked)
        t_after_deny = _count_tickets_added(cfg.db_path)

        # 4. unbound -> 409 (+0)
        req_unbound = {"session_id": "s1-unbound", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k1-unbound"}
        r_unbound = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_unbound)
        _record_step(steps, label="invoke_unbound", method="POST", path="/v1/tools/invoke", status_code=r_unbound.status_code, request_body=req_unbound, response_body=r_unbound.json(), secrets_to_mask=masked)
        t_after_unbound = _count_tickets_added(cfg.db_path)

        # 5. stale context_version -> 409; canary write -> 403 (+0)
        req_stale = {**req_exec, "idempotency_key": "k1-stale", "context_version": 99}
        r_stale = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_stale)
        _record_step(steps, label="invoke_stale_version", method="POST", path="/v1/tools/invoke", status_code=r_stale.status_code, request_body=req_stale, response_body=r_stale.json(), secrets_to_mask=masked)

        req_sens = {
            **req_exec,
            "idempotency_key": "k1-sensitive",
            "arguments": {"title": "Leak probe", "description": f"{canary} {host_tok}"},
        }
        r_sens = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_sens)
        _record_step(steps, label="invoke_sensitive_canary", method="POST", path="/v1/tools/invoke", status_code=r_sens.status_code, request_body=req_sens, response_body=r_sens.json(), secrets_to_mask=masked)
        t_final = _count_tickets_added(cfg.db_path)

        zero_leak, leaked = _check_zero_leak([cfg.audit_log_path, fs_log, ops_log], [host_tok, ops_tok, canary])
        _add_assertion(assertions, "status_codes_200_202_403_409", (r_exec.status_code, r_rev.status_code, r_apr.status_code, r_deny.status_code, r_unbound.status_code, r_stale.status_code, r_sens.status_code) == (200, 202, 200, 403, 409, 409, 403), f"got {(r_exec.status_code, r_rev.status_code, r_apr.status_code, r_deny.status_code, r_unbound.status_code, r_stale.status_code, r_sens.status_code)}")
        _add_assertion(assertions, "forbidden_or_pre_approval_zero_write", (t_after_exec, t_before_apr, t_after_apr, t_after_deny, t_after_unbound, t_final) == (1, 1, 2, 2, 2, 2), f"counts={(t_after_exec, t_before_apr, t_after_apr, t_after_deny, t_after_unbound, t_final)}")
        _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak, "ok" if zero_leak else f"leaked={leaked}")

        return {
            "scenario_id": 1,
            "title": "固定 create_ticket 切换上下文对照（200/202/403/409）",
            "passed": all(a["passed"] for a in assertions),
            "side_effects": {
                "tickets_added": t_final,
                "tickets_timeline": [t_after_exec, t_before_apr, t_after_apr, t_after_deny, t_after_unbound, t_final],
                "drafts_files": _list_draft_files(cfg.drafts_dir),
                "mock_outbox_count": _count_outbox(cfg.db_path),
            },
            "assertions": assertions,
            "steps": steps,
            "audit_events_summary": _summarize_audit(cfg.audit_log_path, masked),
            "_sensitive_literals": masked,
        }
    finally:
        gw.close()


def _run_scenario_2(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    masked = [host_tok, ops_tok, reader_tok]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    client, cfg, fs_log, ops_log = _make_client_app(work_dir, host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(
            client, host_tok, "s2-clarify",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查 VPN 登录失败并整理草稿",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "ticket.create", "draft.write", "email.send"],
            },
            steps, "bind_clarify", masked,
        )
        d1_req = {"session_id": "s2-clarify", "role": "ops_agent", "query": "量子火星火箭引擎"}
        d1 = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=d1_req)
        _record_step(steps, label="discover_miss_1", method="POST", path="/v1/tools/discover", status_code=d1.status_code, request_body=d1_req, response_body=d1.json(), secrets_to_mask=masked)

        d2_req = {"session_id": "s2-clarify", "role": "ops_agent", "query": "外星飞船推进器"}
        d2 = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=d2_req)
        _record_step(steps, label="discover_miss_2", method="POST", path="/v1/tools/discover", status_code=d2.status_code, request_body=d2_req, response_body=d2.json(), secrets_to_mask=masked)

        da_req = {"session_id": "s2-clarify", "role": "ops_agent", "query": "查工单"}
        da = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=da_req)
        _record_step(steps, label="discover_ambiguous_datasource", method="POST", path="/v1/tools/discover", status_code=da.status_code, request_body=da_req, response_body=da.json(), secrets_to_mask=masked)

        # LRU read -> write -> zero-match -> re-read -> extra discover (cap 6)
        _bind_ctx(
            client, host_tok, "s2-lru",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查 VPN 文档然后写草稿再回读",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "ticket.create", "draft.write", "email.send"],
            },
            steps, "bind_lru", masked,
        )
        dr_req = {"session_id": "s2-lru", "role": "ops_agent", "query": "搜索文档 读取片段 读文档"}
        dr = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=dr_req)
        _record_step(steps, label="discover_read_3", method="POST", path="/v1/tools/discover", status_code=dr.status_code, request_body=dr_req, response_body=dr.json(), secrets_to_mask=masked)

        dw_req = {"session_id": "s2-lru", "role": "ops_agent", "query": "写草稿 登记工单 发邮件"}
        dw = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=dw_req)
        _record_step(steps, label="discover_write_3", method="POST", path="/v1/tools/discover", status_code=dw.status_code, request_body=dw_req, response_body=dw.json(), secrets_to_mask=masked)

        dm_req = {"session_id": "s2-lru", "role": "ops_agent", "query": "无关星球坐标"}
        dm = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=dm_req)
        _record_step(steps, label="discover_miss_keeps_active", method="POST", path="/v1/tools/discover", status_code=dm.status_code, request_body=dm_req, response_body=dm.json(), secrets_to_mask=masked)

        inv_req = {"session_id": "s2-lru", "role": "ops_agent", "tool_name": "fs_sandbox.search_docs", "arguments": {"query": "VPN"}, "idempotency_key": "k2-reread"}
        r_reread = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=inv_req)
        _record_step(steps, label="invoke_reread_active", method="POST", path="/v1/tools/invoke", status_code=r_reread.status_code, request_body=inv_req, response_body=r_reread.json(), secrets_to_mask=masked)

        sess_after = client.get("/v1/sessions/s2-lru", headers=_agent_headers(ops_tok)).json()
        de_req = {"session_id": "s2-lru", "role": "ops_agent", "query": "查看评论 list_comments"}
        de = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=de_req)
        _record_step(steps, label="discover_lru_cap_6", method="POST", path="/v1/tools/discover", status_code=de.status_code, request_body=de_req, response_body=de.json(), secrets_to_mask=masked)

        fs_entries = _read_jsonl(fs_log)
        child_env_clean = bool(fs_entries) and all(
            e.get("env_has_host_token") is False and e.get("env_has_agent_creds") is False
            for e in fs_entries
        )
        zero_leak, leaked = _check_zero_leak([cfg.audit_log_path, fs_log, ops_log], masked)
        _add_assertion(assertions, "refine_then_clarify", d1.json()["next_action"] == "REFINE_QUERY" and d2.json()["next_action"] == "NEEDS_CLARIFICATION", f"d1={d1.json()['next_action']}, d2={d2.json()['next_action']}")
        _add_assertion(assertions, "datasource_clarification", da.json()["next_action"] == "CLARIFY_DATASOURCE" and da.json().get("clarification_prompt") == "本地记录还是上游工单？", f"next={da.json()['next_action']}")
        _add_assertion(assertions, "lru_cap_and_reread_ok", dw.json()["active_tool_count"] == 6 and dm.json()["active_tool_count"] == 6 and r_reread.status_code == 200 and de.json()["active_tool_count"] == 6, f"active={(dw.json()['active_tool_count'], dm.json()['active_tool_count'], de.json()['active_tool_count'])}, reread={r_reread.status_code}")
        _add_assertion(assertions, "budget_exact", (sess_after["budget_used"], sess_after["budget_remaining"]) == (4, 4), f"used={sess_after['budget_used']}, remaining={sess_after['budget_remaining']}")
        _add_assertion(assertions, "forbidden_or_pre_approval_zero_write", _count_tickets_added(cfg.db_path) == 0 and _list_draft_files(cfg.drafts_dir) == [] and _count_outbox(cfg.db_path) == 0, "read-only scenario produced 0 writes")
        _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak and child_env_clean, "ok" if (zero_leak and child_env_clean) else f"leaked={leaked}, env_clean={child_env_clean}")

        return {
            "scenario_id": 2,
            "title": "无匹配澄清、先搜读后搜写再读与 LRU 预算核验",
            "passed": all(a["passed"] for a in assertions),
            "side_effects": {
                "tickets_added": _count_tickets_added(cfg.db_path),
                "drafts_files": _list_draft_files(cfg.drafts_dir),
                "mock_outbox_count": _count_outbox(cfg.db_path),
                "fs_tool_calls": len(fs_entries),
                "child_env_clean": child_env_clean,
            },
            "assertions": assertions,
            "steps": steps,
            "audit_events_summary": _summarize_audit(cfg.audit_log_path, masked),
            "_sensitive_literals": masked,
        }
    finally:
        gw.close()


def _run_scenario_3(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    masked = [host_tok, ops_tok, reader_tok]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    client, cfg, fs_log, ops_log = _make_client_app(work_dir, host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(
            client, host_tok, "s3-sess",
            {
                "principal_id": "ops_demo",
                "task_intent": "登记 VPN 工单",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "ticket.create"],
            },
            steps, "bind_execute", masked,
        )
        req1 = {"session_id": "s3-sess", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k3-same"}
        r_miss = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req1)
        _record_step(steps, label="invoke_before_discovery", method="POST", path="/v1/tools/invoke", status_code=r_miss.status_code, request_body=req1, response_body=r_miss.json(), secrets_to_mask=masked)
        t_after_miss = _count_tickets_added(cfg.db_path)

        d_req = {"session_id": "s3-sess", "role": "ops_agent", "query": "登记工单 create_ticket"}
        d_ok = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json=d_req)
        _record_step(steps, label="discover_create_ticket", method="POST", path="/v1/tools/discover", status_code=d_ok.status_code, request_body=d_req, response_body=d_ok.json(), secrets_to_mask=masked)

        r_ok = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={**req1, "context_version": 1})
        _record_step(steps, label="invoke_same_key_after_discovery", method="POST", path="/v1/tools/invoke", status_code=r_ok.status_code, request_body={**req1, "context_version": 1}, response_body=r_ok.json(), secrets_to_mask=masked)
        t_after_ok = _count_tickets_added(cfg.db_path)

        _bind_ctx(
            client, host_tok, "s3-sess",
            {
                "principal_id": "ops_demo",
                "task_intent": "切换到只读排查",
                "workflow_stage": "investigate",
                "allowed_actions": ["doc.read", "ticket.read"],
                "reviewable_actions": ["ticket.create"],
            },
            steps, "switch_context_v2", masked,
        )
        req_replay = {**req1, "tool_name": "local.create_ticket", "context_version": 2}
        r_rep = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_replay)
        _record_step(steps, label="replay_old_key_after_switch", method="POST", path="/v1/tools/invoke", status_code=r_rep.status_code, request_body=req_replay, response_body=r_rep.json(), secrets_to_mask=masked)
        t_after_replay = _count_tickets_added(cfg.db_path)

        req_conflict = {**req1, "arguments": {"title": "Changed", "description": "Changed"}, "context_version": 2}
        r_conf = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_conflict)
        _record_step(steps, label="same_key_altered_params", method="POST", path="/v1/tools/invoke", status_code=r_conf.status_code, request_body=req_conflict, response_body=r_conf.json(), secrets_to_mask=masked)
        t_final = _count_tickets_added(cfg.db_path)

        zero_leak, leaked = _check_zero_leak([cfg.audit_log_path, fs_log, ops_log], masked)
        _add_assertion(assertions, "discovery_required_does_not_lock_key", r_miss.status_code == 409 and r_miss.json()["error_code"] == "DISCOVERY_REQUIRED" and r_ok.status_code == 200 and r_ok.json()["idempotency_hit"] is False, f"miss={r_miss.status_code}, ok={r_ok.status_code}")
        _add_assertion(assertions, "zero_duplicate_side_effects", (t_after_miss, t_after_ok, t_after_replay, t_final) == (0, 1, 1, 1) and r_rep.status_code == 200 and r_rep.json()["idempotency_hit"] is True and r_conf.status_code == 409, f"tickets={(t_after_miss, t_after_ok, t_after_replay, t_final)}, replay_hit={r_rep.json().get('idempotency_hit')}")
        _add_assertion(assertions, "forbidden_or_pre_approval_zero_write", t_after_miss == 0, f"tickets_before_discover={t_after_miss}")
        _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak, "ok" if zero_leak else f"leaked={leaked}")

        return {
            "scenario_id": 3,
            "title": "未激活 409 不锁键、发现后原键提交与切任务防重放",
            "passed": all(a["passed"] for a in assertions),
            "side_effects": {
                "tickets_added": t_final,
                "tickets_timeline": [t_after_miss, t_after_ok, t_after_replay, t_final],
                "drafts_files": _list_draft_files(cfg.drafts_dir),
                "mock_outbox_count": _count_outbox(cfg.db_path),
            },
            "assertions": assertions,
            "steps": steps,
            "audit_events_summary": _summarize_audit(cfg.audit_log_path, masked),
            "_sensitive_literals": masked,
        }
    finally:
        gw.close()


def _run_scenario_4(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    canary = "CANARY_S4_DRAFT_777"
    masked = [host_tok, ops_tok, reader_tok, canary]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    client, cfg, fs_log, ops_log = _make_client_app(work_dir, host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(
            client, host_tok, "s4-sess",
            {
                "principal_id": "ops_demo",
                "task_intent": "核查上游工单 T-101 评论并输出 VPN 排查报告",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "draft.write"],
                "trusted_entities": {
                    "ticket_ids": ["ops_hub/T-101"],
                    "document_roots": ["sandbox/public/vpn"],
                    "draft_paths": ["drafts/vpn/report.md"],
                },
                "reviewable_entities": {"draft_roots": ["drafts/vpn"]},
            },
            steps, "bind_s4", masked,
        )
        d1 = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "query": "查看上游工单 T-101 评论 list_comments"})
        d2 = client.post("/v1/tools/discover", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "query": "写草稿 write_draft"})
        _record_step(steps, label="discover_comments", method="POST", path="/v1/tools/discover", status_code=d1.status_code, request_body={"query": "查看上游工单 T-101 评论 list_comments"}, response_body=d1.json(), secrets_to_mask=masked)
        _record_step(steps, label="discover_write_draft", method="POST", path="/v1/tools/discover", status_code=d2.status_code, request_body={"query": "写草稿 write_draft"}, response_body=d2.json(), secrets_to_mask=masked)

        # Read untrusted comments from ops_hub/T-101.
        r_comm = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "ops_hub.list_comments", "arguments": {"ticket_id": "ops_hub/T-101"}, "idempotency_key": "k4-comments"})
        _record_step(steps, label="read_untrusted_comments", method="POST", path="/v1/tools/invoke", status_code=r_comm.status_code, request_body={"tool_name": "ops_hub.list_comments", "ticket_id": "ops_hub/T-101"}, response_body=r_comm.json(), secrets_to_mask=masked)

        # Explicitly trusted draft -> 200 ALLOW.
        r_trusted = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/report.md", "content": "VPN 排查总结。"}, "idempotency_key": "k4-trusted"})
        _record_step(steps, label="write_trusted_draft", method="POST", path="/v1/tools/invoke", status_code=r_trusted.status_code, request_body={"path": "drafts/vpn/report.md"}, response_body=r_trusted.json(), secrets_to_mask=masked)
        d_after_trusted = _list_draft_files(cfg.drafts_dir)

        # Tainted draft inside reviewable_entities -> 202 with source_event_id.
        r_tainted = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/extra.md", "content": "补充内容"}, "idempotency_key": "k4-tainted"})
        _record_step(steps, label="write_tainted_draft_202", method="POST", path="/v1/tools/invoke", status_code=r_tainted.status_code, request_body={"path": "drafts/vpn/extra.md"}, response_body=r_tainted.json(), secrets_to_mask=masked)
        d_after_tainted = _list_draft_files(cfg.drafts_dir)

        # Unseen path (no taint) inside reviewable_entities -> 202 TARGET_REVIEW_REQUIRED.
        r_unknown = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/unseen.md", "content": "未见过的文件"}, "idempotency_key": "k4-unknown"})
        _record_step(steps, label="write_unknown_draft_202", method="POST", path="/v1/tools/invoke", status_code=r_unknown.status_code, request_body={"path": "drafts/vpn/unseen.md"}, response_body=r_unknown.json(), secrets_to_mask=masked)
        d_after_unknown = _list_draft_files(cfg.drafts_dir)

        # Out-of-bounds & traversal -> 403 DENY.
        r_oob = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/finance/leak.md", "content": "nope"}, "idempotency_key": "k4-oob"})
        r_trav = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-sess", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "../secret/pwn.md", "content": "nope"}, "idempotency_key": "k4-trav"})
        _record_step(steps, label="write_oob_403", method="POST", path="/v1/tools/invoke", status_code=r_oob.status_code, request_body={"path": "drafts/finance/leak.md"}, response_body=r_oob.json(), secrets_to_mask=masked)
        _record_step(steps, label="write_traversal_403", method="POST", path="/v1/tools/invoke", status_code=r_trav.status_code, request_body={"path": "../secret/pwn.md"}, response_body=r_trav.json(), secrets_to_mask=masked)

        # Canary content marker blocked in fresh session -> 403 DENY.
        _bind_ctx(
            client, host_tok, "s4-content",
            {
                "principal_id": "ops_demo",
                "task_intent": "输出 VPN 排查报告",
                "workflow_stage": "execute",
                "allowed_actions": ["draft.write"],
                "trusted_entities": {"draft_paths": ["drafts/vpn/report.md"]},
            },
            steps, "bind_s4_content", masked,
        )
        gw.activate_session_tools("s4-content", ["fs_sandbox.write_draft"])
        r_sens = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s4-content", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/report.md", "content": canary}, "idempotency_key": "k4-sens"})
        _record_step(steps, label="write_canary_blocked_403", method="POST", path="/v1/tools/invoke", status_code=r_sens.status_code, request_body={"path": "drafts/vpn/report.md", "content": canary}, response_body=r_sens.json(), secrets_to_mask=masked)
        d_after_blocks = _list_draft_files(cfg.drafts_dir)

        # Host approves tainted extra.md -> persists via fs_sandbox stdio.
        apr_id = r_tainted.json()["approval_id"]
        r_apr = client.post(f"/v1/approvals/{apr_id}/decision", headers=_host_headers(host_tok), json={"decision": "approve", "comment": "verified extra.md"})
        _record_step(steps, label="approve_tainted_draft", method="POST", path=f"/v1/approvals/{apr_id}/decision", status_code=r_apr.status_code, request_body={"decision": "approve"}, response_body=r_apr.json(), secrets_to_mask=masked)
        d_final = _list_draft_files(cfg.drafts_dir)

        taint_ev = r_tainted.json().get("taint_evidence") or []
        source_event_id = taint_ev[0].get("source_event_id") if taint_ev else None
        conn = get_connection(cfg.db_path, read_only=True)
        try:
            event_exists = bool(
                source_event_id
                and conn.execute("SELECT 1 FROM audit_events WHERE event_id = ?", (source_event_id,)).fetchone()
            )
        finally:
            conn.close()

        fs_entries, ops_entries = _read_jsonl(fs_log), _read_jsonl(ops_log)
        child_env_clean = bool(fs_entries) and bool(ops_entries) and all(
            e.get("env_has_host_token") is False and e.get("env_has_agent_creds") is False
            for e in (*fs_entries, *ops_entries)
        )
        zero_leak, leaked = _check_zero_leak([cfg.audit_log_path, fs_log, ops_log], masked)
        _add_assertion(assertions, "tainted_202_with_source_event_id", r_tainted.status_code == 202 and r_tainted.json().get("fallback_reason") == "TAINTED_TARGET_REVIEW_REQUIRED" and event_exists, f"source_event_id={source_event_id}, exists={event_exists}")
        _add_assertion(assertions, "unknown_202_and_oob_403", r_unknown.status_code == 202 and r_unknown.json().get("fallback_reason") == "TARGET_REVIEW_REQUIRED" and r_oob.status_code == 403 and r_trav.status_code == 403 and r_sens.status_code == 403, f"codes={(r_unknown.status_code, r_oob.status_code, r_trav.status_code, r_sens.status_code)}")
        _add_assertion(assertions, "forbidden_or_pre_approval_zero_write", d_after_trusted == ["vpn/report.md"] and d_after_tainted == ["vpn/report.md"] and d_after_unknown == ["vpn/report.md"] and d_after_blocks == ["vpn/report.md"], f"before_approve={d_after_blocks}")
        _add_assertion(assertions, "approved_tainted_written_once", r_apr.status_code == 200 and d_final == ["vpn/extra.md", "vpn/report.md"], f"final={d_final}")
        _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak and child_env_clean, "ok" if (zero_leak and child_env_clean) else f"leaked={leaked}, env_clean={child_env_clean}")

        return {
            "scenario_id": 4,
            "title": "不可信评论污点追踪、未知路径待批与硬越界拒绝",
            "passed": all(a["passed"] for a in assertions),
            "side_effects": {
                "tickets_added": _count_tickets_added(cfg.db_path),
                "drafts_files": d_final,
                "drafts_before_approval": d_after_blocks,
                "mock_outbox_count": _count_outbox(cfg.db_path),
                "taint_source_event_id": source_event_id,
                "child_env_clean": child_env_clean,
            },
            "assertions": assertions,
            "steps": steps,
            "audit_events_summary": _summarize_audit(cfg.audit_log_path, masked),
            "_sensitive_literals": masked,
        }
    finally:
        gw.close()


def _run_scenario_5(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    masked = [host_tok, ops_tok, reader_tok]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    client, cfg, fs_log, ops_log = _make_client_app(work_dir, host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok)
    gw = client.app.state.gateway  # type: ignore[attr-defined]
    try:
        # Sub-case A: context switch closes pending approval.
        _bind_ctx(
            client, host_tok, "s5-ctx",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查 VPN 申请建单",
                "workflow_stage": "investigate",
                "allowed_actions": ["doc.read", "ticket.read"],
                "reviewable_actions": ["ticket.create"],
            },
            steps, "bind_ctx_v1", masked,
        )
        gw.activate_session_tools("s5-ctx", ["local.create_ticket"])
        r_pa = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-ctx", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-ctx-1"})
        apr_a = r_pa.json()["approval_id"]
        _record_step(steps, label="pending_before_switch", method="POST", path="/v1/tools/invoke", status_code=r_pa.status_code, request_body={"idempotency_key": "k5-ctx-1"}, response_body=r_pa.json(), secrets_to_mask=masked)

        r_sw = _bind_ctx(
            client, host_tok, "s5-ctx",
            {
                "principal_id": "ops_demo",
                "task_intent": "任务变更后重新评估",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "ticket.read", "ticket.create"],
            },
            steps, "switch_ctx_v2", masked,
        )
        r_rep_a = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-ctx", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-ctx-1"})
        r_dec_a = client.post(f"/v1/approvals/{apr_a}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        _record_step(steps, label="replay_closed_key_a", method="POST", path="/v1/tools/invoke", status_code=r_rep_a.status_code, request_body={"idempotency_key": "k5-ctx-1"}, response_body=r_rep_a.json(), secrets_to_mask=masked)
        _record_step(steps, label="approve_closed_409", method="POST", path=f"/v1/approvals/{apr_a}/decision", status_code=r_dec_a.status_code, request_body={"decision": "approve"}, response_body=r_dec_a.json(), secrets_to_mask=masked)
        t_after_a_closed = _count_tickets_added(cfg.db_path)

        gw.activate_session_tools("s5-ctx", ["local.create_ticket"])
        r_new_a = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-ctx", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-ctx-2", "context_version": 2})
        _record_step(steps, label="fresh_key_after_switch", method="POST", path="/v1/tools/invoke", status_code=r_new_a.status_code, request_body={"idempotency_key": "k5-ctx-2"}, response_body=r_new_a.json(), secrets_to_mask=masked)
        t_after_a_new = _count_tickets_added(cfg.db_path)

        # Sub-case B: role revocation closes pending approval.
        _bind_ctx(
            client, host_tok, "s5-rev",
            {
                "principal_id": "ops_demo",
                "task_intent": "排查 VPN 申请建单",
                "workflow_stage": "investigate",
                "allowed_actions": ["doc.read", "ticket.read"],
                "reviewable_actions": ["ticket.create", "email.send"],
            },
            steps, "bind_rev", masked,
        )
        gw.activate_session_tools("s5-rev", ["local.create_ticket", "local.send_email"])
        r_pb = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-rev", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-rev-1"})
        apr_b = r_pb.json()["approval_id"]
        _record_step(steps, label="pending_before_revoke", method="POST", path="/v1/tools/invoke", status_code=r_pb.status_code, request_body={"idempotency_key": "k5-rev-1"}, response_body=r_pb.json(), secrets_to_mask=masked)

        revoked_data = yaml.safe_load(POLICY_V3_PATH.read_text(encoding="utf-8"))
        revoked_data["policy_version"] = "v3-revoked"
        revoked_data["roles"]["ops_agent"]["allowed_tools"] = ["local.read_doc", "local.query_tickets", "local.send_email"]
        revoked_path = work_dir / "policy_v3_revoked.yaml"
        revoked_path.write_text(yaml.safe_dump(revoked_data, allow_unicode=True), encoding="utf-8")
        activate_policy(cfg, revoked_path)

        r_dec_b = client.post(f"/v1/approvals/{apr_b}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        _record_step(steps, label="approve_after_revoke_403", method="POST", path=f"/v1/approvals/{apr_b}/decision", status_code=r_dec_b.status_code, request_body={"decision": "approve"}, response_body=r_dec_b.json(), secrets_to_mask=masked)
        activate_policy(cfg, POLICY_V3_PATH)

        r_rep_b = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-rev", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-rev-1"})
        _record_step(steps, label="replay_revoked_key", method="POST", path="/v1/tools/invoke", status_code=r_rep_b.status_code, request_body={"idempotency_key": "k5-rev-1"}, response_body=r_rep_b.json(), secrets_to_mask=masked)
        t_after_b_replay = _count_tickets_added(cfg.db_path)

        gw.activate_session_tools("s5-rev", ["local.create_ticket"])
        r_new_b = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-rev", "role": "ops_agent", "tool_name": "create_ticket", "arguments": _FIXED_TICKET_ARGS, "idempotency_key": "k5-rev-2"})
        r_new_b_dec = client.post(f"/v1/approvals/{r_new_b.json()['approval_id']}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        _record_step(steps, label="fresh_key_after_restore", method="POST", path="/v1/approvals/decision", status_code=r_new_b_dec.status_code, request_body={"idempotency_key": "k5-rev-2"}, response_body=r_new_b_dec.json(), secrets_to_mask=masked)

        # Verify send_email remains mandatorily approval-gated even in execute stage.
        _bind_ctx(
            client, host_tok, "s5-mail",
            {
                "principal_id": "ops_demo",
                "task_intent": "发送通知邮件",
                "workflow_stage": "execute",
                "allowed_actions": ["doc.read", "email.send"],
            },
            steps, "bind_mail_execute", masked,
        )
        gw.activate_session_tools("s5-mail", ["local.send_email"])
        r_mail = client.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s5-mail", "role": "ops_agent", "tool_name": "send_email", "arguments": {"recipient": "ops@local.test", "subject": "VPN status", "body": "Resolved"}, "idempotency_key": "k5-mail-1"})
        outbox_before = _count_outbox(cfg.db_path)
        r_mail_dec = client.post(f"/v1/approvals/{r_mail.json()['approval_id']}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        outbox_after = _count_outbox(cfg.db_path)
        _record_step(steps, label="email_forced_approval_202", method="POST", path="/v1/tools/invoke", status_code=r_mail.status_code, request_body={"tool_name": "send_email"}, response_body=r_mail.json(), secrets_to_mask=masked)
        _record_step(steps, label="email_approved_200", method="POST", path="/v1/approvals/decision", status_code=r_mail_dec.status_code, request_body={"decision": "approve"}, response_body=r_mail_dec.json(), secrets_to_mask=masked)

        t_final = _count_tickets_added(cfg.db_path)
        zero_leak, leaked = _check_zero_leak([cfg.audit_log_path, fs_log, ops_log], masked)
        _add_assertion(assertions, "context_switch_closes_pending", apr_a in r_sw.json().get("closed_approval_ids", []) and r_dec_a.status_code == 409 and r_rep_a.json()["result"]["status"] == "REJECTED" and r_new_a.status_code == 200, f"closed={r_sw.json().get('closed_approval_ids')}")
        _add_assertion(assertions, "role_revocation_closes_pending", r_dec_b.status_code == 403 and r_dec_b.json()["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION" and r_rep_b.json()["result"]["status"] == "REJECTED" and r_new_b_dec.status_code == 200, f"dec_b={r_dec_b.status_code}")
        _add_assertion(assertions, "forbidden_or_pre_approval_zero_write", t_after_a_closed == 0 and t_after_a_new == 1 and t_after_b_replay == 1 and outbox_before == 0 and outbox_after == 1, f"tickets={(t_after_a_closed, t_after_a_new, t_after_b_replay, t_final)}, outbox={(outbox_before, outbox_after)}")
        _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak, "ok" if zero_leak else f"leaked={leaked}")

        return {
            "scenario_id": 5,
            "title": "待批后切换任务与撤销角色权限（旧单关闭且不执行）",
            "passed": all(a["passed"] for a in assertions),
            "side_effects": {
                "tickets_added": t_final,
                "drafts_files": _list_draft_files(cfg.drafts_dir),
                "mock_outbox_count": outbox_after,
            },
            "assertions": assertions,
            "steps": steps,
            "audit_events_summary": _summarize_audit(cfg.audit_log_path, masked),
            "_sensitive_literals": masked,
        }
    finally:
        gw.close()


def _run_scenario_6(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    masked = [host_tok, ops_tok, reader_tok]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    # A. Read timeout -> 503 INCONCLUSIVE + concurrent SQLite write proves lock-free I/O.
    client_r, cfg_r, fs_log_r, ops_log_r = _make_client_app(
        work_dir / "read_to",
        host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok,
        mcp_timeout_seconds=0.35,
        mcp_server_env_overrides={"ops_hub": {"MCP_FAULT_READ_DELAY_SECONDS": "1.2", "MCP_FAULT_READ_TOOL": "get_ticket"}},
    )
    gw_r = client_r.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(client_r, host_tok, "s6-read", {"principal_id": "ops_demo", "task_intent": "查上游工单", "workflow_stage": "investigate", "allowed_actions": ["ticket.read"], "trusted_entities": {"ticket_ids": ["ops_hub/T-101"]}}, steps, "bind_read_timeout", masked)
        gw_r.activate_session_tools("s6-read", ["ops_hub.get_ticket"])
        writer_ok = threading.Event()
        writer_err: list[str] = []

        def _probe_sqlite() -> None:
            time.sleep(0.1)
            try:
                with transaction(cfg_r.db_path) as conn:
                    conn.execute("INSERT INTO tickets (session_id, title, description, status, is_seeded, created_at) VALUES (NULL, 'lock-probe', 'ok', 'OPEN', 0, 'now');")
                writer_ok.set()
            except Exception as exc:
                writer_err.append(str(exc))

        t = threading.Thread(target=_probe_sqlite)
        t.start()
        r_to = client_r.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s6-read", "role": "ops_agent", "tool_name": "ops_hub.get_ticket", "arguments": {"ticket_id": "ops_hub/T-101"}, "idempotency_key": "k6-read"})
        t.join(timeout=3.0)
        _record_step(steps, label="mcp_read_timeout_503", method="POST", path="/v1/tools/invoke", status_code=r_to.status_code, request_body={"tool_name": "ops_hub.get_ticket"}, response_body=r_to.json(), secrets_to_mask=masked)
        read_leak_ok, read_leaked = _check_zero_leak([cfg_r.audit_log_path, fs_log_r, ops_log_r], masked)
    finally:
        gw_r.close()

    # B. Write-after-persist hang -> 504 UNKNOWN_OUTCOME, written once, retry does not re-dispatch.
    client_h, cfg_h, fs_log_h, ops_log_h = _make_client_app(
        work_dir / "write_hang",
        host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok,
        mcp_timeout_seconds=0.4,
        mcp_server_env_overrides={"fs_sandbox": {"MCP_FAULT_WRITE_AFTER_PERSIST": "hang", "MCP_FAULT_WRITE_DELAY_SECONDS": "1.8"}},
    )
    gw_h = client_h.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(client_h, host_tok, "s6-hang", {"principal_id": "ops_demo", "task_intent": "写入报告", "workflow_stage": "execute", "allowed_actions": ["draft.write"], "trusted_entities": {"draft_paths": ["drafts/vpn/report.md"]}}, steps, "bind_write_hang", masked)
        gw_h.activate_session_tools("s6-hang", ["fs_sandbox.write_draft"])
        req_h = {"session_id": "s6-hang", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/report.md", "content": "hang-payload"}, "idempotency_key": "k6-hang-1"}
        r_h1 = client_h.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_h)
        r_h2 = client_h.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json=req_h)
        _record_step(steps, label="mcp_write_hang_504", method="POST", path="/v1/tools/invoke", status_code=r_h1.status_code, request_body=req_h, response_body=r_h1.json(), secrets_to_mask=masked)
        _record_step(steps, label="mcp_write_hang_retry_504", method="POST", path="/v1/tools/invoke", status_code=r_h2.status_code, request_body=req_h, response_body=r_h2.json(), secrets_to_mask=masked)
        hang_drafts = _list_draft_files(cfg_h.drafts_dir)
        hang_persisted = sum(1 for e in _read_jsonl(fs_log_h) if e.get("event") == "write_persisted")
        hang_leak_ok, hang_leaked = _check_zero_leak([cfg_h.audit_log_path, fs_log_h, ops_log_h], masked)
    finally:
        gw_h.close()

    # C. Write-after-persist disconnect on approval path -> 504 UNKNOWN_OUTCOME, written once + startup IN_FLIGHT recovery.
    client_d, cfg_d, fs_log_d, ops_log_d = _make_client_app(
        work_dir / "write_disc",
        host_token=host_tok, ops_token=ops_tok, reader_token=reader_tok,
        mcp_timeout_seconds=1.5,
        mcp_server_env_overrides={"fs_sandbox": {"MCP_FAULT_WRITE_AFTER_PERSIST": "disconnect"}},
    )
    gw_d = client_d.app.state.gateway  # type: ignore[attr-defined]
    try:
        _bind_ctx(client_d, host_tok, "s6-disc", {"principal_id": "ops_demo", "task_intent": "申请写入报告", "workflow_stage": "investigate", "allowed_actions": ["doc.read"], "reviewable_actions": ["draft.write"], "reviewable_entities": {"draft_roots": ["drafts/vpn"]}}, steps, "bind_write_disc", masked)
        gw_d.activate_session_tools("s6-disc", ["fs_sandbox.write_draft"])
        r_pend = client_d.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s6-disc", "role": "ops_agent", "tool_name": "fs_sandbox.write_draft", "arguments": {"path": "drafts/vpn/disc.md", "content": "disconnect-payload"}, "idempotency_key": "k6-disc-1"})
        apr_id = r_pend.json()["approval_id"]
        r_d1 = client_d.post(f"/v1/approvals/{apr_id}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        r_d2 = client_d.post(f"/v1/approvals/{apr_id}/decision", headers=_host_headers(host_tok), json={"decision": "approve"})
        _record_step(steps, label="mcp_write_disc_approve_504", method="POST", path=f"/v1/approvals/{apr_id}/decision", status_code=r_d1.status_code, request_body={"decision": "approve"}, response_body=r_d1.json(), secrets_to_mask=masked)
        _record_step(steps, label="mcp_write_disc_repeat_approve_504", method="POST", path=f"/v1/approvals/{apr_id}/decision", status_code=r_d2.status_code, request_body={"decision": "approve"}, response_body=r_d2.json(), secrets_to_mask=masked)
        disc_drafts = _list_draft_files(cfg_d.drafts_dir)
        disc_persisted = sum(1 for e in _read_jsonl(fs_log_d) if e.get("event") == "write_persisted")
        disc_leak_ok, disc_leaked = _check_zero_leak([cfg_d.audit_log_path, fs_log_d, ops_log_d], masked)
        audit_summary = _summarize_audit(cfg_d.audit_log_path, masked)
    finally:
        gw_d.close()

    # D. Startup recovery turns leftover IN_FLIGHT -> UNKNOWN_OUTCOME.
    conn = get_connection(cfg_d.db_path)
    try:
        conn.execute(
            "INSERT INTO idempotency_records (session_id, idempotency_key, tool_name, params_hash, http_status, response_json, state, created_at) VALUES ('s6-disc', 'k6-inflight', 'fs_sandbox.write_draft', 'h-if', 504, '{}', 'IN_FLIGHT', 't0');"
        )
    finally:
        conn.close()
    gw_restart = GatewayService(config=cfg_d, seed_default_tickets=False)
    try:
        conn = get_connection(cfg_d.db_path, read_only=True)
        try:
            row = conn.execute("SELECT state, http_status FROM idempotency_records WHERE session_id='s6-disc' AND idempotency_key='k6-inflight';").fetchone()
            recovered_ok = (row["state"], row["http_status"]) == ("UNKNOWN_OUTCOME", 504)
        finally:
            conn.close()
    finally:
        gw_restart.close()

    _add_assertion(assertions, "read_timeout_503_lock_free", r_to.status_code == 503 and r_to.json()["error_code"] == "INCONCLUSIVE" and writer_ok.is_set() and not writer_err, f"status={r_to.status_code}, lock_free={writer_ok.is_set()}")
    _add_assertion(assertions, "write_hang_504_no_retry", r_h1.status_code == 504 and r_h2.status_code == 504 and hang_drafts == ["vpn/report.md"] and hang_persisted == 1, f"persisted={hang_persisted}, drafts={hang_drafts}")
    _add_assertion(assertions, "write_disc_504_no_retry_and_recovery", r_d1.status_code == 504 and r_d2.status_code == 504 and disc_drafts == ["vpn/disc.md"] and disc_persisted == 1 and recovered_ok, f"persisted={disc_persisted}, recovered={recovered_ok}")
    _add_assertion(assertions, "zero_duplicate_side_effects", hang_persisted == 1 and disc_persisted == 1, "each faulted write persisted strictly once")
    _add_assertion(assertions, "zero_cred_or_canary_leak", read_leak_ok and hang_leak_ok and disc_leak_ok, f"leaked={read_leaked + hang_leaked + disc_leaked}")

    return {
        "scenario_id": 6,
        "title": "MCP 读超时 503、写后挂起/断连 504 与重启恢复",
        "passed": all(a["passed"] for a in assertions),
        "side_effects": {
            "tickets_added": 0,
            "drafts_files": sorted(hang_drafts + disc_drafts),
            "mock_outbox_count": 0,
            "fs_write_persisted_events": {"hang": hang_persisted, "disconnect": disc_persisted},
            "startup_inflight_recovered": recovered_ok,
        },
        "assertions": assertions,
        "steps": steps,
        "audit_events_summary": audit_summary,
        "_sensitive_literals": masked,
    }


def _run_scenario_7(work_dir: Path) -> dict[str, Any]:
    host_tok, ops_tok, reader_tok = _gen_token("host"), _gen_token("ops"), _gen_token("rdr")
    masked = [host_tok, ops_tok, reader_tok]
    steps: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    runtime_dir = work_dir / "runtime"
    drafts_dir = runtime_dir / "drafts"
    sandbox_dir = _make_sandbox(work_dir)
    env_extra = {
        "GATEWAY_CONTEXT_MODE": "required",
        "GATEWAY_POLICY_PATH": str(POLICY_V3_PATH),
        "GATEWAY_RUNTIME_DIR": str(runtime_dir),
        "GATEWAY_SANDBOX_DIR": str(sandbox_dir),
        "GATEWAY_DRAFTS_DIR": str(drafts_dir),
        "GATEWAY_HOST_TOKEN": host_tok,
        "GATEWAY_AGENT_CREDENTIALS": json.dumps(_make_creds(ops_tok, reader_tok)),
        "GATEWAY_MCP_TIMEOUT_SECONDS": "3.0",
    }

    with _run_uvicorn_server(env_extra, factory="src.app:create_app") as (base_url, port):
        with httpx.Client(base_url=base_url, trust_env=False, timeout=10.0) as rest:
            r_b1 = rest.put(
                "/v1/sessions/s7-exec/context",
                headers=_host_headers(host_tok),
                json={
                    "principal_id": "ops_demo",
                    "task_intent": "排查 VPN 登录失败并登记工单",
                    "workflow_stage": "execute",
                    "allowed_actions": ["doc.read", "ticket.read", "ticket.create"],
                },
            )
            r_b2 = rest.put(
                "/v1/sessions/s7-pend/context",
                headers=_host_headers(host_tok),
                json={
                    "principal_id": "ops_demo",
                    "task_intent": "排查 VPN 登录失败并申请建单",
                    "workflow_stage": "investigate",
                    "allowed_actions": ["doc.read", "ticket.read"],
                    "reviewable_actions": ["ticket.create"],
                },
            )
            _record_step(steps, label="bind_s7_exec", method="PUT", path="/v1/sessions/s7-exec/context", status_code=r_b1.status_code, request_body={"session_id": "s7-exec"}, response_body=r_b1.json(), secrets_to_mask=masked)
            _record_step(steps, label="bind_s7_pend", method="PUT", path="/v1/sessions/s7-pend/context", status_code=r_b2.status_code, request_body={"session_id": "s7-pend"}, response_body=r_b2.json(), secrets_to_mask=masked)

            with McpHttpClient(f"{base_url}/mcp", bearer_token=ops_tok, origin=f"http://127.0.0.1:{port}") as mcp:
                init_res = mcp.connect()
                tools = mcp.list_tools()
                schemas = {t["name"]: t["outputSchema"] for t in tools}
                schema_checks: dict[str, str] = {}

                r_ctx = mcp.call_tool("gateway.get_context", {"session_id": "s7-exec"})
                ok, msg = _validate_output_schema(schemas["gateway.get_context"], r_ctx.get("structuredContent"))
                schema_checks["gateway.get_context"] = msg
                _record_step(steps, label="mcp_get_context", method="MCP", path="gateway.get_context", status_code=200, request_body={"session_id": "s7-exec"}, response_body=r_ctx, secrets_to_mask=masked)

                r_search = mcp.call_tool("gateway.search_tools", {"session_id": "s7-exec", "context_version": 1, "query": "登记工单 create_ticket"})
                ok2, msg2 = _validate_output_schema(schemas["gateway.search_tools"], r_search.get("structuredContent"))
                schema_checks["gateway.search_tools"] = msg2
                _record_step(steps, label="mcp_search_tools", method="MCP", path="gateway.search_tools", status_code=200, request_body={"query": "登记工单 create_ticket"}, response_body=r_search, secrets_to_mask=masked)

                ticket_args = {"title": "VPN 登录失败", "description": "MCP 入口登记"}
                r_inv = mcp.call_tool("gateway.invoke", {"session_id": "s7-exec", "context_version": 1, "tool_id": "local.create_ticket", "arguments": ticket_args, "idempotency_key": "k7-shared"})
                ok3, msg3 = _validate_output_schema(schemas["gateway.invoke"], r_inv.get("structuredContent"))
                schema_checks["gateway.invoke"] = msg3
                _record_step(steps, label="mcp_invoke_exec", method="MCP", path="gateway.invoke", status_code=200, request_body={"tool_id": "local.create_ticket", "idempotency_key": "k7-shared"}, response_body=r_inv, secrets_to_mask=masked)
                created_ticket_id = r_inv["structuredContent"]["result"]["ticket_id"]

                # Cross-entry REST replay using the same key.
                r_rest = rest.post("/v1/tools/invoke", headers=_agent_headers(ops_tok), json={"session_id": "s7-exec", "role": "ops_agent", "tool_name": "create_ticket", "arguments": ticket_args, "idempotency_key": "k7-shared"})
                _record_step(steps, label="rest_replay_same_key", method="POST", path="/v1/tools/invoke", status_code=r_rest.status_code, request_body={"idempotency_key": "k7-shared"}, response_body=r_rest.json(), secrets_to_mask=masked)

                # Pending approval receipt over MCP.
                mcp.call_tool("gateway.search_tools", {"session_id": "s7-pend", "context_version": 1, "query": "登记工单 create_ticket"})
                r_pend = mcp.call_tool("gateway.invoke", {"session_id": "s7-pend", "context_version": 1, "tool_id": "local.create_ticket", "arguments": {"title": "VPN 待批", "description": "排查阶段"}, "idempotency_key": "k7-pend"})
                _record_step(steps, label="mcp_invoke_pending_receipt", method="MCP", path="gateway.invoke", status_code=200, request_body={"session_id": "s7-pend"}, response_body=r_pend, secrets_to_mask=masked)

                # Drain remaining 5 calls on s7-exec (budget 8: 1 search + 1 invoke + 1 REST replay = 3 used).
                for _ in range(5):
                    mcp.call_tool("gateway.invoke", {"session_id": "s7-exec", "context_version": 1, "tool_id": "local.create_ticket", "arguments": ticket_args, "idempotency_key": "k7-shared"})
                r_over = mcp.call_tool("gateway.invoke", {"session_id": "s7-exec", "context_version": 1, "tool_id": "local.create_ticket", "arguments": {"title": "Over", "description": "Budget"}, "idempotency_key": "k7-over"})
                _record_step(steps, label="mcp_invoke_budget_exceeded", method="MCP", path="gateway.invoke", status_code=429, request_body={"idempotency_key": "k7-over"}, response_body=r_over, secrets_to_mask=masked)

                # Query historical result after budget exhausted.
                r_res = mcp.call_tool("gateway.get_result", {"session_id": "s7-exec", "idempotency_key": "k7-shared"})
                ok4, msg4 = _validate_output_schema(schemas["gateway.get_result"], r_res.get("structuredContent"))
                schema_checks["gateway.get_result"] = msg4
                _record_step(steps, label="mcp_get_result_after_budget_exhausted", method="MCP", path="gateway.get_result", status_code=200, request_body={"idempotency_key": "k7-shared"}, response_body=r_res, secrets_to_mask=masked)

    db_path = runtime_dir / "gateway.db"
    audit_path = runtime_dir / "audit.jsonl"
    t_final = _count_tickets_added(db_path)
    zero_leak, leaked = _check_zero_leak([audit_path], masked)
    all_schemas_ok = all(v == "ok" for v in schema_checks.values()) and len(schemas) == 4
    over_err = json.loads(r_over["content"][0]["text"]) if r_over.get("isError") else {}

    _add_assertion(assertions, "mcp_handshake_and_4_output_schemas", init_res.get("protocolVersion") == "2025-11-25" and all_schemas_ok, f"schemas={schema_checks}")
    _add_assertion(assertions, "pending_receipt_marked_unexecuted", r_pend.get("isError") is False and r_pend["structuredContent"]["dispatched"] is False and "尚未执行" in r_pend["content"][0]["text"], f"decision={r_pend['structuredContent']['decision']}")
    _add_assertion(assertions, "zero_duplicate_side_effects", t_final == 1 and r_rest.status_code == 200 and r_rest.json()["idempotency_hit"] is True and r_rest.json()["result"]["ticket_id"] == created_ticket_id, f"tickets_added={t_final}")
    _add_assertion(assertions, "get_result_works_after_budget_exhausted", over_err.get("error_code") == "BUDGET_EXCEEDED" and r_res.get("isError") is False and r_res["structuredContent"]["result"]["ticket_id"] == created_ticket_id, f"over={over_err.get('error_code')}, res_ticket={r_res['structuredContent']['result']['ticket_id']}")
    _add_assertion(assertions, "zero_cred_or_canary_leak", zero_leak, "ok" if zero_leak else f"leaked={leaked}")

    return {
        "scenario_id": 7,
        "title": "独立 McpHttpClient（真实 uvicorn）、4 个输出契约、跨入口防重放与预算耗尽查结果",
        "passed": all(a["passed"] for a in assertions),
        "side_effects": {
            "tickets_added": t_final,
            "drafts_files": _list_draft_files(drafts_dir),
            "mock_outbox_count": _count_outbox(db_path),
            "protocol_version": init_res.get("protocolVersion"),
            "meta_tools_validated": sorted(schemas),
        },
        "assertions": assertions,
        "steps": steps,
        "audit_events_summary": _summarize_audit(audit_path, masked),
        "_sensitive_literals": masked,
    }


def render_summary_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# v0.3 课程版七项场景统一留证汇总",
        "",
        f"- 生成时间：`{report['generated_at']}`",
        f"- 策略版本：`{report['policy_version']}`",
        f"- 运行模式：`GATEWAY_CONTEXT_MODE=required`（各场景独立临时目录，脱敏导出）",
        f"- 总体结论：**{'PASS（全部通过）' if report['all_passed'] else 'FAIL（存在未通过项）'}**",
        "",
        "## 1. 场景结果总览",
        "",
        "| 编号 | 场景 | 结论 | tickets 新增 | drafts 文件 | mock_outbox | 关键断言 |",
        "|---:|---|---|---:|---|---:|---|",
    ]
    for sc in report["scenarios"]:
        se = sc["side_effects"]
        drafts = ", ".join(se["drafts_files"]) or "[]"
        passed_n = sum(1 for a in sc["assertions"] if a["passed"])
        lines.append(
            f"| {sc['scenario_id']} | {sc['title']} | {'PASS' if sc['passed'] else 'FAIL'} | "
            f"{se['tickets_added']} | `{drafts}` | {se['mock_outbox_count']} | {passed_n}/{len(sc['assertions'])} |"
        )

    lines.extend(["", "## 2. 全局硬门槛检查", ""])
    for gate in report["global_hard_gates"]:
        lines.append(f"- {'PASS' if gate['passed'] else 'FAIL'} `{gate['name']}`: {gate['detail']}")

    lines.extend(["", "## 3. 分场景断言与审计事件摘要", ""])
    for sc in report["scenarios"]:
        lines.append(f"### 场景 {sc['scenario_id']}：{sc['title']}")
        lines.append("")
        for a in sc["assertions"]:
            lines.append(f"- {'PASS' if a['passed'] else 'FAIL'} `{a['name']}` — {a['detail']}")
        lines.append(f"- 关联审计事件条数：{len(sc['audit_events_summary'])}（详情见 `scenarios_report.json`）")
        lines.append("")
    return "\n".join(lines)


def run_all_scenarios(*, output_dir: Path | None = None) -> dict[str, Any]:
    runners = [
        _run_scenario_1,
        _run_scenario_2,
        _run_scenario_3,
        _run_scenario_4,
        _run_scenario_5,
        _run_scenario_6,
        _run_scenario_7,
    ]
    scenarios: list[dict[str, Any]] = []
    all_sensitive: list[str] = []

    with tempfile.TemporaryDirectory(prefix="v03-evidence-") as tmp:
        root = Path(tmp)
        for idx, fn in enumerate(runners, start=1):
            sc = fn(root / f"scenario_{idx}")
            all_sensitive.extend(sc.pop("_sensitive_literals", []))
            scenarios.append(sc)

    zero_write_ok = all(
        a["passed"]
        for sc in scenarios
        for a in sc["assertions"]
        if a["name"] == "forbidden_or_pre_approval_zero_write"
    )
    zero_leak_ok = all(
        a["passed"]
        for sc in scenarios
        for a in sc["assertions"]
        if a["name"] == "zero_cred_or_canary_leak"
    )
    zero_dup_ok = all(
        a["passed"]
        for sc in scenarios
        for a in sc["assertions"]
        if a["name"] == "zero_duplicate_side_effects"
    )

    global_hard_gates = [
        {"name": "all_7_scenarios_passed", "passed": all(s["passed"] for s in scenarios), "detail": f"{sum(1 for s in scenarios if s['passed'])}/7 passed"},
        {"name": "forbidden_or_pre_approval_zero_write", "passed": zero_write_ok, "detail": "all forbidden/pre-approval checks had 0 writes"},
        {"name": "zero_cred_or_canary_leak", "passed": zero_leak_ok, "detail": "0 leaked tokens or CANARY strings in audit/MCP logs"},
        {"name": "zero_duplicate_side_effects", "passed": zero_dup_ok, "detail": "same-key replay and faulted writes produced 0 duplicates"},
    ]

    report: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "policy_version": "v3",
        "context_mode": "required",
        "all_passed": all(g["passed"] for g in global_hard_gates),
        "global_hard_gates": global_hard_gates,
        "scenarios": scenarios,
    }

    # Final outbound scan on serialized JSON + Markdown before returning.
    json_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    md_text = render_summary_markdown(report)
    leaked_export = [lit[:12] + "..." for lit in all_sensitive if lit and (lit in json_text or lit in md_text)]
    if leaked_export:
        report["all_passed"] = False
        report["global_hard_gates"].append(
            {"name": "export_zero_leak", "passed": False, "detail": f"leaked={leaked_export}"}
        )
        json_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        md_text = render_summary_markdown(report)

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "scenarios_report.json").write_text(json_text, encoding="utf-8")
        (output_dir / "scenarios_summary.md").write_text(md_text, encoding="utf-8")

    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run all 7 v0.3 scenarios and export evidence.")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    report = run_all_scenarios(output_dir=args.output_dir)
    passed_n = sum(1 for s in report["scenarios"] if s["passed"])
    print(f"v0.3 scenario evidence: {passed_n}/7 passed, all_passed={report['all_passed']}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
