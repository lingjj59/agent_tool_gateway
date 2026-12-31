"""Southbound stdio MCP client with allowlisted env, schema validation, and hard timeouts."""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
from typing import Any

from src.config import GatewayConfig
from src.registry import ToolSpec

PROTOCOL_VERSION = "2025-11-25"
_BASE_ENV_ALLOWLIST: frozenset[str] = frozenset({"path", "systemroot", "lang", "lc_all", "tmpdir"})
_FORBIDDEN_ENV_TOKENS: tuple[str, ...] = (
    "host_token",
    "agent_credentials",
    "authorization",
    "api_key",
    "secret",
    "password",
    "credential",
)

MCP_SERVER_MODULES: dict[str, str] = {
    "fs_sandbox": "mcp_servers.fs_sandbox_server",
    "ops_hub": "mcp_servers.ops_hub_server",
}


class McpClientError(RuntimeError):
    """Base exception for southbound MCP failures."""


class McpTimeoutError(McpClientError):
    """Raised when an MCP request exceeds its configured timeout."""


class McpTransportError(McpClientError):
    """Raised when an MCP subprocess disconnects or emits invalid framing."""


@dataclass(frozen=True)
class McpCallResult:
    """Normalized result returned by an upstream MCP `tools/call`."""

    structured_content: dict[str, Any]
    content_text: str
    is_error: bool


def _is_forbidden_env_key(key: str) -> bool:
    lowered = key.lower()
    return any(tok in lowered for tok in _FORBIDDEN_ENV_TOKENS)


def build_server_env(
    server_name: str,
    config: GatewayConfig,
) -> dict[str, str]:
    """Construct minimal allowlisted environment; NEVER pass host or agent credentials."""
    env: dict[str, str] = {
        "pythonunbuffered".upper(): "1",
        "pythondontwritebytecode".upper(): "1",
    }
    for key, val in os.environ.items():
        if key.lower() in _BASE_ENV_ALLOWLIST and not _is_forbidden_env_key(key):
            env[key] = val

    if server_name == "fs_sandbox":
        public_dir = (Path(config.sandbox_dir) / "public").resolve(strict=False)
        drafts_dir = Path(config.drafts_dir).resolve(strict=False)
        env["mcp_fs_sandbox_dir".upper()] = str(public_dir)
        env["mcp_fs_drafts_dir".upper()] = str(drafts_dir)

    overrides = config.mcp_server_env_overrides.get(server_name, {})
    for key, val in overrides.items():
        if _is_forbidden_env_key(key):
            continue
        env[str(key)] = str(val)
    return env


def _schemas_match(expected: dict[str, Any] | None, actual: Any) -> bool:
    """Verify upstream tool inputSchema matches local contracted schema."""
    if expected is None:
        return isinstance(actual, dict)
    if not isinstance(actual, dict):
        return False
    if expected.get("type") != actual.get("type"):
        return False
    if expected.get("additionalProperties") != actual.get("additionalProperties"):
        return False
    if set(expected.get("required", [])) != set(actual.get("required", [])):
        return False
    exp_props = expected.get("properties", {})
    act_props = actual.get("properties", {})
    if set(exp_props) != set(act_props):
        return False
    for prop_name, exp_spec in exp_props.items():
        act_spec = act_props.get(prop_name)
        if not isinstance(act_spec, dict) or exp_spec.get("type") != act_spec.get("type"):
            return False
    return True


class _StdioServerHandle:
    """Owns one stdio MCP child process and its background stdout reader queue."""

    def __init__(self, server_name: str, module: str, cwd: Path, env: dict[str, str]) -> None:
        self.server_name = server_name
        self.module = module
        self.cwd = cwd
        self.env = env
        self.lock = threading.Lock()
        self.proc: subprocess.Popen[str] | None = None
        self._responses: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._next_id = 1
        self.advertised_tools: dict[str, dict[str, Any]] = {}

    def start(self, timeout: float) -> dict[str, dict[str, Any]]:
        self.stop()
        self._responses = queue.Queue()
        self._next_id = 1
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", self.module],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.cwd),
            env=self.env,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.proc = proc

        def _read_stdout() -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        parsed = json.loads(text)
                    except json.JSONDecodeError:
                        self._responses.put(None)
                        return
                    if isinstance(parsed, dict):
                        self._responses.put(parsed)
            finally:
                self._responses.put(None)

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            try:
                for _line in proc.stderr:
                    pass
            except Exception:
                pass

        threading.Thread(target=_read_stdout, daemon=True).start()
        threading.Thread(target=_drain_stderr, daemon=True).start()

        # MCP handshake: initialize -> notifications/initialized -> ping -> tools/list.
        init_res = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agent-tool-gateway", "version": "0.3.0"},
            },
            timeout=timeout,
        )
        if not isinstance(init_res, dict) or init_res.get("protocolVersion") != PROTOCOL_VERSION:
            self.stop()
            raise McpTransportError(f"{self.server_name} negotiated unexpected protocol version")

        self._notify("notifications/initialized", {})
        self._request("ping", {}, timeout=timeout)
        tools_res = self._request("tools/list", {}, timeout=timeout)
        raw_tools = tools_res.get("tools", []) if isinstance(tools_res, dict) else []
        advertised: dict[str, dict[str, Any]] = {}
        for item in raw_tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                advertised[item["name"]] = item
        self.advertised_tools = advertised
        return advertised

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        if self.proc is None or self.proc.stdin is None or self.proc.poll() is not None:
            raise McpTransportError(f"{self.server_name} process is not running")
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        try:
            self.proc.stdin.write(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            self.stop()
            raise McpTransportError(f"{self.server_name} write failed") from exc

    def _request(self, method: str, params: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        if self.proc is None or self.proc.stdin is None or self.proc.poll() is not None:
            raise McpTransportError(f"{self.server_name} process is not running")
        req_id = self._next_id
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        try:
            self.proc.stdin.write(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            self.stop()
            raise McpTransportError(f"{self.server_name} stdin closed") from exc

        try:
            while True:
                resp = self._responses.get(timeout=timeout)
                if resp is None:
                    self.stop()
                    raise McpTransportError(f"{self.server_name} disconnected before replying")
                if resp.get("id") == req_id:
                    if "error" in resp:
                        raise McpTransportError(f"{self.server_name} RPC error: {resp['error']}")
                    result = resp.get("result")
                    return result if isinstance(result, dict) else {}
        except queue.Empty as exc:
            self.stop()
            raise McpTimeoutError(f"{self.server_name}.{method} timed out after {timeout}s") from exc

    def call_tool(self, upstream_name: str, arguments: dict[str, Any], *, timeout: float) -> McpCallResult:
        raw = self._request(
            "tools/call",
            {"name": upstream_name, "arguments": arguments},
            timeout=timeout,
        )
        is_error = bool(raw.get("isError", False))
        structured = raw.get("structuredContent")
        content_items = raw.get("content", [])
        text = ""
        if isinstance(content_items, list) and content_items:
            first = content_items[0]
            if isinstance(first, dict) and isinstance(first.get("text"), str):
                text = first["text"]
        if not isinstance(structured, dict):
            if text:
                try:
                    parsed = json.loads(text)
                    structured = parsed if isinstance(parsed, dict) else {"text": text}
                except json.JSONDecodeError:
                    structured = {"text": text}
            else:
                structured = {}
        return McpCallResult(structured_content=structured, content_text=text, is_error=is_error)

    def stop(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except OSError:
                    pass


class StdioMcpClient:
    """Manages local stdio MCP server subprocesses and contract verification."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self._handles: dict[str, _StdioServerHandle] = {}
        self._disabled_tools: dict[str, str] = {}
        self._initialized_servers: set[str] = set()
        self._guard = threading.Lock()
        atexit.register(self.close)

    def disabled_tools(self) -> dict[str, str]:
        with self._guard:
            return dict(self._disabled_tools)

    def is_tool_disabled(self, tool_id: str) -> str | None:
        with self._guard:
            return self._disabled_tools.get(tool_id)

    def _get_handle(self, server_name: str) -> _StdioServerHandle:
        if server_name not in MCP_SERVER_MODULES:
            raise McpClientError(f"unknown MCP server {server_name!r}")
        with self._guard:
            handle = self._handles.get(server_name)
            if handle is None:
                handle = _StdioServerHandle(
                    server_name=server_name,
                    module=MCP_SERVER_MODULES[server_name],
                    cwd=Path(self.config.project_root),
                    env=build_server_env(server_name, self.config),
                )
                self._handles[server_name] = handle
            return handle

    def _verify_server_tools(
        self,
        server_name: str,
        advertised: dict[str, dict[str, Any]],
        catalog: dict[str, ToolSpec],
    ) -> None:
        with self._guard:
            for tool_id, spec in catalog.items():
                if spec.source != server_name:
                    continue
                upstream = advertised.get(spec.effective_upstream_name)
                if upstream is None:
                    self._disabled_tools[tool_id] = f"missing upstream tool {spec.effective_upstream_name!r}"
                elif not _schemas_match(spec.input_schema, upstream.get("inputSchema")):
                    self._disabled_tools[tool_id] = f"inputSchema mismatch for {tool_id!r}"
                else:
                    self._disabled_tools.pop(tool_id, None)

    def ensure_initialized(
        self,
        server_name: str,
        catalog: dict[str, ToolSpec],
        *,
        force_restart: bool = False,
    ) -> None:
        handle = self._get_handle(server_name)
        with handle.lock:
            alive = handle.proc is not None and handle.proc.poll() is None
            if not force_restart and alive and server_name in self._initialized_servers:
                return
            advertised = handle.start(timeout=float(self.config.mcp_timeout_seconds))
            self._verify_server_tools(server_name, advertised, catalog)
            with self._guard:
                self._initialized_servers.add(server_name)

    def initialize_all(self, catalog: dict[str, ToolSpec]) -> dict[str, str]:
        """Initialize all configured MCP servers present in `catalog` and return disabled tools."""
        servers = sorted({spec.source for spec in catalog.values() if spec.source in MCP_SERVER_MODULES})
        for server_name in servers:
            try:
                self.ensure_initialized(server_name, catalog)
            except McpClientError as exc:
                with self._guard:
                    for tool_id, spec in catalog.items():
                        if spec.source == server_name:
                            self._disabled_tools[tool_id] = str(exc)
        return self.disabled_tools()

    def call_tool(
        self,
        server_name: str,
        upstream_name: str,
        arguments: dict[str, Any],
        *,
        catalog: dict[str, ToolSpec],
        timeout: float | None = None,
    ) -> McpCallResult:
        eff_timeout = float(self.config.mcp_timeout_seconds if timeout is None else timeout)
        handle = self._get_handle(server_name)
        with handle.lock:
            alive = handle.proc is not None and handle.proc.poll() is None
            if not alive or server_name not in self._initialized_servers:
                advertised = handle.start(timeout=eff_timeout)
                self._verify_server_tools(server_name, advertised, catalog)
                with self._guard:
                    self._initialized_servers.add(server_name)
            # Stop immediately if schema verification disabled the target tool.
            matching = [
                tid for tid, spec in catalog.items()
                if spec.source == server_name and spec.effective_upstream_name == upstream_name
            ]
            for tid in matching:
                reason = self.is_tool_disabled(tid)
                if reason is not None:
                    raise McpClientError(f"TOOL_DISABLED: {reason}")
            return handle.call_tool(upstream_name, arguments, timeout=eff_timeout)

    def close(self) -> None:
        with self._guard:
            handles = list(self._handles.values())
            self._initialized_servers.clear()
        for handle in handles:
            with handle.lock:
                handle.stop()
