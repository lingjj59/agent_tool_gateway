"""Standalone minimal MCP 2025-11-25 Streamable HTTP client built on httpx."""

from __future__ import annotations

from typing import Any

import httpx

PROTOCOL_VERSION = "2025-11-25"


class McpHttpClientError(RuntimeError):
    """Raised on MCP HTTP transport or JSON-RPC protocol errors."""


class McpHttpClient:
    """Reusable client completing initialize -> initialized -> ping -> tools/list -> tools/call."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        bearer_token: str,
        origin: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.bearer_token = bearer_token
        self.origin = origin
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.Client(trust_env=False, timeout=timeout)
        )
        self._next_id = 1

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self.origin is not None:
            headers["Origin"] = self.origin
        return headers

    def _post_rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        resp = self._client.post(self.endpoint_url, headers=self._headers(), json=payload)
        if resp.status_code != 200:
            raise McpHttpClientError(f"HTTP {resp.status_code}: {resp.text}")
        data = resp.json()
        if "error" in data:
            raise McpHttpClientError(f"JSON-RPC error {data['error'].get('code')}: {data['error'].get('message')}")
        result = data.get("result")
        return result if isinstance(result, dict) else {}

    def initialize(self) -> dict[str, Any]:
        res = self._post_rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-http-client", "version": "0.3.0"},
            },
        )
        if res.get("protocolVersion") != PROTOCOL_VERSION:
            raise McpHttpClientError(
                f"unexpected protocolVersion: {res.get('protocolVersion')!r}"
            )
        return res

    def send_initialized(self) -> None:
        resp = self._client.post(
            self.endpoint_url,
            headers=self._headers(),
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        if resp.status_code != 202:
            raise McpHttpClientError(f"expected HTTP 202 for initialized notification, got {resp.status_code}")

    def ping(self) -> dict[str, Any]:
        return self._post_rpc("ping", {})

    def connect(self) -> dict[str, Any]:
        init_res = self.initialize()
        self.send_initialized()
        self.ping()
        return init_res

    def list_tools(self) -> list[dict[str, Any]]:
        res = self._post_rpc("tools/list", {})
        tools = res.get("tools", [])
        return list(tools) if isinstance(tools, list) else []

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._post_rpc("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> McpHttpClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
