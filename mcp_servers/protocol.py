"""Minimal MCP 2025-11-25 stdio JSON-RPC 2.0 server loop (stdlib only)."""

from __future__ import annotations

from collections.abc import Callable
import json
import sys
from typing import Any

PROTOCOL_VERSION = "2025-11-25"

ToolHandler = Callable[[dict[str, Any]], tuple[dict[str, Any], bool]]


def _write_message(payload: dict[str, Any]) -> None:
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _error_response(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _result_response(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _validate_args(schema: dict[str, Any], arguments: Any) -> str | None:
    if not isinstance(arguments, dict):
        return "arguments must be an object"
    props = schema.get("properties", {})
    required = schema.get("required", [])
    if schema.get("additionalProperties") is False:
        extra = sorted(set(arguments) - set(props))
        if extra:
            return f"unexpected argument(s): {', '.join(extra)}"
    for key in required:
        if key not in arguments:
            return f"missing required argument: {key}"
    for key, val in arguments.items():
        spec = props.get(key)
        if not isinstance(spec, dict):
            continue
        expected_type = spec.get("type")
        if expected_type == "string" and not isinstance(val, str):
            return f"argument {key!r} must be a string"
        if expected_type == "integer" and (type(val) is not int):
            return f"argument {key!r} must be an integer"
    return None


def serve_stdio(
    *,
    server_name: str,
    server_version: str,
    tools: list[dict[str, Any]],
    handlers: dict[str, ToolHandler],
) -> None:
    """Run a newline-delimited JSON-RPC 2.0 MCP stdio server until stdin EOF."""
    tool_schemas = {t["name"]: t["inputSchema"] for t in tools}

    for raw_line in sys.stdin:
        text = raw_line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            _write_message(_error_response(None, -32700, "Parse error"))
            continue
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            _write_message(_error_response(None, -32600, "Invalid Request"))
            continue

        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}

        # Notifications carry no id and expect no reply.
        if msg_id is None:
            continue

        if method == "initialize":
            _write_message(
                _result_response(
                    msg_id,
                    {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": server_name, "version": server_version},
                    },
                )
            )
            continue

        if method == "ping":
            _write_message(_result_response(msg_id, {}))
            continue

        if method == "tools/list":
            _write_message(_result_response(msg_id, {"tools": tools}))
            continue

        if method == "tools/call":
            if not isinstance(params, dict):
                _write_message(_error_response(msg_id, -32602, "params must be an object"))
                continue
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            if tool_name not in handlers:
                _write_message(_error_response(msg_id, -32602, f"Unknown tool: {tool_name!r}"))
                continue
            validation_err = _validate_args(tool_schemas[tool_name], arguments)
            if validation_err is not None:
                err_payload = {
                    "error_code": "INVALID_ARGUMENTS",
                    "detail": validation_err,
                    "side_effect": False,
                }
                _write_message(
                    _result_response(
                        msg_id,
                        {
                            "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                            "structuredContent": err_payload,
                            "isError": True,
                        },
                    )
                )
                continue
            structured, is_error = handlers[tool_name](arguments)
            _write_message(
                _result_response(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(structured, ensure_ascii=False)}],
                        "structuredContent": structured,
                        "isError": is_error,
                    },
                )
            )
            continue

        _write_message(_error_response(msg_id, -32601, f"Method not found: {method!r}"))
