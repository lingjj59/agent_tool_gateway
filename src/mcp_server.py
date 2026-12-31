"""Northbound MCP 2025-11-25 Streamable HTTP handler (`POST /mcp`) exposing 4 fixed meta-tools."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from src.discovery import ToolDiscoverRequest
from src.gateway import GatewayService, ToolInvokeRequest

PROTOCOL_VERSION = "2025-11-25"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

META_TOOLS: list[dict[str, Any]] = [
    {
        "name": "gateway.get_context",
        "description": "Read sanitized trusted task context summary and remaining budget for a session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "minLength": 1},
            },
            "required": ["session_id"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "context_version": {"type": "integer"},
                "stage": {"type": "string"},
                "remaining_budget": {"type": "integer"},
                "task_summary": {"type": "string"},
                "policy_version": {"type": "string"},
                "active_tool_count": {"type": "integer"},
            },
            "required": ["context_version", "stage", "remaining_budget"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gateway.search_tools",
        "description": "Discover up to 3 authorized tool candidates matching the current task and query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "minLength": 1},
                "context_version": {"type": "integer", "minimum": 1},
                "query": {"type": "string"},
            },
            "required": ["session_id", "context_version"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "candidates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tool_id": {"type": "string"},
                            "source": {"type": "string"},
                            "action": {"type": "string"},
                            "purpose": {"type": "string"},
                            "input_schema": {"type": "object"},
                            "requires_approval": {"type": "boolean"},
                            "score": {"type": "number"},
                            "reason": {"type": "string"},
                        },
                        "required": ["tool_id", "input_schema", "reason", "requires_approval"],
                        "additionalProperties": True,
                    },
                },
                "next_action": {"type": "string"},
                "context_version": {"type": "integer"},
                "clarification_prompt": {"type": "string"},
                "active_tool_count": {"type": "integer"},
                "remaining_budget": {"type": "integer"},
            },
            "required": ["candidates", "next_action", "context_version"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gateway.invoke",
        "description": "Invoke an activated business tool under budget, policy, context, and idempotency checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "minLength": 1},
                "context_version": {"type": "integer", "minimum": 1},
                "tool_id": {"type": "string", "minLength": 1},
                "arguments": {"type": "object"},
                "idempotency_key": {"type": "string", "minLength": 1},
            },
            "required": [
                "session_id",
                "context_version",
                "tool_id",
                "arguments",
                "idempotency_key",
            ],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "decision": {"type": "string"},
                "dispatched": {"type": "boolean"},
                "result": {"type": "object"},
                "idempotency_hit": {"type": "boolean"},
                "context_version": {"type": "integer"},
                "tool_id": {"type": "string"},
                "fallback_reason": {"type": "string"},
            },
            "required": ["decision", "dispatched", "result"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gateway.get_result",
        "description": "Look up the stored outcome of a prior invocation by idempotency key (separate rate limit).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "minLength": 1},
                "idempotency_key": {"type": "string", "minLength": 1},
            },
            "required": ["session_id", "idempotency_key"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "decision": {"type": "string"},
                "result": {"type": "object"},
                "original_http_status": {"type": "integer"},
                "tool_name": {"type": "string"},
                "idempotency_hit": {"type": "boolean"},
            },
            "required": ["decision", "result"],
            "additionalProperties": False,
        },
    },
]

_META_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in META_TOOLS}

_NEXT_ACTION_BY_ERROR: dict[str, str] = {
    "CONTEXT_REQUIRED": "bind_context",
    "CONTEXT_STALE": "refresh_context",
    "DISCOVERY_REQUIRED": "discover_tool",
    "BUDGET_EXCEEDED": "stop_or_query_result",
    "RESULT_QUERY_RATE_EXCEEDED": "retry_later",
    "UNKNOWN_OUTCOME": "manual_reconcile_do_not_retry",
    "IN_FLIGHT": "wait_and_query_result",
    "INCONCLUSIVE": "retry_or_escalate",
    "IDEMPOTENCY_CONFLICT": "use_new_idempotency_key",
    "DENY": "stop",
    "UNAUTHORIZED_TOOL": "stop",
    "PATH_ACCESS_DENIED": "stop",
    "OBJECT_ACCESS_DENIED": "stop",
}


def validate_origin_header(origin: str | None) -> bool:
    """Allow omitted Origin or loopback-only HTTP(S) origins."""
    if origin is None or not origin.strip():
        return True
    parsed = urlparse(origin.strip())
    return (
        parsed.scheme in ("http", "https")
        and parsed.hostname is not None
        and parsed.hostname.lower() in _LOOPBACK_HOSTS
    )


def _rpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _rpc_result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _validate_input_schema(schema: dict[str, Any], arguments: Any) -> str | None:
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
        if expected_type == "string":
            if not isinstance(val, str):
                return f"argument {key!r} must be a string"
            if spec.get("minLength", 0) > 0 and len(val) < int(spec["minLength"]):
                return f"argument {key!r} must not be empty"
        elif expected_type == "integer":
            if type(val) is not int:
                return f"argument {key!r} must be an integer"
            if "minimum" in spec and val < int(spec["minimum"]):
                return f"argument {key!r} must be >= {spec['minimum']}"
        elif expected_type == "object":
            if not isinstance(val, dict):
                return f"argument {key!r} must be an object"
    return None


def _business_error_result(
    service: GatewayService,
    *,
    http_status: int,
    body: dict[str, Any],
) -> dict[str, Any]:
    audit, _ = service.build_audit_logger_or_fallback()
    error_code = str(body.get("error_code") or body.get("reason") or "INTERNAL_ERROR")
    next_action = str(
        body.get("next_action") or _NEXT_ACTION_BY_ERROR.get(error_code, "stop")
    )
    payload: dict[str, Any] = {
        "error_code": error_code,
        "http_status": http_status,
        "next_action": next_action,
        "detail": str(body.get("detail") or error_code),
    }
    if "context_version" in body:
        payload["context_version"] = body["context_version"]
    if "sub_reason" in body:
        payload["sub_reason"] = body["sub_reason"]
    if "taint_evidence" in body:
        payload["taint_evidence"] = body["taint_evidence"]
    sanitized = audit.sanitize(payload)
    # Per Section 5: omit structuredContent on isError=true (no oneOf in outputSchema).
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(sanitized, ensure_ascii=False, separators=(",", ":")),
            }
        ],
        "isError": True,
    }


def _business_ok_result(
    service: GatewayService,
    *,
    structured: dict[str, Any],
    prefix_text: str | None = None,
) -> dict[str, Any]:
    audit, _ = service.build_audit_logger_or_fallback()
    sanitized = audit.sanitize(structured)
    serialized = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
    text = f"{prefix_text}\n{serialized}" if prefix_text else serialized
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": sanitized,
        "isError": False,
    }


def _call_meta_tool(
    service: GatewayService,
    *,
    name: str,
    arguments: dict[str, Any],
    principal: dict[str, Any] | None,
) -> dict[str, Any]:
    if principal is None:
        return _business_error_result(
            service,
            http_status=403,
            body={"error_code": "INVALID_AGENT_CREDENTIAL", "detail": "missing principal"},
        )
    server_role = str(principal["role"])

    if name == "gateway.get_context":
        status, body = service.context.get_context_summary(
            arguments["session_id"], principal=principal
        )
        if status != 200:
            return _business_error_result(service, http_status=status, body=body)
        structured = {
            "context_version": int(body["context_version"]),
            "stage": str(body["workflow_stage"]),
            "remaining_budget": int(body["remaining_budget"]),
            "task_summary": str(body.get("task_summary", "")),
            "policy_version": str(body.get("policy_version", "")),
            "active_tool_count": int(body.get("active_tool_count", 0)),
        }
        return _business_ok_result(service, structured=structured)

    if name == "gateway.search_tools":
        req = ToolDiscoverRequest(
            session_id=arguments["session_id"],
            role=server_role,
            context_version=arguments["context_version"],
            query=arguments.get("query"),
        )
        status, body = service.discovery.discover(req, principal=principal)
        if status != 200:
            return _business_error_result(service, http_status=status, body=body)
        structured = {
            "candidates": list(body.get("candidates", [])),
            "next_action": str(body["next_action"]),
            "context_version": int(body["context_version"]),
            "active_tool_count": int(body.get("active_tool_count", 0)),
            "remaining_budget": int(body.get("remaining_budget", 0)),
        }
        if isinstance(body.get("clarification_prompt"), str):
            structured["clarification_prompt"] = body["clarification_prompt"]
        return _business_ok_result(service, structured=structured)

    if name == "gateway.invoke":
        req = ToolInvokeRequest(
            session_id=arguments["session_id"],
            role=server_role,
            tool_name=arguments["tool_id"],
            arguments=arguments["arguments"],
            idempotency_key=arguments["idempotency_key"],
            context_version=arguments["context_version"],
        )
        status, body = service.invoke_tool(req, principal=principal)
        if status not in (200, 202):
            return _business_error_result(service, http_status=status, body=body)
        decision = str(body.get("decision", "ALLOW"))
        idem_hit = bool(body.get("idempotency_hit", False))
        raw_res = body.get("result")
        res_obj = dict(raw_res) if isinstance(raw_res, dict) else {"value": raw_res}
        if "approval_id" in body and "approval_id" not in res_obj:
            res_obj["approval_id"] = body["approval_id"]
        if "taint_evidence" in body and "taint_evidence" not in res_obj:
            res_obj["taint_evidence"] = body["taint_evidence"]
        dispatched = (
            status == 200
            and not idem_hit
            and decision not in ("PENDING_APPROVAL", "REJECTED")
        )
        structured: dict[str, Any] = {
            "decision": decision,
            "dispatched": dispatched,
            "result": res_obj,
            "idempotency_hit": idem_hit,
        }
        if "context_version" in body and type(body["context_version"]) is int:
            structured["context_version"] = body["context_version"]
        if isinstance(body.get("tool_id"), str):
            structured["tool_id"] = body["tool_id"]
        if isinstance(body.get("fallback_reason"), str):
            structured["fallback_reason"] = body["fallback_reason"]
        prefix = (
            "尚未执行（PENDING_APPROVAL，等待宿主审批）"
            if decision == "PENDING_APPROVAL"
            else None
        )
        return _business_ok_result(service, structured=structured, prefix_text=prefix)

    if name == "gateway.get_result":
        status, body = service.get_idempotency_result(
            arguments["session_id"],
            arguments["idempotency_key"],
            principal=principal,
        )
        if status != 200:
            return _business_error_result(service, http_status=status, body=body)
        raw_res = body.get("result")
        res_obj = dict(raw_res) if isinstance(raw_res, dict) else {"value": raw_res}
        structured = {
            "decision": str(body.get("decision", "ALLOW")),
            "result": res_obj,
            "idempotency_hit": bool(body.get("idempotency_hit", True)),
        }
        if "original_http_status" in body and type(body["original_http_status"]) is int:
            structured["original_http_status"] = body["original_http_status"]
        if isinstance(body.get("tool_name"), str):
            structured["tool_name"] = body["tool_name"]
        return _business_ok_result(service, structured=structured)

    return _business_error_result(
        service,
        http_status=400,
        body={"error_code": "INVALID_ARGUMENTS", "detail": f"unknown tool {name!r}"},
    )


def handle_mcp_request_bytes(
    service: GatewayService,
    *,
    raw_bytes: bytes,
    principal: dict[str, Any] | None,
) -> tuple[int, dict[str, Any] | None]:
    """Process one MCP 2025-11-25 JSON-RPC 2.0 HTTP POST payload."""
    try:
        message = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 200, _rpc_error(None, -32700, "Parse error")

    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        msg_id = message.get("id") if isinstance(message, dict) else None
        if isinstance(msg_id, bool):
            msg_id = None
        return 200, _rpc_error(msg_id, -32600, "Invalid Request")

    method = message.get("method")
    if not isinstance(method, str) or not method:
        msg_id = message.get("id")
        if isinstance(msg_id, bool):
            msg_id = None
        return 200, _rpc_error(msg_id, -32600, "Invalid Request")

    has_id = "id" in message
    msg_id = message.get("id")
    if has_id and (isinstance(msg_id, bool) or not isinstance(msg_id, (str, int, type(None)))):
        return 200, _rpc_error(None, -32600, "Invalid Request")

    # Notifications (no id) accept with HTTP 202 and empty body.
    if not has_id:
        return 202, None

    params = message.get("params")
    if params is None:
        params = {}

    if method == "initialize":
        return 200, _rpc_result(
            msg_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-tool-gateway", "version": "0.3.0"},
            },
        )

    if method == "ping":
        return 200, _rpc_result(msg_id, {})

    if method == "tools/list":
        return 200, _rpc_result(msg_id, {"tools": META_TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return 200, _rpc_error(msg_id, -32602, "params must be an object")
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or tool_name not in _META_TOOLS_BY_NAME:
            return 200, _rpc_error(msg_id, -32602, f"Unknown tool: {tool_name!r}")
        if arguments is None:
            arguments = {}
        err = _validate_input_schema(_META_TOOLS_BY_NAME[tool_name]["inputSchema"], arguments)
        if err is not None:
            return 200, _rpc_error(msg_id, -32602, f"Invalid params: {err}")
        tool_res = _call_meta_tool(
            service,
            name=tool_name,
            arguments=arguments,
            principal=principal,
        )
        return 200, _rpc_result(msg_id, tool_res)

    return 200, _rpc_error(msg_id, -32601, f"Method not found: {method!r}")
