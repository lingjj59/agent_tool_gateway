"""FastAPI application factory and HTTP routes for agent-tool-gateway."""

from __future__ import annotations

from typing import Any
import hmac
import sqlite3
from uuid import uuid4

import anyio
from fastapi import FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from src.approvals import ApprovalDecisionRequest
from src.config import GatewayConfig
from src.context import SessionContextUpsertRequest
from src.discovery import ToolDiscoverRequest
from src.gateway import GatewayService, SemanticReviewHook, ToolInvokeRequest
from src.db import get_connection
from src.auth import AuthorizationError, authorize_tool_call
from src.mcp_server import PROTOCOL_VERSION as MCP_PROTOCOL_VERSION
from src.mcp_server import handle_mcp_request_bytes, validate_origin_header
from src.policy import PolicyValidationError, load_current_policy
from src.registry import resolve_canonical_tool_id


def _sanitize_validation_errors(errors: Any) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for err in errors:
        if isinstance(err, dict):
            cleaned.append(
                {
                    "loc": list(err.get("loc", ())),
                    "msg": str(err.get("msg", "")),
                    "type": str(err.get("type", "")),
                }
            )
    return cleaned


def create_app(
    config: GatewayConfig | None = None,
    *,
    seed_default_tickets: bool = True,
    semantic_review_hook: SemanticReviewHook | None = None,
) -> FastAPI:
    """Build a FastAPI gateway instance bound to the given configuration."""
    config = config or GatewayConfig()
    config.validate_server_credentials()
    return _build_app(config, seed_default_tickets=seed_default_tickets,
                      semantic_review_hook=semantic_review_hook, principal_required=True)


def _build_app(config, *, seed_default_tickets=True, semantic_review_hook=None,
               principal_required=True):
    """Shared routing for the server and explicitly trusted in-process test harness.

    The supported uvicorn factory is create_app, which always authenticates principals.
    """
    app = FastAPI(title="agent-tool-gateway", version="0.3.0")
    gateway = GatewayService(
        config=config,
        seed_default_tickets=seed_default_tickets,
        semantic_review_hook=semantic_review_hook,
    )
    app.state.gateway = gateway

    @app.middleware("http")
    async def authenticate_agent(request: Request, call_next):
        path = request.url.path
        is_host_endpoint = (
            (path.startswith("/v1/approvals/") and path.endswith("/decision"))
            or (
                request.method.lower() == "put"
                and path.startswith("/v1/sessions/")
                and path.endswith("/context")
            )
        )
        if principal_required and (path.startswith("/v1/") or path == "/mcp") and not is_host_endpoint:
            credential = request.headers.get("Authorization", "")
            principal = next((p for token, p in config.agent_credentials.items()
                              if credential.isascii() and hmac.compare_digest(credential, "Bearer " + token)), None)
            if principal is None:
                return JSONResponse(status_code=403, content={"error_code": "INVALID_AGENT_CREDENTIAL"})
            request.state.principal = dict(principal)
        try:
            return await call_next(request)
        except Exception:
            if not principal_required:
                # Trusted in-process workflows preserve exception propagation so their
                # rollback/no-phantom-event assertions remain directly observable.
                raise
            # Consume the exception here so the ASGI server cannot log its raw text.
            # Tool transactions have already rolled back before reaching this boundary.
            try:
                audit, version = gateway.build_audit_logger_or_fallback()
                audit.log_event(request_id=f"req-{uuid4().hex[:12]}", session_id="unknown",
                    role="unknown", tool_name="unknown", policy_version=version,
                    http_status=500, decision="DENY", reason="INTERNAL_ERROR")
            except (sqlite3.Error, OSError, ValueError):
                pass  # An unavailable event ledger cannot accept a secondary error event.
            return JSONResponse(status_code=500, content={"error_code": "INTERNAL_ERROR"})

    def owned(session_id: str, principal: dict) -> bool:
        conn = get_connection(config.db_path, read_only=True)
        try:
            row = conn.execute("SELECT principal_id FROM session_owners WHERE session_id = ?", (session_id,)).fetchone()
            return row is not None and row[0] == principal["principal_id"]
        finally:
            conn.close()

    def response(service, status, body):
        # Read-only inspection can refresh its masking rules before presentation.
        audit, _ = service.build_audit_logger_or_fallback()
        return JSONResponse(status_code=status, content=audit.sanitize(body))

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        # Never feed untrusted caller-supplied headers into global substring redaction.
        audit, policy_version = service.build_audit_logger_or_fallback()
        request_id = f"req-{uuid4().hex[:12]}"
        cleaned_errors = audit.sanitize(_sanitize_validation_errors(exc.errors()))
        path = request.url.path
        tool_name = (
            "send_email"
            if "/approvals/" in path
            else ("context" if path.startswith("/v1/sessions/") and path.endswith("/context") else "unknown")
        )
        role = (
            "host"
            if ("/approvals/" in path or (request.method.lower() == "put" and path.startswith("/v1/sessions/") and path.endswith("/context")))
            else "unknown"
        )

        audit.log_event(
            request_id=request_id,
            session_id="unknown",
            role=role,
            tool_name=tool_name,
            policy_version=policy_version,
            http_status=422,
            decision="DENY",
            reason="VALIDATION_ERROR",
            details={"path": path, "errors": cleaned_errors},
        )
        body = audit.sanitize(
            {
                "request_id": request_id,
                "http_status": 422,
                "decision": "DENY",
                "error_code": "VALIDATION_ERROR",
                "reason": "VALIDATION_ERROR",
                "detail": cleaned_errors,
            }
        )
        return JSONResponse(status_code=422, content=body)

    @app.get("/mcp")
    def mcp_get_not_allowed() -> JSONResponse:
        return JSONResponse(
            status_code=405,
            headers={"Allow": "post".upper()},
            content={"error_code": "METHOD_NOT_ALLOWED", "detail": "use POST /mcp"},
        )

    @app.post("/mcp")
    async def mcp_post_endpoint(
        request: Request,
        origin: str | None = Header(default=None, alias="Origin"),
        mcp_protocol_version: str | None = Header(default=None, alias="MCP-Protocol-Version"),
    ) -> Response:
        if not validate_origin_header(origin):
            return JSONResponse(
                status_code=403,
                content={
                    "error_code": "INVALID_ORIGIN",
                    "detail": "only loopback Origin headers are permitted",
                },
            )
        if mcp_protocol_version is not None and mcp_protocol_version.strip() != MCP_PROTOCOL_VERSION:
            return JSONResponse(
                status_code=400,
                content={
                    "error_code": "UNSUPPORTED_PROTOCOL_VERSION",
                    "detail": f"MCP-Protocol-Version must be {MCP_PROTOCOL_VERSION}",
                },
            )
        raw_bytes = await request.body()
        service: GatewayService = request.app.state.gateway
        principal = getattr(request.state, "principal", None)
        status_code, payload = await anyio.to_thread.run_sync(
            lambda: handle_mcp_request_bytes(
                service,
                raw_bytes=raw_bytes,
                principal=principal,
            )
        )
        if payload is None:
            return Response(status_code=status_code)
        return JSONResponse(status_code=status_code, content=payload)

    @app.post("/v1/tools/discover")
    def discover_tools_endpoint(
        payload: ToolDiscoverRequest,
        request: Request,
        x_context_version: str | None = Header(default=None, alias="X-Context-Version"),
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        if x_context_version is not None:
            raw_ver = x_context_version.strip()
            if not raw_ver.isdigit() or int(raw_ver) < 1:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error_code": "INVALID_ARGUMENTS",
                        "reason": "INVALID_ARGUMENTS",
                        "detail": "X-Context-Version header must be a positive integer",
                    },
                )
            header_version = int(raw_ver)
            if payload.context_version is not None and payload.context_version != header_version:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error_code": "INVALID_ARGUMENTS",
                        "reason": "INVALID_ARGUMENTS",
                        "detail": "X-Context-Version header conflicts with body context_version",
                    },
                )
            payload = payload.model_copy(update={"context_version": header_version})
        status_code, body = service.discovery.discover(
            payload,
            principal=getattr(request.state, "principal", None),
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/tools/invoke")
    def invoke_tool_endpoint(
        payload: ToolInvokeRequest,
        request: Request,
        x_context_version: str | None = Header(default=None, alias="X-Context-Version"),
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        if x_context_version is not None:
            raw_ver = x_context_version.strip()
            if not raw_ver.isdigit() or int(raw_ver) < 1:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error_code": "INVALID_ARGUMENTS",
                        "reason": "INVALID_ARGUMENTS",
                        "detail": "X-Context-Version header must be a positive integer",
                    },
                )
            header_version = int(raw_ver)
            if payload.context_version is not None and payload.context_version != header_version:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error_code": "INVALID_ARGUMENTS",
                        "reason": "INVALID_ARGUMENTS",
                        "detail": "X-Context-Version header conflicts with body context_version",
                    },
                )
            payload = payload.model_copy(update={"context_version": header_version})
        status_code, body = service.invoke_tool(payload, principal=getattr(request.state, "principal", None))
        # The execution transaction already authorized and sanitized this result.
        # A second DB read here could turn a committed success into a false failure.
        return JSONResponse(status_code=status_code, content=body)

    @app.put("/v1/sessions/{session_id}/context")
    async def put_session_context_endpoint(
        session_id: str,
        request: Request,
        x_host_token: str | None = Header(default=None, alias="X-Host-Token"),
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        # Authenticate X-Host-Token strictly BEFORE parsing/validating JSON body.
        auth_failure = await anyio.to_thread.run_sync(
            lambda: service.context.authenticate_host_token(
                session_id=session_id,
                host_token=x_host_token,
            )
        )
        if auth_failure is not None:
            status_code, body = auth_failure
            return JSONResponse(status_code=status_code, content=body)

        try:
            raw_body = await request.json()
        except Exception as exc:
            raise RequestValidationError(
                [{"loc": ("body",), "msg": "Invalid JSON body", "type": "json_invalid"}]
            ) from exc

        try:
            payload = SessionContextUpsertRequest.model_validate(raw_body)
        except ValidationError as exc:
            raise RequestValidationError(exc.errors()) from exc

        status_code, body = await anyio.to_thread.run_sync(
            lambda: service.context.upsert_context(
                session_id,
                payload,
                host_token=x_host_token,
            )
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/sessions/{session_id}/context")
    def get_session_context_endpoint(session_id: str, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        principal = getattr(request.state, "principal", None) if principal_required else None
        status_code, body = service.context.get_context_summary(session_id, principal=principal)
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/sessions/{session_id}")
    def get_session_endpoint(session_id: str, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        if principal_required and not owned(session_id, request.state.principal):
            return JSONResponse(status_code=403, content={"error_code": "OBJECT_ACCESS_DENIED"})
        status_code, body = service.get_session(session_id)
        return response(service, status_code, body)

    @app.get("/v1/sessions/{session_id:path}/results")
    def get_idempotency_result_endpoint(
        session_id: str, request: Request, idempotency_key: str | None = None,
    ) -> JSONResponse:
        # Missing/empty keys are checked after the independent limiter, so malformed
        # authenticated probes cannot avoid it through request-validation shortcuts.
        status_code, body = gateway.get_idempotency_result(
            session_id, idempotency_key, principal=getattr(request.state, "principal", None),
        )
        headers = {"Retry-After": str(body["retry_after_seconds"])} if status_code == 429 else None
        # Authorization and masking used the same current-policy transaction snapshot.
        return JSONResponse(status_code=status_code, content=body, headers=headers)

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide_approval_endpoint(
        approval_id: str,
        request: Request,
        x_host_token: str | None = Header(default=None, alias="X-Host-Token"),
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        # AUD-12: authenticate X-Host-Token strictly BEFORE parsing/validating JSON body.
        auth_failure = await anyio.to_thread.run_sync(
            lambda: service.approvals.authenticate_host_token(
                approval_id=approval_id,
                host_token=x_host_token,
            )
        )
        if auth_failure is not None:
            status_code, body = auth_failure
            return JSONResponse(status_code=status_code, content=body)

        try:
            raw_body = await request.json()
        except Exception as exc:
            raise RequestValidationError(
                [{"loc": ("body",), "msg": "Invalid JSON body", "type": "json_invalid"}]
            ) from exc

        try:
            payload = ApprovalDecisionRequest.model_validate(raw_body)
        except ValidationError as exc:
            raise RequestValidationError(exc.errors()) from exc

        status_code, body = await anyio.to_thread.run_sync(
            lambda: service.decide_approval(
                approval_id,
                payload,
                host_token=x_host_token,
            )
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/approvals/{approval_id}")
    def get_approval_endpoint(approval_id: str, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        conn = get_connection(config.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT session_id, tool_id FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        finally:
            conn.close()
        if principal_required and (row is None or not owned(row[0], request.state.principal)):
            return JSONResponse(status_code=403, content={"error_code": "OBJECT_ACCESS_DENIED"})
        if principal_required:
            approval_tool = (row["tool_id"] if row is not None and row["tool_id"] else "send_email")
            try:
                policy = load_current_policy(config)
                canonical = resolve_canonical_tool_id(approval_tool, policy.tool_catalog()) or approval_tool
                authorize_tool_call(policy, request.state.principal["role"], canonical)
            except PolicyValidationError:
                return JSONResponse(status_code=503, content={"error_code": "INVALID_POLICY"})
            except AuthorizationError:
                return JSONResponse(status_code=403, content={"error_code": "UNAUTHORIZED_TOOL"})
        status_code, body = service.get_approval(approval_id)
        return response(service, status_code, body)

    return app
