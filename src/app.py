"""FastAPI application factory and HTTP routes for agent-tool-gateway."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import anyio
from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from src.approvals import ApprovalDecisionRequest
from src.config import GatewayConfig
from src.gateway import GatewayService, SemanticReviewHook, ToolInvokeRequest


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
    app = FastAPI(title="agent-tool-gateway", version="0.2.0")
    gateway = GatewayService(
        config=config,
        seed_default_tickets=seed_default_tickets,
        semantic_review_hook=semantic_review_hook,
    )
    app.state.gateway = gateway

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        header_token = request.headers.get("x-host-token")
        extra_secrets = (header_token,) if header_token else ()
        audit, policy_version = service.build_audit_logger_or_fallback(
            extra_secrets=extra_secrets
        )
        request_id = f"req-{uuid4().hex[:12]}"
        cleaned_errors = audit.sanitize(_sanitize_validation_errors(exc.errors()))
        path = request.url.path
        tool_name = "send_email" if "/approvals/" in path else "unknown"
        role = "host" if "/approvals/" in path else "unknown"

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

    @app.post("/v1/tools/invoke")
    def invoke_tool_endpoint(payload: ToolInvokeRequest, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        status_code, body = service.invoke_tool(payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/sessions/{session_id}")
    def get_session_endpoint(session_id: str, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        status_code, body = service.get_session(session_id)
        return JSONResponse(status_code=status_code, content=body)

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
        status_code, body = service.get_approval(approval_id)
        return JSONResponse(status_code=status_code, content=body)

    return app
