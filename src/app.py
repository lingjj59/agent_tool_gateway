"""FastAPI application factory and HTTP routes for agent-tool-gateway."""

from __future__ import annotations

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from src.approvals import ApprovalDecisionRequest
from src.config import GatewayConfig
from src.gateway import GatewayService, ToolInvokeRequest


def create_app(
    config: GatewayConfig | None = None,
    *,
    seed_default_tickets: bool = False,
) -> FastAPI:
    """Build a FastAPI gateway instance bound to the given configuration."""
    app = FastAPI(title="agent-tool-gateway", version="0.1.0")
    gateway = GatewayService(config=config, seed_default_tickets=seed_default_tickets)
    app.state.gateway = gateway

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
    def decide_approval_endpoint(
        approval_id: str,
        payload: ApprovalDecisionRequest,
        request: Request,
        x_host_token: str | None = Header(default=None, alias="X-Host-Token"),
    ) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        status_code, body = service.decide_approval(
            approval_id,
            payload,
            host_token=x_host_token,
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/approvals/{approval_id}")
    def get_approval_endpoint(approval_id: str, request: Request) -> JSONResponse:
        service: GatewayService = request.app.state.gateway
        status_code, body = service.get_approval(approval_id)
        return JSONResponse(status_code=status_code, content=body)

    return app
