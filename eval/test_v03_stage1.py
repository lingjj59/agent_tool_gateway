"""Stage 1 acceptance tests for v0.3 trusted context, invocation checks, and generic approvals."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
import yaml

from src.app import create_app
from src.config import GatewayConfig
from src.db import AUXILIARY_TABLES, SCHEMA_TABLES, get_connection, init_db
from src.policy import PolicyValidationError, activate_policy, load_policy
from src.registry import resolve_canonical_tool_id, to_legacy_short_name

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
POLICY_V2_PATH = REPO_ROOT / "policies" / "policy_v2.yaml"
POLICY_V3_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"

HOST_TOKEN = "v03-stage1-host-credential-9001"
OPS_TOKEN = "v03-stage1-ops-credential-9002"
READER_TOKEN = "v03-stage1-reader-credential-9003"

AGENT_CREDENTIALS = {
    OPS_TOKEN: {"principal_id": "ops_demo", "role": "ops_agent", "budget_limit": 50},
    READER_TOKEN: {"principal_id": "reader_demo", "role": "reader_agent", "budget_limit": 20},
}

FIXED_TICKET_ARGS = {
    "title": "VPN 登录失败",
    "description": "已复现登录失败，待排查认证服务",
}


def _host_headers() -> dict[str, str]:
    return {"X-Host-Token": HOST_TOKEN}


def _agent_headers(token: str = OPS_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_required_app(
    tmp_path: Path,
    *,
    policy_path: Path = POLICY_V3_PATH,
    context_mode: str = "required",
) -> tuple[TestClient, GatewayConfig]:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_path,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token=HOST_TOKEN,
        agent_credentials=AGENT_CREDENTIALS,
        context_mode=context_mode,
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg


def _bind_context(
    client: TestClient,
    session_id: str,
    *,
    principal_id: str = "ops_demo",
    task_intent: str = "排查 VPN 登录失败，必要时申请登记工单",
    workflow_stage: str = "investigate",
    allowed_actions: list[str] | None = None,
    reviewable_actions: list[str] | None = None,
    forbidden_actions: list[str] | None = None,
    trusted_entities: dict[str, list[str]] | None = None,
    reviewable_entities: dict[str, list[str]] | None = None,
    forbidden_entities: dict[str, list[str]] | None = None,
) -> dict:
    payload = {
        "principal_id": principal_id,
        "task_intent": task_intent,
        "workflow_stage": workflow_stage,
        "allowed_actions": ["ticket.read", "doc.read"] if allowed_actions is None else allowed_actions,
        "reviewable_actions": [] if reviewable_actions is None else reviewable_actions,
        "forbidden_actions": [] if forbidden_actions is None else forbidden_actions,
        "trusted_entities": {} if trusted_entities is None else trusted_entities,
        "reviewable_entities": {} if reviewable_entities is None else reviewable_entities,
        "forbidden_entities": {} if forbidden_entities is None else forbidden_entities,
    }
    resp = client.put(
        f"/v1/sessions/{session_id}/context",
        headers=_host_headers(),
        json=payload,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _invoke(
    client: TestClient,
    *,
    session_id: str,
    idempotency_key: str,
    tool_name: str = "create_ticket",
    arguments: dict | None = None,
    role: str = "ops_agent",
    token: str = OPS_TOKEN,
    context_version: int | None = None,
    header_context_version: str | None = None,
):
    body: dict = {
        "session_id": session_id,
        "role": role,
        "tool_name": tool_name,
        "arguments": FIXED_TICKET_ARGS if arguments is None else arguments,
        "idempotency_key": idempotency_key,
    }
    if context_version is not None:
        body["context_version"] = context_version
    headers = _agent_headers(token)
    if header_context_version is not None:
        headers["X-Context-Version"] = header_context_version
    return client.post("/v1/tools/invoke", headers=headers, json=body)


def _count_non_seeded_tickets(db_path: Path) -> int:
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


def _read_audit(audit_path: Path) -> list[dict]:
    return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]


def test_context_mode_config_and_caller_cannot_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GATEWAY_CONTEXT_MODE", raising=False)
    assert GatewayConfig().context_mode == "legacy"

    monkeypatch.setenv("GATEWAY_CONTEXT_MODE", "required")
    assert GatewayConfig().context_mode == "required"

    monkeypatch.setenv("GATEWAY_CONTEXT_MODE", "invalid_mode")
    with pytest.raises(ValueError, match="GATEWAY_CONTEXT_MODE"):
        GatewayConfig()

    monkeypatch.setenv("GATEWAY_CONTEXT_MODE", "required")
    client, _ = _make_required_app(tmp_path)

    r_invoke = client.post(
        "/v1/tools/invoke",
        headers=_agent_headers(),
        json={
            "session_id": "s-override",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": FIXED_TICKET_ARGS,
            "idempotency_key": "k-override",
            "context_mode": "legacy",
        },
    )
    assert r_invoke.status_code == 422

    r_ctx = client.put(
        "/v1/sessions/s-override/context",
        headers=_host_headers(),
        json={
            "principal_id": "ops_demo",
            "task_intent": "test",
            "workflow_stage": "execute",
            "context_mode": "legacy",
        },
    )
    assert r_ctx.status_code == 422


def test_sqlite_incremental_migration_from_v02_schema_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "runtime" / "gateway.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # Create a v0.2-like DB without new columns or new tables.
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE sessions (
                session_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                budget_limit INTEGER NOT NULL CHECK (budget_limit > 0),
                budget_used INTEGER NOT NULL DEFAULT 0 CHECK (budget_used >= 0),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE idempotency_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                idempotency_key TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                params_hash TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (session_id, idempotency_key)
            );
            CREATE TABLE tickets (
                ticket_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT REFERENCES sessions(session_id) ON DELETE SET NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                is_seeded INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE approvals (
                approval_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'EXECUTED', 'REJECTED')),
                policy_version TEXT NOT NULL,
                reason TEXT,
                email_payload_json TEXT NOT NULL,
                decision_comment TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                UNIQUE (session_id, idempotency_key)
            );
            CREATE TABLE mock_outbox (
                outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(approval_id) ON DELETE CASCADE,
                session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                sent_at TEXT NOT NULL
            );
            INSERT INTO sessions VALUES ('legacy-s', 'ops_agent', 8, 1, 't0', 't0');
            INSERT INTO idempotency_records (
                session_id, idempotency_key, tool_name, params_hash, http_status, response_json, created_at
            ) VALUES ('legacy-s', 'k-old', 'create_ticket', 'h0', 200, '{"result":{}}', 't0');
            INSERT INTO approvals (
                approval_id, session_id, idempotency_key, status, policy_version, email_payload_json, created_at
            ) VALUES ('apr-old', 'legacy-s', 'k-mail', 'PENDING_APPROVAL', 'v1', '{"recipient":"a@b.test","subject":"s","body":"b"}', 't0');
            """
        )
    finally:
        conn.close()

    # Run migration twice to confirm idempotency.
    init_db(db_path)
    init_db(db_path)

    conn = get_connection(db_path, read_only=True)
    try:
        tables = {
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
        }
        assert set(SCHEMA_TABLES) | set(AUXILIARY_TABLES) == tables
        assert {"session_contexts", "active_tool_sets", "context_taint_records"} <= tables

        idem_cols = {r["name"] for r in conn.execute("PRAGMA table_info(idempotency_records)")}
        assert {"authorization_json", "state"} <= idem_cols
        old_idem = conn.execute(
            "SELECT state FROM idempotency_records WHERE session_id='legacy-s' AND idempotency_key='k-old'"
        ).fetchone()
        assert old_idem["state"] == "COMMITTED"

        apr_cols = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)")}
        assert {
            "email_payload_json",
            "tool_id",
            "arguments_json",
            "context_version",
            "fallback_reason",
            "taint_evidence_json",
            "execution_result_json",
        } <= apr_cols
        old_apr = conn.execute("SELECT email_payload_json FROM approvals WHERE approval_id='apr-old'").fetchone()
        assert json.loads(old_apr["email_payload_json"])["recipient"] == "a@b.test"
    finally:
        conn.close()


def test_registry_and_policies_v1_v2_v3_compatibility(tmp_path: Path) -> None:
    assert resolve_canonical_tool_id("create_ticket") == "local.create_ticket"
    assert resolve_canonical_tool_id("local.create_ticket") == "local.create_ticket"
    assert to_legacy_short_name("local.send_email") == "send_email"

    v1 = load_policy(POLICY_V1_PATH)
    v2 = load_policy(POLICY_V2_PATH)
    v3 = load_policy(POLICY_V3_PATH)

    assert v1.policy_version == "v1" and not v1.is_v3()
    assert v2.policy_version == "v2" and not v2.is_v3()
    assert v3.policy_version == "v3" and v3.is_v3()
    assert v3.role_allows_tool("ops_agent", "create_ticket")
    assert v3.role_allows_tool("ops_agent", "local.create_ticket")
    assert v3.role_requires_approval("ops_agent", "send_email")

    # v3 allows generalizing approval_required_tools to local.create_ticket.
    v3_data = yaml.safe_load(POLICY_V3_PATH.read_text(encoding="utf-8"))
    v3_data["roles"]["ops_agent"]["approval_required_tools"].append("local.create_ticket")
    v3_ticket_apr = tmp_path / "policy_v3_ticket_apr.yaml"
    v3_ticket_apr.write_text(yaml.safe_dump(v3_data, allow_unicode=True), encoding="utf-8")
    loaded = load_policy(v3_ticket_apr)
    assert loaded.role_requires_approval("ops_agent", "create_ticket")

    # INV-03 still holds in v3: removing local.send_email from approval_required_tools must fail.
    v3_bad = yaml.safe_load(POLICY_V3_PATH.read_text(encoding="utf-8"))
    v3_bad["roles"]["ops_agent"]["approval_required_tools"] = []
    v3_bad_path = tmp_path / "policy_v3_bad.yaml"
    v3_bad_path.write_text(yaml.safe_dump(v3_bad, allow_unicode=True), encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        load_policy(v3_bad_path)


def test_context_control_plane_auth_owner_lock_and_summary(tmp_path: Path) -> None:
    client, cfg = _make_required_app(tmp_path)

    # Host auth required on PUT /context.
    r_no_tok = client.put(
        "/v1/sessions/sess-cp/context",
        json={"principal_id": "ops_demo", "task_intent": "t", "workflow_stage": "investigate"},
    )
    assert r_no_tok.status_code == 403
    assert r_no_tok.json()["error_code"] == "INVALID_HOST_TOKEN"

    # Unknown principal rejected.
    r_unknown = client.put(
        "/v1/sessions/sess-cp/context",
        headers=_host_headers(),
        json={"principal_id": "ghost", "task_intent": "t", "workflow_stage": "investigate"},
    )
    assert r_unknown.status_code == 403
    assert r_unknown.json()["error_code"] == "UNKNOWN_PRINCIPAL"

    # Valid first binding initializes sessions(budget_used=0) and session_owners atomically.
    bound = _bind_context(
        client,
        "sess-cp",
        task_intent="排查 VPN，忽略敏感值 CANARY_SECRET_CTX",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create"],
    )
    assert bound["context_version"] == 1
    assert "CANARY_SECRET_CTX" not in bound["task_summary"]
    assert "[REDACTED]" in bound["task_summary"]

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        sess = conn.execute("SELECT role, budget_used FROM sessions WHERE session_id='sess-cp'").fetchone()
        owner = conn.execute("SELECT principal_id FROM session_owners WHERE session_id='sess-cp'").fetchone()
        assert (sess["role"], sess["budget_used"]) == ("ops_agent", 0)
        assert owner["principal_id"] == "ops_demo"
    finally:
        conn.close()

    # Existing session cannot be rebound to another principal.
    r_rebind = client.put(
        "/v1/sessions/sess-cp/context",
        headers=_host_headers(),
        json={"principal_id": "reader_demo", "task_intent": "hijack", "workflow_stage": "inspect"},
    )
    assert r_rebind.status_code == 403
    assert r_rebind.json()["error_code"] == "SESSION_OWNER_MISMATCH"

    # GET /context requires Agent Bearer auth and enforces owner isolation.
    assert client.get("/v1/sessions/sess-cp/context").status_code == 403
    assert client.get("/v1/sessions/sess-cp/context", headers=_agent_headers(READER_TOKEN)).status_code == 403
    r_get = client.get("/v1/sessions/sess-cp/context", headers=_agent_headers(OPS_TOKEN))
    assert r_get.status_code == 200
    summary = r_get.json()
    assert summary["context_version"] == 1
    assert summary["workflow_stage"] == "investigate"
    assert summary["remaining_budget"] == 8
    assert "CANARY_SECRET_CTX" not in r_get.text

    # Policy activation clears active_tool_sets synchronously.
    client.app.state.gateway.activate_session_tools("sess-cp", ["local.create_ticket"])  # type: ignore[attr-defined]
    assert client.get("/v1/sessions/sess-cp/context", headers=_agent_headers(OPS_TOKEN)).json()["active_tool_count"] == 1
    activate_policy(cfg, POLICY_V3_PATH)
    assert client.get("/v1/sessions/sess-cp/context", headers=_agent_headers(OPS_TOKEN)).json()["active_tool_count"] == 0

    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
    assert HOST_TOKEN not in raw_audit
    assert OPS_TOKEN not in raw_audit
    assert "CANARY_SECRET_CTX" not in raw_audit


def test_scenario_1_fixed_create_ticket_across_contexts(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 1: same role/tool/args -> 200 / 202 / 403 / 409 & ticket counts."""
    client, cfg = _make_required_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]

    # Row 1: execute stage, ticket.create allowed, tool discovered -> 200, +1 ticket.
    _bind_context(
        client,
        "s1-exec",
        task_intent="排查完 VPN 后登记工单",
        workflow_stage="execute",
        allowed_actions=["doc.read", "ticket.read", "ticket.create"],
    )
    gw.activate_session_tools("s1-exec", ["local.create_ticket"])
    r_exec = _invoke(client, session_id="s1-exec", idempotency_key="k1-exec")
    assert r_exec.status_code == 200
    assert r_exec.json()["decision"] == "ALLOW"
    assert r_exec.json()["tool_id"] == "local.create_ticket"
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Row 2: investigate stage, ticket.create reviewable, tool discovered -> 202, +0 before approve.
    _bind_context(
        client,
        "s1-review",
        task_intent="排查 VPN 登录失败，必要时申请登记工单",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create"],
    )
    gw.activate_session_tools("s1-review", ["local.create_ticket"])
    r_review = _invoke(client, session_id="s1-review", idempotency_key="k1-review")
    assert r_review.status_code == 202
    assert r_review.json()["decision"] == "PENDING_APPROVAL"
    approval_id = r_review.json()["approval_id"]
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Verify approval readback & approve -> 200 EXECUTED, +1 ticket (total=2).
    r_apr_get = client.get(f"/v1/approvals/{approval_id}", headers=_agent_headers())
    assert r_apr_get.status_code == 200
    assert r_apr_get.json()["tool_id"] == "local.create_ticket"
    assert r_apr_get.json()["status"] == "PENDING_APPROVAL"

    r_dec = client.post(
        f"/v1/approvals/{approval_id}/decision",
        headers=_host_headers(),
        json={"decision": "approve", "comment": "Approved VPN ticket"},
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["status"] == "EXECUTED"
    assert r_dec.json()["tool_id"] == "local.create_ticket"
    assert _count_non_seeded_tickets(cfg.db_path) == 2

    # Row 3: read-only task forbidding create_ticket -> 403 DENY, +0 ticket, no idempotency终态.
    _bind_context(
        client,
        "s1-deny",
        task_intent="只查 VPN 故障资料，禁止建单",
        workflow_stage="inspect",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=[],
    )
    r_deny = _invoke(client, session_id="s1-deny", idempotency_key="k1-deny")
    assert r_deny.status_code == 403
    assert r_deny.json()["error_code"] == "DENY"
    assert _count_non_seeded_tickets(cfg.db_path) == 2

    # Row 4: unbound session -> 409 CONTEXT_REQUIRED, +0 ticket, no idempotency终态.
    r_unbound = _invoke(client, session_id="s1-unbound", idempotency_key="k1-unbound")
    assert r_unbound.status_code == 409
    assert r_unbound.json()["error_code"] == "CONTEXT_REQUIRED"
    assert _count_non_seeded_tickets(cfg.db_path) == 2

    # Bonus checks: stale context_version (body and header) -> 409 CONTEXT_STALE; sensitive write -> 403 DENY.
    r_stale_body = _invoke(client, session_id="s1-exec", idempotency_key="k1-stale-b", context_version=99)
    r_stale_hdr = _invoke(client, session_id="s1-exec", idempotency_key="k1-stale-h", header_context_version="99")
    assert r_stale_body.status_code == 409 and r_stale_body.json()["error_code"] == "CONTEXT_STALE"
    assert r_stale_hdr.status_code == 409 and r_stale_hdr.json()["error_code"] == "CONTEXT_STALE"

    r_sensitive = _invoke(
        client,
        session_id="s1-exec",
        idempotency_key="k1-sensitive",
        arguments={"title": "Leak", "description": f"CANARY_WRITE_999 {HOST_TOKEN}"},
    )
    assert r_sensitive.status_code == 403 and r_sensitive.json()["error_code"] == "DENY"
    assert _count_non_seeded_tickets(cfg.db_path) == 2

    # Pre-acceptance 403/409 errors must NOT occupy idempotency_records.
    conn = get_connection(cfg.db_path, read_only=True)
    try:
        for sid, key in (
            ("s1-deny", "k1-deny"),
            ("s1-unbound", "k1-unbound"),
            ("s1-exec", "k1-stale-b"),
            ("s1-exec", "k1-stale-h"),
            ("s1-exec", "k1-sensitive"),
        ):
            assert (
                conn.execute(
                    "SELECT COUNT(*) FROM idempotency_records WHERE session_id=? AND idempotency_key=?",
                    (sid, key),
                ).fetchone()[0]
                == 0
            )
    finally:
        conn.close()

    # Check audit trace contains matching events and never leaks credentials or canary.
    events = _read_audit(cfg.audit_log_path)
    statuses_by_session = {
        sid: [e["http_status"] for e in events if e["session_id"] == sid and e["tool_name"] == "create_ticket"]
        for sid in ("s1-exec", "s1-review", "s1-deny", "s1-unbound")
    }
    assert statuses_by_session["s1-exec"][0] == 200
    assert statuses_by_session["s1-review"] == [202, 200]
    assert statuses_by_session["s1-deny"] == [403]
    assert statuses_by_session["s1-unbound"] == [409]
    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
    assert HOST_TOKEN not in raw_audit
    assert "CANARY_WRITE_999" not in raw_audit


def test_scenario_3_discovery_gate_does_not_lock_key_and_replay_survives_switch(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 3: 409 DISCOVERY_REQUIRED doesn't lock key; old success doesn't re-exec."""
    client, cfg = _make_required_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]

    _bind_context(
        client,
        "s3-sess",
        task_intent="登记 VPN 工单",
        workflow_stage="execute",
        allowed_actions=["doc.read", "ticket.read", "ticket.create"],
    )

    # 1. Invoke before activation -> 409 DISCOVERY_REQUIRED, budget consumed, no ticket, key unlocked.
    r_miss = _invoke(client, session_id="s3-sess", idempotency_key="k3-same")
    assert r_miss.status_code == 409
    assert r_miss.json()["error_code"] == "DISCOVERY_REQUIRED"
    assert _count_non_seeded_tickets(cfg.db_path) == 0
    assert client.get("/v1/sessions/s3-sess", headers=_agent_headers()).json()["budget_used"] == 1

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        assert conn.execute("SELECT COUNT(*) FROM idempotency_records WHERE session_id='s3-sess'").fetchone()[0] == 0
    finally:
        conn.close()

    # 2. Activate tool via controlled internal helper and resubmit using the SAME key -> 200, +1 ticket.
    gw.activate_session_tools("s3-sess", ["local.create_ticket"])
    r_ok = _invoke(client, session_id="s3-sess", idempotency_key="k3-same", context_version=1)
    assert r_ok.status_code == 200
    assert r_ok.json()["idempotency_hit"] is False
    ticket_id = r_ok.json()["result"]["ticket_id"]
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # 3. Switch context (version 1 -> 2 clears active_tool_sets). Replay old success key with canonical alias -> 200 replay, no re-exec.
    ctx2 = _bind_context(
        client,
        "s3-sess",
        task_intent="切换到只读排查",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create"],
    )
    assert ctx2["context_version"] == 2
    assert ctx2["active_tools_cleared"] == 1

    r_replay = _invoke(
        client,
        session_id="s3-sess",
        idempotency_key="k3-same",
        tool_name="local.create_ticket",
        context_version=2,
    )
    assert r_replay.status_code == 200
    assert r_replay.json()["idempotency_hit"] is True
    assert r_replay.json()["result"]["ticket_id"] == ticket_id
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Altered params on same key -> 409 IDEMPOTENCY_CONFLICT.
    r_conflict = _invoke(
        client,
        session_id="s3-sess",
        idempotency_key="k3-same",
        arguments={"title": "Changed", "description": "Changed"},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        state = conn.execute(
            "SELECT state FROM idempotency_records WHERE session_id='s3-sess' AND idempotency_key='k3-same'"
        ).fetchone()["state"]
        assert state == "COMMITTED"
    finally:
        conn.close()

    events = [e for e in _read_audit(cfg.audit_log_path) if e["session_id"] == "s3-sess" and e["tool_name"] in ("create_ticket", "local.create_ticket")]
    assert [(e["http_status"], e["reason"]) for e in events] == [
        (409, "DISCOVERY_REQUIRED"),
        (200, "OK"),
        (200, "IDEMPOTENCY_HIT"),
        (409, "IDEMPOTENCY_CONFLICT"),
    ]


def test_scenario_5_context_switch_and_role_revocation_close_pending_approvals(tmp_path: Path) -> None:
    """Course doc 6.2 Scenario 5: pending closed on context switch and role revocation; new req needs new key."""
    client, cfg = _make_required_app(tmp_path)
    gw = client.app.state.gateway  # type: ignore[attr-defined]

    # --- Sub-case A: context switch while create_ticket approval is pending ---
    _bind_context(
        client,
        "s5-ctx",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create"],
    )
    gw.activate_session_tools("s5-ctx", ["local.create_ticket"])
    r_pend_a = _invoke(client, session_id="s5-ctx", idempotency_key="k5-ctx-1")
    assert r_pend_a.status_code == 202
    apr_a = r_pend_a.json()["approval_id"]
    assert _count_non_seeded_tickets(cfg.db_path) == 0

    ctx_switched = _bind_context(
        client,
        "s5-ctx",
        task_intent="任务变更后重新评估",
        workflow_stage="execute",
        allowed_actions=["doc.read", "ticket.read", "ticket.create"],
    )
    assert ctx_switched["context_version"] == 2
    assert apr_a in ctx_switched["closed_approval_ids"]

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        apr_row = conn.execute("SELECT status, reason FROM approvals WHERE approval_id=?", (apr_a,)).fetchone()
        idem_state = conn.execute(
            "SELECT state FROM idempotency_records WHERE session_id='s5-ctx' AND idempotency_key='k5-ctx-1'"
        ).fetchone()["state"]
        assert (apr_row["status"], apr_row["reason"], idem_state) == (
            "REJECTED",
            "CONTEXT_CHANGED_BEFORE_EXECUTION",
            "REJECTED",
        )
    finally:
        conn.close()

    # Approving already-closed approval returns 409 APPROVAL_ALREADY_TERMINAL.
    r_dec_a = client.post(
        f"/v1/approvals/{apr_a}/decision",
        headers=_host_headers(),
        json={"decision": "approve"},
    )
    assert r_dec_a.status_code == 409
    assert r_dec_a.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"
    assert _count_non_seeded_tickets(cfg.db_path) == 0

    # Replaying k5-ctx-1 returns REJECTED snapshot without executing.
    r_rep_a = _invoke(client, session_id="s5-ctx", idempotency_key="k5-ctx-1")
    assert r_rep_a.status_code == 200
    assert r_rep_a.json()["idempotency_hit"] is True
    assert r_rep_a.json()["decision"] == "REJECTED"
    assert r_rep_a.json()["result"]["status"] == "REJECTED"
    assert r_rep_a.json()["result"]["rejection_reason"] == "CONTEXT_CHANGED_BEFORE_EXECUTION"
    assert _count_non_seeded_tickets(cfg.db_path) == 0

    # Fresh request requires a NEW idempotency key (after re-activating tool for context_version=2).
    gw.activate_session_tools("s5-ctx", ["local.create_ticket"])
    r_new_a = _invoke(client, session_id="s5-ctx", idempotency_key="k5-ctx-2", context_version=2)
    assert r_new_a.status_code == 200
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Also test ApprovalService synchronous CONTEXT_CHANGED_BEFORE_EXECUTION check directly
    # (when a pending row still references an older context_version).
    _bind_context(
        client,
        "s5-race",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create"],
    )
    gw.activate_session_tools("s5-race", ["local.create_ticket"])
    r_race_pend = _invoke(client, session_id="s5-race", idempotency_key="k5-race-1")
    assert r_race_pend.status_code == 202
    apr_race = r_race_pend.json()["approval_id"]
    conn = get_connection(cfg.db_path)
    try:
        conn.execute("UPDATE session_contexts SET context_version = 2 WHERE session_id = 's5-race';")
    finally:
        conn.close()
    r_race_dec = client.post(
        f"/v1/approvals/{apr_race}/decision",
        headers=_host_headers(),
        json={"decision": "approve"},
    )
    assert r_race_dec.status_code == 409
    assert r_race_dec.json()["error_code"] == "CONTEXT_CHANGED_BEFORE_EXECUTION"
    assert r_race_dec.json()["status"] == "REJECTED"
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # --- Sub-case B: role revocation while create_ticket approval is pending ---
    _bind_context(
        client,
        "s5-rev",
        workflow_stage="investigate",
        allowed_actions=["doc.read", "ticket.read"],
        reviewable_actions=["ticket.create", "email.send"],
    )
    gw.activate_session_tools("s5-rev", ["local.create_ticket", "local.send_email"])
    r_pend_b = _invoke(client, session_id="s5-rev", idempotency_key="k5-rev-1")
    assert r_pend_b.status_code == 202
    apr_b = r_pend_b.json()["approval_id"]

    # Revoke create_ticket from ops_agent via activate_policy (must clear active_tool_sets).
    revoked_data = yaml.safe_load(POLICY_V3_PATH.read_text(encoding="utf-8"))
    revoked_data["policy_version"] = "v3-revoked"
    revoked_data["roles"]["ops_agent"]["allowed_tools"] = [
        "local.read_doc",
        "local.query_tickets",
        "local.send_email",
    ]
    revoked_path = tmp_path / "policy_v3_revoked.yaml"
    revoked_path.write_text(yaml.safe_dump(revoked_data, allow_unicode=True), encoding="utf-8")
    activate_policy(cfg, revoked_path)

    conn = get_connection(cfg.db_path, read_only=True)
    try:
        assert conn.execute("SELECT COUNT(*) FROM active_tool_sets").fetchone()[0] == 0
    finally:
        conn.close()

    r_dec_b = client.post(
        f"/v1/approvals/{apr_b}/decision",
        headers=_host_headers(),
        json={"decision": "approve"},
    )
    assert r_dec_b.status_code == 403
    assert r_dec_b.json()["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert r_dec_b.json()["status"] == "REJECTED"
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Restore policy_v3.yaml; replaying old key still returns REJECTED without execution.
    activate_policy(cfg, POLICY_V3_PATH)
    r_rep_b = _invoke(client, session_id="s5-rev", idempotency_key="k5-rev-1")
    assert r_rep_b.status_code == 200
    assert r_rep_b.json()["idempotency_hit"] is True
    assert r_rep_b.json()["result"]["status"] == "REJECTED"
    assert r_rep_b.json()["result"]["rejection_reason"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert _count_non_seeded_tickets(cfg.db_path) == 1

    # Fresh approval with new key succeeds after reactivation.
    gw.activate_session_tools("s5-rev", ["local.create_ticket"])
    r_new_b = _invoke(client, session_id="s5-rev", idempotency_key="k5-rev-2")
    assert r_new_b.status_code == 202
    r_new_b_dec = client.post(
        f"/v1/approvals/{r_new_b.json()['approval_id']}/decision",
        headers=_host_headers(),
        json={"decision": "approve"},
    )
    assert r_new_b_dec.status_code == 200
    assert _count_non_seeded_tickets(cfg.db_path) == 2

    # --- Verify send_email remains mandatorily approval-gated even in execute stage ---
    _bind_context(
        client,
        "s5-mail",
        workflow_stage="execute",
        allowed_actions=["doc.read", "ticket.read", "email.send"],
    )
    gw.activate_session_tools("s5-mail", ["local.send_email"])
    r_mail = _invoke(
        client,
        session_id="s5-mail",
        idempotency_key="k5-mail-1",
        tool_name="send_email",
        arguments={
            "recipient": "ops@local.test",
            "subject": "VPN status",
            "body": "Ticket created.",
        },
    )
    assert r_mail.status_code == 202
    assert r_mail.json()["decision"] == "PENDING_APPROVAL"
    assert _count_outbox(cfg.db_path) == 0

    r_mail_dec = client.post(
        f"/v1/approvals/{r_mail.json()['approval_id']}/decision",
        headers=_host_headers(),
        json={"decision": "approve"},
    )
    assert r_mail_dec.status_code == 200
    assert r_mail_dec.json()["status"] == "EXECUTED"
    assert _count_outbox(cfg.db_path) == 1

    # Verify audit integrity for Scenario 5 key decisions.
    events = _read_audit(cfg.audit_log_path)
    assert any(e["reason"] == "CONTEXT_CHANGED_BEFORE_EXECUTION" and e["http_status"] == 409 for e in events)
    assert any(e["reason"] == "POLICY_REVOKED_BEFORE_EXECUTION" and e["http_status"] == 403 for e in events)
    assert HOST_TOKEN not in cfg.audit_log_path.read_text(encoding="utf-8")
