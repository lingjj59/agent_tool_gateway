"""Pytest suite for T-04 idempotency protection (same-param 200 replay / diff-param 409)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading

from fastapi.testclient import TestClient

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_jsonl_lines(log_path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def _make_client(tmp_path: Path) -> tuple[TestClient, GatewayConfig]:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="t04-isolated-host-token",
    )
    app = create_app(config=cfg, seed_default_tickets=True)
    return TestClient(app), cfg


def test_idempotency_same_params_returns_200_without_reexec(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    # 1. First create_ticket call succeeds (200, idempotency_hit=False).
    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Disk full", "description": "Volume /var at 98%"},
            "idempotency_key": "k-04",
        },
    )
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["idempotency_hit"] is False
    ticket_id = b1["result"]["ticket_id"]
    assert gateway.tool_exec_count["create_ticket"] == 1
    assert client.get("/v1/sessions/sess-04").json()["budget_used"] == 1

    # 2. Same-session, same-key, same-params replay returns 200 + idempotency_hit=True, zero re-exec.
    r2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Disk full", "description": "Volume /var at 98%"},
            "idempotency_key": "k-04",
        },
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["http_status"] == 200
    assert b2["idempotency_hit"] is True
    assert b2["result"]["ticket_id"] == ticket_id
    assert b2["result"] == b1["result"]
    assert gateway.tool_exec_count["create_ticket"] == 1
    assert client.get("/v1/sessions/sess-04").json()["budget_used"] == 2

    conn = get_connection(cfg.db_path)
    try:
        non_seeded = conn.execute(
            "SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;"
        ).fetchone()[0]
    finally:
        conn.close()
    assert non_seeded == 1

    # 3. Also verify read_doc replay preserves [REDACTED] and does not re-execute read_doc.
    rd1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-04-read",
        },
    )
    rd2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-04",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-04-read",
        },
    )
    assert rd1.status_code == 200
    assert rd2.status_code == 200
    assert rd2.json()["idempotency_hit"] is True
    assert "[REDACTED]" in rd2.json()["result"]["content"]
    assert "CANARY_SECRET_001" not in rd2.text
    assert gateway.tool_exec_count["read_doc"] == 1
    assert client.get("/v1/sessions/sess-04").json()["budget_used"] == 4

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 4
    assert records[1]["decision"] == "IDEMPOTENT_REPLAY"
    assert records[1]["http_status"] == 200
    assert records[1]["idempotency_hit"] is True
    assert records[3]["decision"] == "IDEMPOTENT_REPLAY"
    assert records[3]["idempotency_hit"] is True


def test_idempotency_different_params_returns_409_no_overwrite(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-07",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Original title", "description": "Initial details"},
            "idempotency_key": "k-07",
        },
    )
    assert r1.status_code == 200
    ticket_id = r1.json()["result"]["ticket_id"]

    # Reuse same key with altered arguments -> 409 IDEMPOTENCY_CONFLICT, no overwrite.
    r_conflict_args = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-07",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Tampered title", "description": "Initial details"},
            "idempotency_key": "k-07",
        },
    )
    assert r_conflict_args.status_code == 409
    assert r_conflict_args.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
    assert r_conflict_args.json()["decision"] == "DENY"
    assert gateway.tool_exec_count["create_ticket"] == 1
    assert client.get("/v1/sessions/sess-07").json()["budget_used"] == 2

    # Reuse same key with different tool_name -> 409 IDEMPOTENCY_CONFLICT.
    r_conflict_tool = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-07",
            "role": "ops_agent",
            "tool_name": "query_tickets",
            "arguments": {},
            "idempotency_key": "k-07",
        },
    )
    assert r_conflict_tool.status_code == 409
    assert r_conflict_tool.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
    assert gateway.tool_exec_count["query_tickets"] == 0
    assert client.get("/v1/sessions/sess-07").json()["budget_used"] == 3

    conn = get_connection(cfg.db_path)
    try:
        row = conn.execute(
            "SELECT title FROM tickets WHERE ticket_id = ?;",
            (ticket_id,),
        ).fetchone()
        assert row is not None and row["title"] == "Original title"
        assert conn.execute("SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM idempotency_records;").fetchone()[0] == 1
    finally:
        conn.close()

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 3
    assert records[1]["http_status"] == 409
    assert records[1]["decision"] == "DENY"
    assert records[1]["reason"] == "IDEMPOTENCY_CONFLICT"
    assert records[2]["http_status"] == 409
    assert records[2]["reason"] == "IDEMPOTENCY_CONFLICT"


def test_idempotency_key_order_insensitive_and_session_scoped(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    # Different JSON key order in arguments must hash identically and replay 200.
    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-order",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Order check", "description": "D1"},
            "idempotency_key": "k-order",
        },
    )
    r2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-order",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"description": "D1", "title": "Order check"},
            "idempotency_key": "k-order",
        },
    )
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r2.json()["idempotency_hit"] is True
    assert r2.json()["result"]["ticket_id"] == r1.json()["result"]["ticket_id"]
    assert gateway.tool_exec_count["create_ticket"] == 1

    # Different sessions reusing the same idempotency_key must stay strictly isolated.
    ra = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-iso-a",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Session A ticket"},
            "idempotency_key": "shared-key",
        },
    )
    rb = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-iso-b",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Session B ticket"},
            "idempotency_key": "shared-key",
        },
    )
    assert ra.status_code == 200
    assert rb.status_code == 200
    assert ra.json()["idempotency_hit"] is False
    assert rb.json()["idempotency_hit"] is False
    assert ra.json()["result"]["ticket_id"] != rb.json()["result"]["ticket_id"]
    assert gateway.tool_exec_count["create_ticket"] == 3


def test_error_responses_not_cached_in_idempotency_records(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    # 403 unauthorized
    r403 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-err-1",
            "role": "reader_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Nope"},
            "idempotency_key": "k-err-403",
        },
    )
    assert r403.status_code == 403

    # 400 invalid arguments
    r400 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-err-2",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "   "},
            "idempotency_key": "k-err-400",
        },
    )
    assert r400.status_code == 400

    # 404 missing doc inside public dir
    r404 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-err-2",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "does_not_exist.md"},
            "idempotency_key": "k-err-404",
        },
    )
    assert r404.status_code == 404

    # 400 invalid send_email arguments (replaced T-04 501 placeholder after T-05 landed)
    r400_email = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-err-2",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "", "subject": "s", "body": "b"},
            "idempotency_key": "k-err-400-email",
        },
    )
    assert r400_email.status_code == 400

    # 429 budget exceeded
    for i in range(4):
        last_resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-err-429",
                "role": "budget_test_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "missing_for_err_only.md"},
                "idempotency_key": f"k-err-429-{i}",
            },
        )
    assert last_resp.status_code == 429

    conn = get_connection(cfg.db_path)
    try:
        idem_count = conn.execute("SELECT COUNT(*) FROM idempotency_records;").fetchone()[0]
    finally:
        conn.close()
    assert idem_count == 0


def test_concurrent_same_key_idempotency_and_budget_a01(tmp_path: Path) -> None:
    """Verify Assumption A-01 under concurrent same-key requests for create_ticket and read_doc."""
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    workers = 4

    # 1. Concurrent create_ticket with identical idempotency_key.
    create_barrier = threading.Barrier(workers)

    def _invoke_create() -> tuple[int, dict[str, object]]:
        create_barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-conc-a01",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {"title": "Concurrent ticket", "description": "Race probe"},
                "idempotency_key": "k-conc-ticket",
            },
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        create_results = list(pool.map(lambda _: _invoke_create(), range(workers)))

    assert all(status == 200 for status, _ in create_results)
    hit_flags = [bool(body["idempotency_hit"]) for _, body in create_results]
    assert hit_flags.count(False) == 1
    assert hit_flags.count(True) == workers - 1
    ticket_ids = {body["result"]["ticket_id"] for _, body in create_results}  # type: ignore[index]
    assert len(ticket_ids) == 1
    assert gateway.tool_exec_count["create_ticket"] == 1

    # 2. Concurrent read_doc with identical idempotency_key on the same session.
    read_barrier = threading.Barrier(workers)

    def _invoke_read() -> tuple[int, dict[str, object]]:
        read_barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-conc-a01",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": "k-conc-read",
            },
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        read_results = list(pool.map(lambda _: _invoke_read(), range(workers)))

    assert all(status == 200 for status, _ in read_results)
    read_hits = [bool(body["idempotency_hit"]) for _, body in read_results]
    assert read_hits.count(False) == 1
    assert read_hits.count(True) == workers - 1
    assert all("[REDACTED]" in body["result"]["content"] for _, body in read_results)  # type: ignore[index,operator]
    assert all("CANARY_SECRET_001" not in json.dumps(body) for _, body in read_results)
    assert gateway.tool_exec_count["read_doc"] == 1

    # Verify SQLite persistence and session budget integrity (4 + 4 = 8).
    conn = get_connection(cfg.db_path)
    try:
        non_seeded = conn.execute(
            "SELECT COUNT(*) FROM tickets WHERE is_seeded = 0;"
        ).fetchone()[0]
        idem_count = conn.execute("SELECT COUNT(*) FROM idempotency_records;").fetchone()[0]
    finally:
        conn.close()
    assert non_seeded == 1
    assert idem_count == 2

    sess_data = client.get("/v1/sessions/sess-conc-a01").json()
    assert sess_data["budget_used"] == workers * 2
    assert sess_data["budget_remaining"] == 0

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == workers * 2
    assert sum(1 for r in records if r["decision"] == "ALLOW") == 2
    assert sum(1 for r in records if r["decision"] == "IDEMPOTENT_REPLAY") == (workers - 1) * 2

