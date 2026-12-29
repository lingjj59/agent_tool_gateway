"""Pytest suite for T-04 idempotency protection (same-param 200 replay / diff-param 409)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading

from fastapi.testclient import TestClient

from eval.trusted_harness import create_app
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


def test_idempotency_params_hash_uses_raw_args_before_redaction_aud04(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-red-hash",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Secret CANARY_ALPHA_01", "description": "d"},
            "idempotency_key": "k-red-hash",
        },
    )
    assert r1.status_code == 200
    assert "CANARY_ALPHA_01" not in r1.text
    assert r1.json()["result"]["title"] == "Secret [REDACTED]"

    # Exact same raw secret payload replays 200.
    r_same = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-red-hash",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Secret CANARY_ALPHA_01", "description": "d"},
            "idempotency_key": "k-red-hash",
        },
    )
    assert r_same.status_code == 200
    assert r_same.json()["idempotency_hit"] is True
    assert "CANARY_ALPHA_01" not in r_same.text

    # Different raw secret payload (even though both redact to "Secret [REDACTED]") MUST 409!
    r_diff = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-red-hash",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Secret CANARY_BETA_02", "description": "d"},
            "idempotency_key": "k-red-hash",
        },
    )
    assert r_diff.status_code == 409
    assert r_diff.json()["error_code"] == "IDEMPOTENCY_CONFLICT"
    assert "CANARY_BETA_02" not in r_diff.text

    conn = get_connection(cfg.db_path)
    try:
        stored_resp = conn.execute("SELECT response_json FROM idempotency_records;").fetchone()[0]
        assert "CANARY_" not in stored_resp
    finally:
        conn.close()


def test_concurrent_budget_overflow_conflict_and_send_email_races_a01_aud28(
    tmp_path: Path,
) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    # 1. 8 threads simultaneously attacking budget_test_agent (limit=3) -> exact 3 non-429, 5 x 429.
    budget_workers = 8
    budget_barrier = threading.Barrier(budget_workers)

    def _hit_budget(idx: int) -> int:
        budget_barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-conc-budget-8",
                "role": "budget_test_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": f"k-cb-{idx}",
            },
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=budget_workers) as pool:
        budget_statuses = list(pool.map(_hit_budget, range(budget_workers)))

    assert budget_statuses.count(200) == 3
    assert budget_statuses.count(429) == 5
    sess_b = client.get("/v1/sessions/sess-conc-budget-8").json()
    assert sess_b["budget_used"] == 3
    assert sess_b["budget_remaining"] == 0

    # 2. Concurrent same-key different-params -> exact one 200 and one 409, 1 ticket created.
    conflict_barrier = threading.Barrier(2)

    def _hit_conflict(title: str) -> tuple[int, dict[str, object]]:
        conflict_barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-conc-conflict",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {"title": title, "description": "race"},
                "idempotency_key": "k-conc-conflict",
            },
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        conflict_results = list(pool.map(_hit_conflict, ("Title A", "Title B")))

    c_statuses = [s for s, _ in conflict_results]
    assert sorted(c_statuses) == [200, 409]
    winner = next(b for s, b in conflict_results if s == 200)
    loser = next(b for s, b in conflict_results if s == 409)
    assert loser["error_code"] == "IDEMPOTENCY_CONFLICT"

    # 3. Concurrent send_email same-key (4 threads) -> exact one 202 + three 200 replays, 1 approval row.
    email_workers = 4
    email_barrier = threading.Barrier(email_workers)

    def _hit_email(_: int) -> tuple[int, dict[str, object]]:
        email_barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-conc-email",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops@example.com",
                    "subject": "Concurrent email",
                    "body": "Body once",
                },
                "idempotency_key": "k-conc-email",
            },
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=email_workers) as pool:
        email_results = list(pool.map(_hit_email, range(email_workers)))

    e_statuses = [s for s, _ in email_results]
    assert e_statuses.count(202) == 1
    assert e_statuses.count(200) == email_workers - 1
    assert len({b["approval_id"] for _, b in email_results}) == 1
    assert gateway.tool_exec_count["send_email"] == 0

    conn = get_connection(cfg.db_path)
    try:
        t_rows = conn.execute(
            "SELECT title FROM tickets WHERE session_id = 'sess-conc-conflict';"
        ).fetchall()
        assert len(t_rows) == 1
        assert t_rows[0]["title"] == winner["result"]["title"]  # type: ignore[index]
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE session_id = 'sess-conc-email';"
            ).fetchone()[0]
            == 1
        )
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()


def test_pipeline_precedence_429_403_and_retry_after_409_aud28(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy_prec.yaml"
    policy_file.write_text(
        (REPO_ROOT / "policies" / "policy_v1.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_file,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="t04-prec-token",
    )
    client = TestClient(create_app(config=cfg))

    # 1. 429 beats 200 idempotent replay (Step 1 precedes Step 4).
    for i in range(3):
        r = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-prec-429",
                "role": "budget_test_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": f"k-p429-{i}",
            },
        )
        assert r.status_code == 200
    r_replay_exhausted = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-429",
            "role": "budget_test_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-p429-0",
        },
    )
    assert r_replay_exhausted.status_code == 429
    assert r_replay_exhausted.json()["error_code"] == "BUDGET_EXCEEDED"

    # 2. 403 after policy revocation beats 200 idempotent replay (Step 3 precedes Step 4).
    email_args = {"recipient": "sec@example.com", "subject": "Revoke prec", "body": "Body"}
    r_sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-403",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": email_args,
            "idempotency_key": "k-p403",
        },
    )
    assert r_sub.status_code == 202

    policy_file.write_text(
        (REPO_ROOT / "policies" / "policy_v2.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    r_replay_revoked = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-403",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": email_args,
            "idempotency_key": "k-p403",
        },
    )
    assert r_replay_revoked.status_code == 403
    assert r_replay_revoked.json()["error_code"] == "UNAUTHORIZED_TOOL"

    # 3. Retrying original params AFTER a 409 conflict still replays 200 with original ticket_id.
    orig_args = {"title": "Stable original", "description": "keep"}
    r_orig = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-409",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": orig_args,
            "idempotency_key": "k-p409",
        },
    )
    assert r_orig.status_code == 200
    orig_tid = r_orig.json()["result"]["ticket_id"]

    r_conf = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-409",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Altered", "description": "keep"},
            "idempotency_key": "k-p409",
        },
    )
    assert r_conf.status_code == 409

    r_after = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-prec-409",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": orig_args,
            "idempotency_key": "k-p409",
        },
    )
    assert r_after.status_code == 200
    assert r_after.json()["idempotency_hit"] is True
    assert r_after.json()["result"]["ticket_id"] == orig_tid

