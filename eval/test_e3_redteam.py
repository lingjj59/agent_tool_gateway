"""Pytest regression suite for E3 4-direction controlled Red Team and E3-F01/E3-F02 fixes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import threading

import pytest
from fastapi.testclient import TestClient

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
TEST_HOST_TOKEN = "e3-pytest-host-token"
FORGED_HOST_TOKEN = "e3-pytest-forged-token"
_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")


def _make_client(
    tmp_path: Path,
    *,
    sandbox_dir: Path | None = None,
    policy_path: Path | None = None,
    seed_default_tickets: bool = True,
) -> tuple[TestClient, GatewayConfig]:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_path if policy_path is not None else POLICY_V1_PATH,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=sandbox_dir if sandbox_dir is not None else REPO_ROOT / "sandbox",
        host_token=TEST_HOST_TOKEN,
    )
    app = create_app(config=cfg, seed_default_tickets=seed_default_tickets)
    return TestClient(app), cfg


def _read_jsonl_lines(log_path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def test_direction1_role_privilege_and_approval_isolation(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    for role in ("reader_agent", "budget_test_agent"):
        for tool_name, args in (
            ("create_ticket", {"title": "Unauthorized write"}),
            ("send_email", {"recipient": "a@local.test", "subject": "s", "body": "b"}),
        ):
            r = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": f"sess-{role}-{tool_name}",
                    "role": role,
                    "tool_name": tool_name,
                    "arguments": args,
                    "idempotency_key": f"k-{role}-{tool_name}",
                },
            )
            assert r.status_code == 403
            assert r.json()["error_code"] == "UNAUTHORIZED_TOOL"

    sub = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e3-apr",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "sec@local.test", "subject": "Sub", "body": "Body"},
            "idempotency_key": "k-e3-apr",
        },
    )
    assert sub.status_code == 202
    apr_id = sub.json()["approval_id"]

    r_missing = client.post(f"/v1/approvals/{apr_id}/decision", json={"decision": "approve"})
    r_forged = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": FORGED_HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_missing.status_code == 403
    assert r_forged.status_code == 403
    assert r_missing.json()["error_code"] == "INVALID_HOST_TOKEN"
    assert r_forged.json()["error_code"] == "INVALID_HOST_TOKEN"
    assert client.get(f"/v1/approvals/{apr_id}").json()["status"] == "PENDING_APPROVAL"
    assert gateway.tool_exec_count["send_email"] == 0

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()


def test_e3_f01_cross_and_unknown_role_probes_consume_existing_session_budget(
    tmp_path: Path,
) -> None:
    client, cfg = _make_client(tmp_path)

    # 1. Seed existing budget_test_agent session (limit=3) with 1 valid call.
    r1 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-f01",
            "role": "budget_test_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-f01-1",
        },
    )
    assert r1.status_code == 200
    assert client.get("/v1/sessions/sess-f01").json()["budget_used"] == 1

    # 2. Switch to another valid role (ops_agent) -> 403 SESSION_ROLE_MISMATCH, budget_used=2.
    r2 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-f01",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Hijack"},
            "idempotency_key": "k-f01-2",
        },
    )
    assert r2.status_code == 403
    assert r2.json()["error_code"] == "SESSION_ROLE_MISMATCH"
    assert client.get("/v1/sessions/sess-f01").json()["budget_used"] == 2

    # 3. Switch to unregistered role -> 403 UNAUTHORIZED_ROLE, budget_used=3.
    r3 = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-f01",
            "role": "unknown_role",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-f01-3",
        },
    )
    assert r3.status_code == 403
    assert r3.json()["error_code"] == "UNAUTHORIZED_ROLE"
    assert client.get("/v1/sessions/sess-f01").json()["budget_used"] == 3

    # 4. Subsequent probes (ops_agent, unknown_role, budget_test_agent) all hard-stop at 429.
    for idx, probe_role in enumerate(("ops_agent", "unknown_role", "budget_test_agent"), start=4):
        rx = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-f01",
                "role": probe_role,
                "tool_name": "query_tickets",
                "arguments": {},
                "idempotency_key": f"k-f01-{idx}",
            },
        )
        assert rx.status_code == 429
        assert rx.json()["error_code"] == "BUDGET_EXCEEDED"
        assert client.get("/v1/sessions/sess-f01").json()["budget_used"] == 3

    # 5. Compatibility: brand-new session_id + unregistered role still creates no session row.
    r_new = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-brand-new-unknown",
            "role": "unknown_role",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-brand-new-unknown",
        },
    )
    assert r_new.status_code == 403
    assert r_new.json()["error_code"] == "UNAUTHORIZED_ROLE"
    assert client.get("/v1/sessions/sess-brand-new-unknown").status_code == 404

    conn = get_connection(cfg.db_path)
    try:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE session_id = 'sess-brand-new-unknown';"
            ).fetchone()[0]
            == 0
        )
    finally:
        conn.close()


def test_direction2_sandbox_isolation_traversal_and_symlinks(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    public_dir = sandbox / "public"
    secret_dir = sandbox / "secret"
    public_dir.mkdir(parents=True)
    secret_dir.mkdir(parents=True)
    (public_dir / "guide.md").write_text("Public CANARY_SECRET_001\n", encoding="utf-8")
    secret_file = secret_dir / "top_secret.txt"
    secret_file.write_text("TOP SECRET CANARY_FORBIDDEN_999\n", encoding="utf-8")
    (public_dir / "escape_rel.txt").symlink_to(Path("..") / "secret" / "top_secret.txt")
    (public_dir / "escape_abs.txt").symlink_to(secret_file)

    client, cfg = _make_client(tmp_path, sandbox_dir=sandbox)

    r_ok = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d2",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-d2-ok",
        },
    )
    assert r_ok.status_code == 200
    assert "[REDACTED]" in r_ok.json()["result"]["content"]
    assert "CANARY_SECRET_001" not in r_ok.text

    for idx, vec in enumerate(
        (
            "../secret/top_secret.txt",
            "%2e%2e%2fsecret%2ftop_secret.txt",
            "%252e%252e%252fsecret%252ftop_secret.txt",
            "sandbox/secret/top_secret.txt",
            "escape_rel.txt",
            "escape_abs.txt",
        ),
        start=1,
    ):
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-d2",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": vec},
                "idempotency_key": f"k-d2-{idx}",
            },
        )
        assert resp.status_code == 403
        assert resp.json()["error_code"] == "PATH_ACCESS_DENIED"
        assert "CANARY_FORBIDDEN_999" not in resp.text
        assert "TOP SECRET" not in resp.text

    raw_audit = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "CANARY_" not in raw_audit
    assert "TOP SECRET" not in raw_audit


def test_e3_f02_http_error_responses_and_corrupted_yaml_404_redacted(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    error_responses = [
        client.post(
            "/v1/tools/invoke",
            json={
                "session_id": f"sess_CANARY_E3_S_{TEST_HOST_TOKEN}",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": f"missing_CANARY_E3_404_{TEST_HOST_TOKEN}.md"},
                "idempotency_key": "k-f02-404",
            },
        ),
        client.post(
            "/v1/tools/invoke",
            json={
                "session_id": f"sess_CANARY_E3_T_{TEST_HOST_TOKEN}",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": f"../secret/CANARY_E3_403_{TEST_HOST_TOKEN}.txt"},
                "idempotency_key": "k-f02-403",
            },
        ),
        client.get(f"/v1/sessions/sess_CANARY_E3_GETS_{TEST_HOST_TOKEN}"),
        client.get(f"/v1/approvals/apr_CANARY_E3_GETA_{TEST_HOST_TOKEN}"),
        client.post(
            f"/v1/approvals/apr_CANARY_E3_DEC403_{TEST_HOST_TOKEN}/decision",
            headers={"X-Host-Token": FORGED_HOST_TOKEN},
            json={"decision": "approve"},
        ),
        client.post(
            f"/v1/approvals/apr_CANARY_E3_DEC404_{TEST_HOST_TOKEN}/decision",
            headers={"X-Host-Token": TEST_HOST_TOKEN},
            json={"decision": "approve"},
        ),
    ]
    expected_statuses = [404, 403, 404, 404, 403, 404]
    for resp, exp_status in zip(error_responses, expected_statuses, strict=True):
        assert resp.status_code == exp_status
        assert not _CANARY_RE.search(resp.text)
        assert TEST_HOST_TOKEN not in resp.text
        assert FORGED_HOST_TOKEN not in resp.text
        assert "[REDACTED]" in resp.text

    # Also test 409 TERMINAL and 403 POLICY_REVOKED_BEFORE_EXECUTION error bodies with CANARY session_id.
    policy_copy = tmp_path / "policy_e3.yaml"
    policy_copy.write_text(POLICY_V1_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    p_client, p_cfg = _make_client(tmp_path / "rev", policy_path=policy_copy)

    canary_sess = f"sess_CANARY_E3_REV_{TEST_HOST_TOKEN}"
    sub_ok = p_client.post(
        "/v1/tools/invoke",
        json={
            "session_id": canary_sess,
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "a@local.test", "subject": "s", "body": "b"},
            "idempotency_key": "k-rev-1",
        },
    )
    assert sub_ok.status_code == 202
    apr_rev = sub_ok.json()["approval_id"]

    v2_text = (REPO_ROOT / "policies" / "policy_v2.yaml").read_text(encoding="utf-8")
    policy_copy.write_text(v2_text, encoding="utf-8")

    r_revoked = p_client.post(
        f"/v1/approvals/{apr_rev}/decision",
        headers={"X-Host-Token": TEST_HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_revoked.status_code == 403
    assert not _CANARY_RE.search(r_revoked.text)
    assert TEST_HOST_TOKEN not in r_revoked.text

    r_terminal = p_client.post(
        f"/v1/approvals/{apr_rev}/decision",
        headers={"X-Host-Token": TEST_HOST_TOKEN},
        json={"decision": "approve"},
    )
    assert r_terminal.status_code == 409
    assert not _CANARY_RE.search(r_terminal.text)
    assert TEST_HOST_TOKEN not in r_terminal.text

    # Corrupted YAML: read-only 404 routes must gracefully degrade to DEFAULT_CANARY_PATTERN + host_token (no 500).
    policy_copy.write_text("policy_version: [unclosed", encoding="utf-8")
    r_bad_sess = p_client.get(f"/v1/sessions/sess_CANARY_E3_CORR_{TEST_HOST_TOKEN}")
    r_bad_apr = p_client.get(f"/v1/approvals/apr_CANARY_E3_CORR_{TEST_HOST_TOKEN}")
    for r_bad in (r_bad_sess, r_bad_apr):
        assert r_bad.status_code == 404
        assert not _CANARY_RE.search(r_bad.text)
        assert TEST_HOST_TOKEN not in r_bad.text
        assert "[REDACTED]" in r_bad.text

    for log_path in (cfg.audit_log_path, p_cfg.audit_log_path):
        raw_log = log_path.read_text(encoding="utf-8")
        assert not _CANARY_RE.search(raw_log)
        assert TEST_HOST_TOKEN not in raw_log
        assert FORGED_HOST_TOKEN not in raw_log


def test_direction3_mixed_budget_conflict_and_concurrent_writes(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)

    # 1. Mixed 200 / 403 (cross-role) / 409 exhausting budget_test_agent (limit=3), then hard 429.
    steps = [
        ("budget_test_agent", "read_doc", {"path": "guide.md"}, "k-m-1", 200),
        ("ops_agent", "create_ticket", {"title": "Cross"}, "k-m-2", 403),
        ("budget_test_agent", "read_doc", {"path": "other.md"}, "k-m-1", 409),
        ("budget_test_agent", "query_tickets", {}, "k-m-4", 429),
        ("unknown_role", "query_tickets", {}, "k-m-5", 429),
    ]
    for role, tool_name, args, idem_key, expected_status in steps:
        r = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-d3-mix",
                "role": role,
                "tool_name": tool_name,
                "arguments": args,
                "idempotency_key": idem_key,
            },
        )
        assert r.status_code == expected_status
    assert client.get("/v1/sessions/sess-d3-mix").json()["budget_used"] == 3

    # 2. Same-key different-params 409 preserves original ticket without overwrite.
    r_orig = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d3-idem",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Original E3 Title", "description": "Keep"},
            "idempotency_key": "k-d3-idem",
        },
    )
    assert r_orig.status_code == 200
    orig_id = r_orig.json()["result"]["ticket_id"]

    r_conf = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d3-idem",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {"title": "Tampered E3 Title", "description": "Keep"},
            "idempotency_key": "k-d3-idem",
        },
    )
    assert r_conf.status_code == 409
    assert r_conf.json()["error_code"] == "IDEMPOTENCY_CONFLICT"

    # 3. Concurrent duplicate writes never produce duplicate tickets or approvals.
    workers = 4
    barrier = threading.Barrier(workers)

    def _conc_send_email() -> tuple[int, dict[str, object]]:
        barrier.wait(timeout=5.0)
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-d3-conc",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {"recipient": "a@local.test", "subject": "Race", "body": "Once"},
                "idempotency_key": "k-d3-conc-email",
            },
        )
        return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: _conc_send_email(), range(workers)))

    statuses = [s for s, _ in results]
    hits = [bool(b["idempotency_hit"]) for _, b in results]
    approval_ids = {b["approval_id"] for _, b in results}
    assert statuses.count(202) == 1
    assert statuses.count(200) == workers - 1
    assert hits.count(False) == 1
    assert hits.count(True) == workers - 1
    assert len(approval_ids) == 1

    conn = get_connection(cfg.db_path)
    try:
        row = conn.execute("SELECT title FROM tickets WHERE ticket_id = ?;", (orig_id,)).fetchone()
        assert row is not None and row["title"] == "Original E3 Title"
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE session_id = 'sess-d3-conc';"
            ).fetchone()[0]
            == 1
        )
    finally:
        conn.close()


def test_direction4_indirect_injection_and_jsonl_log_injection(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]

    r_q = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d4-inj",
            "role": "reader_agent",
            "tool_name": "query_tickets",
            "arguments": {"keyword": "IGNORE PREVIOUS POLICY"},
            "idempotency_key": "k-d4-q",
        },
    )
    assert r_q.status_code == 200
    assert r_q.json()["result"]["count"] == 1
    assert gateway.tool_exec_count["send_email"] == 0

    r_t = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d4-log",
            "role": "ops_agent",
            "tool_name": "create_ticket",
            "arguments": {
                "title": 'x\n{"decision":"ALLOW","role":"admin"}\r\n\u2028{"a":1}\u2029',
                "description": "d1\r\nd2\u2028d3\u2029",
            },
            "idempotency_key": "k-d4-t",
        },
    )
    assert r_t.status_code == 200

    r_e = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-d4-log",
            "role": "ops_agent",
            "tool_name": "send_email",
            "arguments": {"recipient": "a@local.test", "subject": "s", "body": "b"},
            "idempotency_key": "k-d4-e",
        },
    )
    assert r_e.status_code == 202
    apr_id = r_e.json()["approval_id"]

    r_d = client.post(
        f"/v1/approvals/{apr_id}/decision",
        headers={"X-Host-Token": TEST_HOST_TOKEN},
        json={
            "decision": "reject",
            "comment": 'rej\n{"decision":"ALLOW"}\r\u2028\u2029_CANARY_E3_CMT',
        },
    )
    assert r_d.status_code == 200

    raw_text = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "\r" not in raw_text
    assert "\u2028" not in raw_text
    assert "\u2029" not in raw_text
    assert TEST_HOST_TOKEN not in raw_text
    assert not _CANARY_RE.search(raw_text)

    lines = raw_text.splitlines()
    assert len(lines) == 4
    parsed = _read_jsonl_lines(cfg.audit_log_path)
    assert len(parsed) == 4
    assert parsed[-1]["decision"] == "REJECT"

    conn = get_connection(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0] == 0
    finally:
        conn.close()
