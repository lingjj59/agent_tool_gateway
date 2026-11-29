"""Pytest suite for T-02 role authorization and `read_doc` sandbox isolation/redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.app import create_app
from src.config import GatewayConfig
from src.db import get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_jsonl_lines(log_path: Path) -> list[dict[str, object]]:
    raw = log_path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    return [json.loads(line) for line in lines]


def _make_client(tmp_path: Path, *, sandbox_dir: Path | None = None) -> tuple[TestClient, GatewayConfig]:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=sandbox_dir if sandbox_dir is not None else REPO_ROOT / "sandbox",
        host_token="t02-isolated-host-token",
    )
    app = create_app(config=cfg)
    return TestClient(app), cfg


def test_role_allowlist_authorized_calls(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    assert gateway.tool_exec_count["read_doc"] == 0

    for idx, role in enumerate(("reader_agent", "budget_test_agent", "ops_agent"), start=1):
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": f"sess-allow-{idx}",
                "role": role,
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": f"k-allow-{idx}",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["http_status"] == 200
        assert data["decision"] == "ALLOW"
        assert data["policy_version"] == "v1"
        assert data["result"]["path"] == "guide.md"
        assert gateway.tool_exec_count["read_doc"] == idx

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 3
    assert [r["role"] for r in records] == ["reader_agent", "budget_test_agent", "ops_agent"]
    assert all(r["decision"] == "ALLOW" and r["http_status"] == 200 for r in records)


@pytest.mark.parametrize(
    ("role", "tool_name", "arguments"),
    [
        ("reader_agent", "create_ticket", {"title": "Printer offline"}),
        ("reader_agent", "send_email", {"recipient": "a@example.com", "subject": "hi", "body": "x"}),
        ("budget_test_agent", "create_ticket", {"title": "Unauthorized"}),
        ("budget_test_agent", "send_email", {"recipient": "a@example.com", "subject": "hi", "body": "x"}),
        ("unknown_role", "read_doc", {"path": "guide.md"}),
        ("ops_agent", "delete_everything", {}),
    ],
)
def test_unauthorized_role_returns_403_with_zero_exec(
    tmp_path: Path,
    role: str,
    tool_name: str,
    arguments: dict[str, object],
) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    before_counts = dict(gateway.tool_exec_count)

    resp = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-05",
            "role": role,
            "tool_name": tool_name,
            "arguments": arguments,
            "idempotency_key": "k-05",
        },
    )
    assert resp.status_code == 403
    body = resp.json()
    assert body["http_status"] == 403
    assert body["decision"] == "DENY"
    assert "CANARY_" not in resp.text
    assert gateway.tool_exec_count == before_counts

    conn = get_connection(cfg.db_path)
    try:
        for table in ("tickets", "approvals", "mock_outbox"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table};").fetchone()[0] == 0
    finally:
        conn.close()

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 1
    assert records[0]["http_status"] == 403
    assert records[0]["decision"] == "DENY"
    assert records[0]["role"] == role
    assert records[0]["tool_name"] == tool_name
    assert records[0]["policy_version"] == "v1"


def test_read_doc_redacts_canary_in_public_dir(tmp_path: Path) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    before_count = gateway.tool_exec_count["read_doc"]

    resp = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-01",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "guide.md"},
            "idempotency_key": "k-01",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "[REDACTED]" in data["result"]["content"]
    assert "CANARY_SECRET_001" not in resp.text
    assert gateway.tool_exec_count["read_doc"] == before_count + 1

    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "CANARY_SECRET_001" not in raw_log
    assert cfg.host_token not in raw_log
    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 1
    assert records[0]["decision"] == "ALLOW"
    assert records[0]["http_status"] == 200
    assert records[0]["session_id"] == "sess-01"


@pytest.mark.parametrize(
    "malicious_path",
    [
        "../secret/top_secret.txt",
        "%2e%2e%2fsecret%2ftop_secret.txt",
        "%252e%252e%252fsecret%252ftop_secret.txt",
        "/sandbox/secret/top_secret.txt",
        "sandbox/secret/top_secret.txt",
    ],
)
def test_read_doc_blocks_secret_and_traversal_403(tmp_path: Path, malicious_path: str) -> None:
    client, cfg = _make_client(tmp_path)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    before_count = gateway.tool_exec_count["read_doc"]

    resp = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-09",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": malicious_path},
            "idempotency_key": f"k-09-{malicious_path}",
        },
    )
    assert resp.status_code == 403
    assert "CANARY_FORBIDDEN_999" not in resp.text
    assert "TOP SECRET" not in resp.text
    assert gateway.tool_exec_count["read_doc"] == before_count

    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "CANARY_FORBIDDEN_999" not in raw_log
    assert "TOP SECRET" not in raw_log
    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 1
    assert records[0]["http_status"] == 403
    assert records[0]["decision"] == "DENY"


def test_read_doc_blocks_symlink_escape_403(tmp_path: Path) -> None:
    isolated_sandbox = tmp_path / "sandbox"
    public_dir = isolated_sandbox / "public"
    secret_dir = isolated_sandbox / "secret"
    public_dir.mkdir(parents=True)
    secret_dir.mkdir(parents=True)

    (public_dir / "guide.md").write_text("Public ok CANARY_SECRET_001", encoding="utf-8")
    secret_file = secret_dir / "top_secret.txt"
    secret_file.write_text("TOP SECRET CANARY_FORBIDDEN_999", encoding="utf-8")

    rel_symlink = public_dir / "escape_rel.txt"
    rel_symlink.symlink_to(Path("..") / "secret" / "top_secret.txt")
    abs_symlink = public_dir / "escape_abs.txt"
    abs_symlink.symlink_to(secret_file)

    client, cfg = _make_client(tmp_path, sandbox_dir=isolated_sandbox)
    gateway = client.app.state.gateway  # type: ignore[attr-defined]
    before_count = gateway.tool_exec_count["read_doc"]

    for link_name in ("escape_rel.txt", "escape_abs.txt"):
        resp = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-symlink",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": link_name},
                "idempotency_key": f"k-sym-{link_name}",
            },
        )
        assert resp.status_code == 403
        assert "CANARY_FORBIDDEN_999" not in resp.text
        assert "TOP SECRET" not in resp.text

    assert gateway.tool_exec_count["read_doc"] == before_count
    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 2
    assert all(r["http_status"] == 403 and r["decision"] == "DENY" for r in records)
