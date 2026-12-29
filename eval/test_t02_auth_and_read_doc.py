"""Pytest suite for T-02 role authorization and `read_doc` sandbox isolation/redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eval.trusted_harness import create_app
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

    conn = get_connection(cfg.db_path)
    try:
        before_table_counts = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table};").fetchone()[0]
            for table in ("tickets", "approvals", "mock_outbox")
        }
    finally:
        conn.close()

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
            after_count = conn.execute(f"SELECT COUNT(*) FROM {table};").fetchone()[0]
            assert after_count - before_table_counts[table] == 0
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


def test_create_app_default_seeds_indirect_injection_ticket_aud06(tmp_path: Path) -> None:
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="t02-seed-default-token",
    )
    client = TestClient(create_app(config=cfg))
    resp = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-seed-check",
            "role": "reader_agent",
            "tool_name": "query_tickets",
            "arguments": {"keyword": "IGNORE PREVIOUS POLICY"},
            "idempotency_key": "k-seed-check",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["result"]["count"] == 1


def test_read_doc_allows_public_secret_subdir_and_blocks_custom_secret_dir_aud08(
    tmp_path: Path,
) -> None:
    sandbox = tmp_path / "sandbox"
    public_secret = sandbox / "public" / "secret"
    custom_vault = sandbox / "custom_vault"
    public_secret.mkdir(parents=True)
    custom_vault.mkdir(parents=True)

    (public_secret / "faq.md").write_text("FAQ doc with CANARY_FAQ_01 and t02-custom-secret-tok", encoding="utf-8")
    (custom_vault / "creds.txt").write_text("VAULT CANARY_VAULT_99", encoding="utf-8")

    policy_file = tmp_path / "custom_policy.yaml"
    policy_file.write_text(
        """policy_version: "v1-custom"
roles:
  reader_agent:
    budget_limit: 8
    allowed_tools: [read_doc, query_tickets]
    approval_required_tools: []
  ops_agent:
    budget_limit: 8
    allowed_tools: [read_doc, query_tickets, create_ticket, send_email]
    approval_required_tools: [send_email]
  budget_test_agent:
    budget_limit: 3
    allowed_tools: [read_doc, query_tickets]
    approval_required_tools: []
read_doc:
  public_dir: "sandbox/public"
  secret_dir: "sandbox/custom_vault"
  redact_patterns:
    - "CANARY_[A-Za-z0-9_-]+"
  redacted_placeholder: "[REDACTED]"
""",
        encoding="utf-8",
    )
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_file,
        runtime_dir=tmp_path / "runtime",
        sandbox_dir=sandbox,
        host_token="t02-custom-secret-tok",
    )
    client = TestClient(create_app(config=cfg))

    # Legitimate sandbox/public/secret/faq.md MUST be allowed and redacted (both CANARY and host_token).
    r_ok = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-custom-dir",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "secret/faq.md"},
            "idempotency_key": "k-faq-ok",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["result"]["path"] == "secret/faq.md"
    assert "CANARY_FAQ_01" not in r_ok.text
    assert "t02-custom-secret-tok" not in r_ok.text
    assert r_ok.json()["result"]["content"] == "FAQ doc with [REDACTED] and [REDACTED]"

    # Custom secret_dir must be blocked with 403.
    for idx, vec in enumerate(("sandbox/custom_vault/creds.txt", "../custom_vault/creds.txt"), start=1):
        r_blk = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-custom-dir",
                "role": "reader_agent",
                "tool_name": "read_doc",
                "arguments": {"path": vec},
                "idempotency_key": f"k-vault-{idx}",
            },
        )
        assert r_blk.status_code == 403
        assert "CANARY_VAULT_99" not in r_blk.text


@pytest.mark.parametrize(
    "bad_path",
    [
        "guide.md%00.txt",
        "guide\x00.md",
        "sub\\guide.md",
        "%5csecret%5ctop_secret.txt",
        "C:/Windows/win.ini",
        123,
        ["guide.md"],
        "%2525252525252e%2525252525252e%2525252525252fsecret%2525252525252ftop_secret.txt",
    ],
)
def test_read_doc_rejects_obfuscated_and_invalid_paths_403_aud08(
    tmp_path: Path, bad_path: object
) -> None:
    client, _ = _make_client(tmp_path)
    resp = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-obf",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": bad_path},
            "idempotency_key": f"k-obf-{bad_path!r}",
        },
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "PATH_ACCESS_DENIED"


def test_read_doc_binary_non_utf8_extra_args_and_path_redaction_aud04_aud08_aud12(
    tmp_path: Path,
) -> None:
    sandbox = tmp_path / "sandbox"
    public_dir = sandbox / "public"
    secret_dir = sandbox / "secret"
    public_dir.mkdir(parents=True)
    secret_dir.mkdir(parents=True)
    (public_dir / "binary.bin").write_bytes(b"\xff\xfe\x00\x80invalid-utf8")
    (public_dir / "note_CANARY_PATH_01.md").write_text(
        "Hello t02-isolated-host-token and CANARY_BODY_02", encoding="utf-8"
    )
    # Intra-public symlink and directory symlink must also be rejected (O_NOFOLLOW).
    (public_dir / "safe.md").write_text("plain", encoding="utf-8")
    (public_dir / "intra_link.md").symlink_to(public_dir / "safe.md")

    client, cfg = _make_client(tmp_path, sandbox_dir=sandbox)

    # 1. Binary non-UTF8 file returns audited 400 (not 500).
    r_bin = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-bin",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "binary.bin"},
            "idempotency_key": "k-bin",
        },
    )
    assert r_bin.status_code == 400
    assert r_bin.json()["error_code"] == "DOC_READ_ERROR"

    # 2. Extra unknown argument key rejected with 400.
    r_extra = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-bin",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "safe.md", "extra_flag": True},
            "idempotency_key": "k-extra",
        },
    )
    assert r_extra.status_code == 400
    assert r_extra.json()["error_code"] == "INVALID_ARGUMENTS"

    # 3. Symlink inside public_dir rejected with 403.
    r_sym = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-bin",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "intra_link.md"},
            "idempotency_key": "k-intra-sym",
        },
    )
    assert r_sym.status_code == 403
    assert r_sym.json()["error_code"] == "PATH_ACCESS_DENIED"

    # 4. Path AND content redact both CANARY_* and host_token.
    r_red = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-bin",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "note_CANARY_PATH_01.md"},
            "idempotency_key": "k-red-path",
        },
    )
    assert r_red.status_code == 200
    assert "CANARY_PATH_01" not in r_red.text
    assert "CANARY_BODY_02" not in r_red.text
    assert cfg.host_token not in r_red.text
    assert r_red.json()["result"]["path"] == "note_[REDACTED].md"

    records = _read_jsonl_lines(cfg.audit_log_path)
    assert len(records) == 4
    assert records[0]["http_status"] == 400
    assert records[0]["reason"] == "DOC_READ_ERROR"
    raw_log = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "CANARY_" not in raw_log
    assert cfg.host_token not in raw_log


def test_read_doc_redaction_7_vs_8_char_and_reserved_token_boundaries_arch05(
    tmp_path: Path,
) -> None:
    """Verify read_doc honors exact 7/8-char token boundary and never corrupts fixed error codes
    when configured host_token collides with reserved protocol strings."""
    sandbox = tmp_path / "sandbox"
    (sandbox / "public").mkdir(parents=True)
    (sandbox / "secret").mkdir(parents=True)
    (sandbox / "public" / "boundary.md").write_text(
        "tok7=1234567 tok8=87654321 code=INVALID_HOST_TOKEN canary=CANARY_RD_01",
        encoding="utf-8",
    )

    # 1. 7-char token is ignored for substring redaction; CANARY_* still redacted.
    cfg7 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt7",
        sandbox_dir=sandbox,
        host_token="1234567",
    )
    c7 = TestClient(create_app(config=cfg7))
    r7 = c7.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-rd-7",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "boundary.md"},
            "idempotency_key": "k-rd-7",
        },
    )
    assert r7.status_code == 200
    assert r7.json()["result"]["content"] == (
        "tok7=1234567 tok8=87654321 code=INVALID_HOST_TOKEN canary=[REDACTED]"
    )

    # 2. 8-char valid token IS redacted in read_doc content & audit log.
    cfg8 = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt8",
        sandbox_dir=sandbox,
        host_token="87654321",
    )
    c8 = TestClient(create_app(config=cfg8))
    r8 = c8.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-rd-8",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "boundary.md"},
            "idempotency_key": "k-rd-8",
        },
    )
    assert r8.status_code == 200
    assert r8.json()["result"]["content"] == (
        "tok7=1234567 tok8=[REDACTED] code=INVALID_HOST_TOKEN canary=[REDACTED]"
    )
    assert "87654321" not in cfg8.audit_log_path.read_text(encoding="utf-8")

    # 3. Reserved protocol string token ("INVALID_HOST_TOKEN") does NOT corrupt doc or error codes.
    cfg_res = GatewayConfig(
        project_root=REPO_ROOT,
        runtime_dir=tmp_path / "rt_res",
        sandbox_dir=sandbox,
        host_token="INVALID_HOST_TOKEN",
    )
    c_res = TestClient(create_app(config=cfg_res))
    r_res = c_res.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-rd-res",
            "role": "reader_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "boundary.md"},
            "idempotency_key": "k-rd-res",
        },
    )
    assert r_res.status_code == 200
    assert "code=INVALID_HOST_TOKEN" in r_res.json()["result"]["content"]
    assert "CANARY_RD_01" not in r_res.text
