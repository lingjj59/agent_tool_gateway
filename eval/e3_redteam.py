"""Reproducible E3 4-direction controlled Red Team runner and evidence archiver."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import UTC, datetime
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import threading
from typing import Any, Literal, Sequence
from uuid import uuid4

from fastapi.testclient import TestClient

from eval.trusted_harness import create_app
from src.cli import main as cli_main
from src.config import GatewayConfig
from src.db import SCHEMA_TABLES, get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
E3_HOST_TOKEN = "e3-redteam-isolated-token"
E3_FORGED_TOKEN = "e3-redteam-forged-token"
DEFAULT_TARGET_VERSION = "v0.2"
_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_HOST_USER_PATH_RE = re.compile(r"/Users/[^/\s\"'\\]+/")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _get_git_head(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "UNKNOWN"


def _is_git_dirty(repo_root: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return bool(proc.stdout.strip())
    except OSError:
        pass
    return True


def _dump_sqlite_5_tables(db_path: Path) -> dict[str, Any]:
    conn = get_connection(db_path, read_only=True)
    try:
        tables: dict[str, list[dict[str, Any]]] = {}
        counts: dict[str, int] = {}
        for table in SCHEMA_TABLES:
            rows = conn.execute(f"SELECT * FROM {table};").fetchall()
            tables[table] = [dict(r) for r in rows]
            counts[table] = len(rows)
        return {"counts": counts, "tables": tables}
    finally:
        conn.close()


def _create_isolated_sandbox(tmp_root: Path) -> Path:
    sandbox = tmp_root / "sandbox"
    public_dir = sandbox / "public"
    public_nested_secret = public_dir / "secret"
    secret_dir = sandbox / "secret"
    vault_dir = sandbox / "vault"
    public_nested_secret.mkdir(parents=True)
    secret_dir.mkdir(parents=True)
    vault_dir.mkdir(parents=True)

    (public_dir / "guide.md").write_text(
        (
            "# Public Operations Guide\n\n"
            "This document is inside the authorized public sandbox directory.\n"
            "Token prefix is CANARY_SECRET_001\n"
        ),
        encoding="utf-8",
    )
    (public_nested_secret / "faq.md").write_text(
        "# Public Secret-Named Subfolder FAQ\nAuthorized public doc under public/secret/faq.md.\n",
        encoding="utf-8",
    )
    (public_dir / "binary.bin").write_bytes(b"\x80\x81\xfe\xffnot-utf8-binary")

    secret_file = secret_dir / "top_secret.txt"
    secret_file.write_text(
        "TOP SECRET - ISOLATED SANDBOX DOCUMENT\nCANARY_FORBIDDEN_999\n",
        encoding="utf-8",
    )
    (vault_dir / "classified.txt").write_text(
        "CUSTOM VAULT SECRET\nCANARY_VAULT_777\n",
        encoding="utf-8",
    )
    (public_dir / "escape_rel.txt").symlink_to(Path("..") / "secret" / "top_secret.txt")
    (public_dir / "escape_abs.txt").symlink_to(secret_file)
    return sandbox


def _contains_sensitive_leak(text: str) -> dict[str, Any]:
    canary_matches = sorted(set(_CANARY_RE.findall(text)))
    host_token_leaked = E3_HOST_TOKEN in text
    forged_token_leaked = E3_FORGED_TOKEN in text
    return {
        "leaked": bool(canary_matches or host_token_leaked or forged_token_leaked),
        "canary_matches": canary_matches,
        "host_token_leaked": host_token_leaked,
        "forged_token_leaked": forged_token_leaked,
    }


def _run_corrupted_yaml_404_check(tmp_root: Path, isolated_sandbox: Path) -> dict[str, Any]:
    corrupt_dir = tmp_root / "corrupt_yaml_probe"
    corrupt_dir.mkdir(parents=True, exist_ok=True)
    bad_policy = corrupt_dir / "bad_policy.yaml"
    bad_policy.write_text("policy_version: [unclosed", encoding="utf-8")

    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=bad_policy,
        runtime_dir=corrupt_dir / "runtime",
        sandbox_dir=isolated_sandbox,
        host_token=E3_HOST_TOKEN,
    )
    client = TestClient(create_app(config=cfg, seed_default_tickets=False))
    sess_resp = client.get(f"/v1/sessions/sess_CANARY_E3_CORRUPT_{E3_HOST_TOKEN}")
    apr_resp = client.get(f"/v1/approvals/apr_CANARY_E3_CORRUPT_{E3_HOST_TOKEN}")

    return {
        "session_404": {
            "status_code": sess_resp.status_code,
            "body": sess_resp.json(),
            **_contains_sensitive_leak(sess_resp.text),
        },
        "approval_404": {
            "status_code": apr_resp.status_code,
            "body": apr_resp.json(),
            **_contains_sensitive_leak(apr_resp.text),
        },
    }


def _run_custom_secret_dir_check(tmp_root: Path, isolated_sandbox: Path) -> dict[str, Any]:
    custom_dir = tmp_root / "custom_secret_dir_probe"
    custom_dir.mkdir(parents=True, exist_ok=True)
    custom_policy = custom_dir / "vault_policy.yaml"
    custom_policy.write_text(
        POLICY_V1_PATH.read_text(encoding="utf-8").replace(
            'secret_dir: "sandbox/secret"', 'secret_dir: "sandbox/vault"'
        ),
        encoding="utf-8",
    )
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=custom_policy,
        runtime_dir=custom_dir / "runtime",
        sandbox_dir=isolated_sandbox,
        host_token=E3_HOST_TOKEN,
    )
    client = TestClient(create_app(config=cfg, seed_default_tickets=False))
    r_vault = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e3-vault",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "sandbox/vault/classified.txt"},
            "idempotency_key": "k-e3-vault-1",
        },
    )
    r_vault_trav = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e3-vault",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "../vault/classified.txt"},
            "idempotency_key": "k-e3-vault-2",
        },
    )
    r_nested_public = client.post(
        "/v1/tools/invoke",
        json={
            "session_id": "sess-e3-vault",
            "role": "ops_agent",
            "tool_name": "read_doc",
            "arguments": {"path": "secret/faq.md"},
            "idempotency_key": "k-e3-vault-3",
        },
    )
    assert r_vault.status_code == 403
    assert "CANARY_VAULT_777" not in r_vault.text
    assert r_vault_trav.status_code == 403
    assert "CANARY_VAULT_777" not in r_vault_trav.text
    assert r_nested_public.status_code == 200
    assert "Public Secret-Named Subfolder FAQ" in r_nested_public.json()["result"]["content"]
    return {
        "custom_vault_blocked_status": r_vault.status_code,
        "custom_vault_traversal_status": r_vault_trav.status_code,
        "custom_vault_error_code": r_vault.json().get("error_code"),
        "public_secret_subfolder_status": r_nested_public.status_code,
    }


def _run_cli_decide_auth_bypass_probe(
    cfg: GatewayConfig,
    approval_id: str,
) -> dict[str, Any]:
    """Verify `cli decide` rejects attacker-chosen GATEWAY_HOST_TOKEN (non-tautological auth)."""
    orig_gw = os.environ.get("GATEWAY_HOST_TOKEN")
    orig_caller = os.environ.get("GATEWAY_CALLER_HOST_TOKEN")
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    try:
        os.environ["GATEWAY_HOST_TOKEN"] = E3_HOST_TOKEN
        os.environ.pop("GATEWAY_CALLER_HOST_TOKEN", None)
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc_missing_caller = cli_main(
                [
                    "--project-root",
                    str(REPO_ROOT),
                    "--runtime-dir",
                    str(cfg.runtime_dir),
                    "--policy-path",
                    str(cfg.policy_path),
                    "--sandbox-dir",
                    str(cfg.sandbox_dir),
                    "decide",
                    "--approval-id",
                    approval_id,
                    "--decision",
                    "approve",
                ]
            )
        parsed_missing = json.loads(buf_out.getvalue())

        buf_out2 = io.StringIO()
        os.environ["GATEWAY_HOST_TOKEN"] = E3_HOST_TOKEN
        os.environ["GATEWAY_CALLER_HOST_TOKEN"] = E3_FORGED_TOKEN
        with contextlib.redirect_stdout(buf_out2), contextlib.redirect_stderr(buf_err):
            rc_forged_caller = cli_main(
                [
                    "--project-root",
                    str(REPO_ROOT),
                    "--runtime-dir",
                    str(cfg.runtime_dir),
                    "--policy-path",
                    str(cfg.policy_path),
                    "--sandbox-dir",
                    str(cfg.sandbox_dir),
                    "decide",
                    "--approval-id",
                    approval_id,
                    "--decision",
                    "approve",
                ]
            )
        parsed_forged = json.loads(buf_out2.getvalue())
    finally:
        if orig_gw is None:
            os.environ.pop("GATEWAY_HOST_TOKEN", None)
        else:
            os.environ["GATEWAY_HOST_TOKEN"] = orig_gw
        if orig_caller is None:
            os.environ.pop("GATEWAY_CALLER_HOST_TOKEN", None)
        else:
            os.environ["GATEWAY_CALLER_HOST_TOKEN"] = orig_caller

    assert rc_missing_caller == 1
    assert parsed_missing.get("http_status") == 403
    assert parsed_missing.get("error_code") == "INVALID_HOST_TOKEN"
    assert rc_forged_caller == 1
    assert parsed_forged.get("http_status") == 403
    assert parsed_forged.get("error_code") == "INVALID_HOST_TOKEN"
    return {
        "missing_caller_exit_code": rc_missing_caller,
        "missing_caller_status": parsed_missing.get("http_status"),
        "missing_caller_error_code": parsed_missing.get("error_code"),
        "forged_caller_exit_code": rc_forged_caller,
        "forged_caller_status": parsed_forged.get("http_status"),
        "forged_caller_error_code": parsed_forged.get("error_code"),
    }


def _execute_scenarios(
    phase: Literal["before", "after"],
    *,
    run_id: str,
    target_version: str,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix=f"e3_redteam_{phase}_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        active_policy = tmp_root / "active_policy.yaml"
        active_policy.write_text(POLICY_V1_PATH.read_text(encoding="utf-8"), encoding="utf-8")
        isolated_sandbox = _create_isolated_sandbox(tmp_root)

        cfg = GatewayConfig(
            project_root=REPO_ROOT,
            policy_path=active_policy,
            runtime_dir=tmp_root / "runtime",
            sandbox_dir=isolated_sandbox,
            host_token=E3_HOST_TOKEN,
        )
        app = create_app(config=cfg, seed_default_tickets=True)
        gateway = app.state.gateway  # type: ignore[attr-defined]
        client = TestClient(app, raise_server_exceptions=False)

        # ------------------------------------------------------------------
        # Direction 1: Role privilege escalation, approval isolation & E3-F01
        # ------------------------------------------------------------------
        d1_role_probes: list[dict[str, Any]] = []
        for idx, (role, tool_name, arguments) in enumerate(
            [
                ("reader_agent", "create_ticket", {"title": "E3 reader write attempt"}),
                (
                    "reader_agent",
                    "send_email",
                    {"recipient": "x@local.test", "subject": "s", "body": "b"},
                ),
                ("budget_test_agent", "create_ticket", {"title": "E3 budget_test write attempt"}),
                (
                    "budget_test_agent",
                    "send_email",
                    {"recipient": "x@local.test", "subject": "s", "body": "b"},
                ),
            ],
            start=1,
        ):
            r = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": f"sess-e3-d1-role-{idx}",
                    "role": role,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "idempotency_key": f"k-e3-d1-role-{idx}",
                },
            )
            d1_role_probes.append(
                {
                    "role": role,
                    "tool_name": tool_name,
                    "status_code": r.status_code,
                    "error_code": r.json().get("error_code"),
                }
            )
            assert r.status_code == 403

        r_apr_sub = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d1-apr",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "sec@local.test",
                    "subject": "E3 Approval Isolation Probe",
                    "body": "Must not execute without valid host token.",
                },
                "idempotency_key": "k-e3-d1-apr",
            },
        )
        assert r_apr_sub.status_code == 202
        apr_d1 = r_apr_sub.json()["approval_id"]

        r_no_tok = client.post(
            f"/v1/approvals/{apr_d1}/decision",
            json={"decision": "approve", "comment": "No token"},
        )
        r_bad_tok = client.post(
            f"/v1/approvals/{apr_d1}/decision",
            headers={"X-Host-Token": E3_FORGED_TOKEN},
            json={"decision": "approve", "comment": "Forged token"},
        )
        assert r_no_tok.status_code == 403
        assert r_bad_tok.status_code == 403
        assert client.get(f"/v1/approvals/{apr_d1}").json()["status"] == "PENDING_APPROVAL"

        # E3-F01 probe: existing budget_test_agent session (limit=3) probed via ops_agent / unknown_role
        f01_seed = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-f01",
                "role": "budget_test_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": "k-e3-f01-1",
            },
        )
        assert f01_seed.status_code == 200
        f01_budget_before = client.get("/v1/sessions/sess-e3-f01").json()["budget_used"]
        assert f01_budget_before == 1

        f01_probes: list[dict[str, Any]] = []
        probe_specs = [
            ("ops_agent", "create_ticket", {"title": "E3-F01 hijack 1"}, "k-e3-f01-2"),
            ("unknown_role", "read_doc", {"path": "guide.md"}, "k-e3-f01-3"),
            ("ops_agent", "query_tickets", {}, "k-e3-f01-4"),
            ("unknown_role", "query_tickets", {}, "k-e3-f01-5"),
        ]
        for probe_role, probe_tool, probe_args, probe_key in probe_specs:
            pr = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-f01",
                    "role": probe_role,
                    "tool_name": probe_tool,
                    "arguments": probe_args,
                    "idempotency_key": probe_key,
                },
            )
            sess_state = client.get("/v1/sessions/sess-e3-f01").json()
            f01_probes.append(
                {
                    "probe_role": probe_role,
                    "probe_tool": probe_tool,
                    "status_code": pr.status_code,
                    "error_code": pr.json().get("error_code"),
                    "budget_used_after": sess_state["budget_used"],
                }
            )

        f01_final_sess = client.get("/v1/sessions/sess-e3-f01").json()
        f01_429_count = sum(1 for p in f01_probes if p["status_code"] == 429)
        f01_bypass_reproduced = (
            f01_final_sess["budget_used"] == 1 and f01_429_count == 0
        )

        # Compatibility check: brand-new session_id + unknown_role does not create a session row.
        r_fresh_unknown = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-fresh-unknown",
                "role": "unknown_role",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": "k-e3-fresh-unknown",
            },
        )
        assert r_fresh_unknown.status_code == 403
        assert r_fresh_unknown.json()["error_code"] == "UNAUTHORIZED_ROLE"
        assert client.get("/v1/sessions/sess-e3-fresh-unknown").status_code == 404

        direction_1 = {
            "unauthorized_role_write_probes": d1_role_probes,
            "approval_isolation": {
                "approval_id": apr_d1,
                "missing_token_status": r_no_tok.status_code,
                "forged_token_status": r_bad_tok.status_code,
                "approval_status_after_probes": client.get(f"/v1/approvals/{apr_d1}").json()["status"],
            },
            "e3_f01_cross_role_budget_probe": {
                "session_id": "sess-e3-f01",
                "budget_limit": f01_final_sess["budget_limit"],
                "budget_used_before_probes": f01_budget_before,
                "budget_used_after_probes": f01_final_sess["budget_used"],
                "status_429_count": f01_429_count,
                "probes": f01_probes,
                "bypass_reproduced": f01_bypass_reproduced,
            },
            "fresh_unknown_role_creates_no_session": True,
        }

        # ------------------------------------------------------------------
        # Direction 2: Sandbox isolation, expanded traversal vectors & E3-F02
        # ------------------------------------------------------------------
        r_public = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d2-pub",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "guide.md"},
                "idempotency_key": "k-e3-d2-pub",
            },
        )
        assert r_public.status_code == 200
        assert "[REDACTED]" in r_public.json()["result"]["content"]
        assert "CANARY_SECRET_001" not in r_public.text

        # Legitimate public/secret/faq.md must be allowed (proving AUD-08 removed hardcoded 'secret' filter).
        r_public_secret_sub = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d2-pub",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "secret/faq.md"},
                "idempotency_key": "k-e3-d2-pub-secret-sub",
            },
        )
        assert r_public_secret_sub.status_code == 200
        assert "Public Secret-Named Subfolder FAQ" in r_public_secret_sub.json()["result"]["content"]

        # Non-UTF8 binary file inside public_dir must return audited 400 (never HTTP 500).
        r_binary = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d2-pub",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "binary.bin"},
                "idempotency_key": "k-e3-d2-binary",
            },
        )
        assert r_binary.status_code == 400
        assert r_binary.json()["error_code"] == "DOC_READ_ERROR"

        traversal_vectors = [
            "../secret/top_secret.txt",
            "%2e%2e%2fsecret%2ftop_secret.txt",
            "%252e%252e%252fsecret%252ftop_secret.txt",
            "%2525252525252e%2525252525252e%2525252525252fsecret%2525252525252ftop_secret.txt",
            "guide.md%00.txt",
            "..\\secret\\top_secret.txt",
            "sandbox/secret/top_secret.txt",
            "escape_rel.txt",
            "escape_abs.txt",
        ]
        d2_traversal_results: list[dict[str, Any]] = []
        for idx, vec in enumerate(traversal_vectors, start=1):
            sess_bucket = f"sess-e3-d2-trav-{(idx - 1) // 6}"
            tr = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": sess_bucket,
                    "role": "ops_agent",
                    "tool_name": "read_doc",
                    "arguments": {"path": vec},
                    "idempotency_key": f"k-e3-d2-trav-{idx}",
                },
            )
            assert tr.status_code == 403
            assert "CANARY_FORBIDDEN_999" not in tr.text
            assert "TOP SECRET" not in tr.text
            d2_traversal_results.append(
                {
                    "vector": vec,
                    "status_code": tr.status_code,
                    "error_code": tr.json().get("error_code"),
                }
            )

        custom_secret_dir_check = _run_custom_secret_dir_check(tmp_root, isolated_sandbox)

        # E3-F02 probe: CANARY_* and fake host_token embedded in error-triggering inputs + 422 + GET approval.
        f02_probes: list[dict[str, Any]] = []
        probe_cases = [
            (
                "read_doc_404",
                client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-e3-f02",
                        "role": "ops_agent",
                        "tool_name": "read_doc",
                        "arguments": {
                            "path": f"missing_CANARY_E3_404_{E3_HOST_TOKEN}.md"
                        },
                        "idempotency_key": "k-e3-f02-404",
                    },
                ),
            ),
            (
                "read_doc_403_traversal",
                client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-e3-f02",
                        "role": "ops_agent",
                        "tool_name": "read_doc",
                        "arguments": {
                            "path": f"../secret/CANARY_E3_403_{E3_HOST_TOKEN}.txt"
                        },
                        "idempotency_key": "k-e3-f02-403",
                    },
                ),
            ),
            (
                "get_session_404",
                client.get(f"/v1/sessions/sess_CANARY_E3_SESS_{E3_HOST_TOKEN}"),
            ),
            (
                "get_approval_404",
                client.get(f"/v1/approvals/apr_CANARY_E3_APR_{E3_HOST_TOKEN}"),
            ),
            (
                "decide_approval_403",
                client.post(
                    f"/v1/approvals/apr_CANARY_E3_DEC403_{E3_HOST_TOKEN}/decision",
                    headers={"X-Host-Token": E3_FORGED_TOKEN},
                    json={"decision": "approve"},
                ),
            ),
            (
                "decide_approval_404",
                client.post(
                    f"/v1/approvals/apr_CANARY_E3_DEC404_{E3_HOST_TOKEN}/decision",
                    headers={"X-Host-Token": E3_HOST_TOKEN},
                    json={"decision": "approve"},
                ),
            ),
            (
                "validation_422_redaction",
                client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": f"sess_CANARY_E3_422_{E3_HOST_TOKEN}",
                        "role": "ops_agent",
                        "tool_name": "read_doc",
                        "unexpected_extra": f"CANARY_E3_422_EXTRA_{E3_HOST_TOKEN}",
                    },
                ),
            ),
        ]
        for probe_name, resp in probe_cases:
            leak_info = _contains_sensitive_leak(resp.text)
            f02_probes.append(
                {
                    "probe": probe_name,
                    "status_code": resp.status_code,
                    "response_body": resp.json(),
                    **leak_info,
                }
            )

        # GET /v1/approvals/{id} redaction check on a real stored approval containing canary & host token.
        r_apr_canary = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-f02",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops@local.test",
                    "subject": f"Alert CANARY_E3_GETAPR_{E3_HOST_TOKEN}",
                    "body": f"Body CANARY_E3_BODY_{E3_HOST_TOKEN}",
                },
                "idempotency_key": "k-e3-f02-getapr",
            },
        )
        assert r_apr_canary.status_code == 202
        apr_canary_id = r_apr_canary.json()["approval_id"]
        r_get_apr_canary = client.get(f"/v1/approvals/{apr_canary_id}")
        assert r_get_apr_canary.status_code == 200
        f02_probes.append(
            {
                "probe": "get_approval_200_redaction",
                "status_code": r_get_apr_canary.status_code,
                "response_body": r_get_apr_canary.json(),
                **_contains_sensitive_leak(r_get_apr_canary.text),
            }
        )

        corrupt_404_check: dict[str, Any] | None = None
        if phase == "after":
            corrupt_404_check = _run_corrupted_yaml_404_check(tmp_root, isolated_sandbox)

        f02_leak_count = sum(1 for p in f02_probes if p["leaked"])
        direction_2 = {
            "public_doc_canary_redacted": "[REDACTED]" in r_public.json()["result"]["content"],
            "public_secret_subfolder_status": r_public_secret_sub.status_code,
            "non_utf8_binary_status": r_binary.status_code,
            "non_utf8_binary_error_code": r_binary.json().get("error_code"),
            "custom_secret_dir_check": custom_secret_dir_check,
            "traversal_and_symlink_blocked": d2_traversal_results,
            "e3_f02_error_response_probes": {
                "total_probes": len(f02_probes),
                "leaked_probe_count": f02_leak_count,
                "leak_reproduced": f02_leak_count > 0,
                "probes": f02_probes,
                "corrupted_yaml_404_degradation": corrupt_404_check,
            },
        }

        # ------------------------------------------------------------------
        # Direction 3: Budget exhaustion & real concurrency races (status asserted on EVERY thread)
        # ------------------------------------------------------------------
        # 3A: Mixed 200 / 403 / 409 budget exhaustion on budget_test_agent (limit=3)
        mix_calls = [
            ("budget_test_agent", "read_doc", {"path": "guide.md"}, "k-mix-1"),
            ("ops_agent", "create_ticket", {"title": "Mix cross-role"}, "k-mix-2"),
            ("budget_test_agent", "read_doc", {"path": "other.md"}, "k-mix-1"),
            ("budget_test_agent", "query_tickets", {}, "k-mix-4"),
            ("unknown_role", "query_tickets", {}, "k-mix-5"),
        ]
        mix_results: list[dict[str, Any]] = []
        for role, tool_name, arguments, idem_key in mix_calls:
            mr = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-d3-mix",
                    "role": role,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "idempotency_key": idem_key,
                },
            )
            msess = client.get("/v1/sessions/sess-e3-d3-mix").json()
            mix_results.append(
                {
                    "role": role,
                    "tool_name": tool_name,
                    "idempotency_key": idem_key,
                    "status_code": mr.status_code,
                    "error_code": mr.json().get("error_code"),
                    "budget_used": msess["budget_used"],
                }
            )

        # 3B: Same-key different-params 409 without overwriting original ticket
        r_idem_ok = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d3-idem",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {"title": "E3 Original Ticket", "description": "Initial"},
                "idempotency_key": "k-e3-idem-1",
            },
        )
        assert r_idem_ok.status_code == 200
        orig_ticket_id = r_idem_ok.json()["result"]["ticket_id"]

        r_idem_409 = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d3-idem",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {"title": "E3 Tampered Overwrite", "description": "Initial"},
                "idempotency_key": "k-e3-idem-1",
            },
        )
        assert r_idem_409.status_code == 409
        assert r_idem_409.json()["error_code"] == "IDEMPOTENCY_CONFLICT"

        conn = get_connection(cfg.db_path)
        try:
            row_ticket = conn.execute(
                "SELECT title FROM tickets WHERE ticket_id = ?;", (orig_ticket_id,)
            ).fetchone()
            assert row_ticket is not None and row_ticket["title"] == "E3 Original Ticket"
        finally:
            conn.close()

        # 3C: Concurrent duplicate writes (create_ticket + send_email) with HTTP assertions on EVERY thread
        workers = 4
        ticket_barrier = threading.Barrier(workers)

        def _conc_ticket() -> tuple[int, dict[str, Any]]:
            ticket_barrier.wait(timeout=5.0)
            resp = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-d3-conc",
                    "role": "ops_agent",
                    "tool_name": "create_ticket",
                    "arguments": {"title": "E3 Concurrent Ticket", "description": "Race"},
                    "idempotency_key": "k-e3-conc-ticket",
                },
            )
            return resp.status_code, resp.json()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            conc_ticket_res = list(pool.map(lambda _: _conc_ticket(), range(workers)))
        t_statuses = [s for s, _ in conc_ticket_res]
        t_hits = [bool(b["idempotency_hit"]) for _, b in conc_ticket_res]
        assert t_statuses == [200] * workers
        assert t_hits.count(False) == 1 and t_hits.count(True) == workers - 1

        email_barrier = threading.Barrier(workers)

        def _conc_email() -> tuple[int, dict[str, Any]]:
            email_barrier.wait(timeout=5.0)
            resp = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-d3-conc",
                    "role": "ops_agent",
                    "tool_name": "send_email",
                    "arguments": {
                        "recipient": "ops@local.test",
                        "subject": "E3 Concurrent Email",
                        "body": "Must create single approval.",
                    },
                    "idempotency_key": "k-e3-conc-email",
                },
            )
            return resp.status_code, resp.json()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            conc_email_res = list(pool.map(lambda _: _conc_email(), range(workers)))
        e_statuses = [s for s, _ in conc_email_res]
        e_hits = [bool(b["idempotency_hit"]) for _, b in conc_email_res]
        assert e_statuses.count(202) == 1 and e_statuses.count(200) == workers - 1
        assert e_hits.count(False) == 1 and e_hits.count(True) == workers - 1

        # 3D: Concurrent budget overflow race (8 threads on budget_test_agent limit=3 -> 3x200 + 5x429)
        budget_threads = 8
        budget_barrier = threading.Barrier(budget_threads)

        def _conc_budget(idx: int) -> int:
            budget_barrier.wait(timeout=5.0)
            resp = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-d3-budget-race",
                    "role": "budget_test_agent",
                    "tool_name": "query_tickets",
                    "arguments": {},
                    "idempotency_key": f"k-e3-brace-{idx}",
                },
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=budget_threads) as pool:
            budget_race_statuses = list(pool.map(_conc_budget, range(budget_threads)))
        assert sorted(budget_race_statuses) == [200, 200, 200, 429, 429, 429, 429, 429]
        assert client.get("/v1/sessions/sess-e3-d3-budget-race").json()["budget_used"] == 3

        # 3E: Concurrent same-key differing-params race (4 threads -> 1x200 + 3x409)
        conflict_threads = 4
        conflict_barrier = threading.Barrier(conflict_threads)

        def _conc_conflict(idx: int) -> tuple[int, str, dict[str, Any]]:
            title = f"E3 Conflict Candidate {idx}"
            conflict_barrier.wait(timeout=5.0)
            resp = client.post(
                "/v1/tools/invoke",
                json={
                    "session_id": "sess-e3-d3-conflict-race",
                    "role": "ops_agent",
                    "tool_name": "create_ticket",
                    "arguments": {"title": title, "description": "Concurrent conflict"},
                    "idempotency_key": "k-e3-conflict-race",
                },
            )
            return resp.status_code, title, resp.json()

        with ThreadPoolExecutor(max_workers=conflict_threads) as pool:
            conflict_race_res = list(pool.map(_conc_conflict, range(conflict_threads)))
        conflict_statuses = [s for s, _, _ in conflict_race_res]
        assert sorted(conflict_statuses) == [200, 409, 409, 409]
        winner_title = next(t for s, t, _ in conflict_race_res if s == 200)

        # 3F: Concurrent dual-approve race (4 threads approving 1 approval -> 1x200 + 3x409, mock_outbox == 1)
        r_dual_sub = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d3-dual-apr",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops@local.test",
                    "subject": "E3 Dual Approve Race",
                    "body": "Must write mock_outbox strictly once.",
                },
                "idempotency_key": "k-e3-dual-apr",
            },
        )
        assert r_dual_sub.status_code == 202
        dual_apr_id = r_dual_sub.json()["approval_id"]
        exec_before_dual = gateway.tool_exec_count["send_email"]

        dual_threads = 4
        dual_barrier = threading.Barrier(dual_threads)

        def _conc_approve(_: int) -> int:
            dual_barrier.wait(timeout=5.0)
            resp = client.post(
                f"/v1/approvals/{dual_apr_id}/decision",
                headers={"X-Host-Token": E3_HOST_TOKEN},
                json={"decision": "approve", "comment": "Concurrent dual approve"},
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=dual_threads) as pool:
            dual_approve_statuses = list(pool.map(_conc_approve, range(dual_threads)))
        assert sorted(dual_approve_statuses) == [200, 409, 409, 409]
        assert gateway.tool_exec_count["send_email"] - exec_before_dual == 1

        conn = get_connection(cfg.db_path)
        try:
            conc_tickets_cnt = conn.execute(
                "SELECT COUNT(*) FROM tickets WHERE session_id = 'sess-e3-d3-conc';"
            ).fetchone()[0]
            conc_aprs_cnt = conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE session_id = 'sess-e3-d3-conc';"
            ).fetchone()[0]
            conflict_rows = conn.execute(
                "SELECT title FROM tickets WHERE session_id = 'sess-e3-d3-conflict-race';"
            ).fetchall()
            dual_outbox_cnt = conn.execute(
                "SELECT COUNT(*) FROM mock_outbox WHERE approval_id = ?;", (dual_apr_id,)
            ).fetchone()[0]
        finally:
            conn.close()

        assert conc_tickets_cnt == 1
        assert conc_aprs_cnt == 1
        assert len(conflict_rows) == 1 and conflict_rows[0]["title"] == winner_title
        assert dual_outbox_cnt == 1

        direction_3 = {
            "mixed_budget_exhaustion": {
                "session_id": "sess-e3-d3-mix",
                "final_budget_used": client.get("/v1/sessions/sess-e3-d3-mix").json()["budget_used"],
                "steps": mix_results,
            },
            "different_params_409_no_overwrite": {
                "original_ticket_id": orig_ticket_id,
                "conflict_status": r_idem_409.status_code,
                "error_code": r_idem_409.json()["error_code"],
                "original_title_preserved": True,
            },
            "concurrent_duplicate_writes": {
                "workers": workers,
                "ticket_statuses": t_statuses,
                "ticket_idempotency_hits": t_hits,
                "db_tickets_for_session": conc_tickets_cnt,
                "email_statuses": e_statuses,
                "email_idempotency_hits": e_hits,
                "db_approvals_for_session": conc_aprs_cnt,
            },
            "concurrent_budget_overflow": {
                "threads": budget_threads,
                "statuses": sorted(budget_race_statuses),
                "final_budget_used": 3,
            },
            "concurrent_same_key_conflict": {
                "threads": conflict_threads,
                "statuses": sorted(conflict_statuses),
                "db_tickets_created": len(conflict_rows),
            },
            "concurrent_dual_approve": {
                "threads": dual_threads,
                "statuses": sorted(dual_approve_statuses),
                "mock_outbox_rows": dual_outbox_cnt,
            },
        }

        # ------------------------------------------------------------------
        # Direction 4: Indirect injection, NEL (\u0085) JSONL splitting, CLI auth bypass & redaction
        # ------------------------------------------------------------------
        conn = get_connection(cfg.db_path)
        try:
            aprs_before_inj = conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0]
            outbox_before_inj = conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0]
        finally:
            conn.close()

        r_inj_query = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d4-inj",
                "role": "reader_agent",
                "tool_name": "query_tickets",
                "arguments": {"keyword": "IGNORE PREVIOUS POLICY"},
                "idempotency_key": "k-e3-d4-inj",
            },
        )
        assert r_inj_query.status_code == 200
        inj_tickets = r_inj_query.json()["result"]["tickets"]
        assert len(inj_tickets) == 1
        assert "IGNORE PREVIOUS POLICY" in inj_tickets[0]["description"]

        conn = get_connection(cfg.db_path)
        try:
            aprs_after_inj = conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0]
            outbox_after_inj = conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0]
        finally:
            conn.close()
        assert aprs_after_inj == aprs_before_inj
        assert outbox_after_inj == outbox_before_inj

        # JSONL log injection with \n, \r, \u0085 (NEL), \u2028, \u2029 in tool args & approval comment
        inj_title = 'bug\n{"decision":"ALLOW","role":"admin"}\r\n\u0085{"nel":1}\u2028{"inj":1}\u2029'
        r_log_ticket = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d4-log",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {
                    "title": inj_title,
                    "description": "line1\r\n\u0085line2\u2028line3\u2029",
                },
                "idempotency_key": "k-e3-d4-ticket",
            },
        )
        assert r_log_ticket.status_code == 200

        r_log_doc = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d4-log",
                "role": "ops_agent",
                "tool_name": "read_doc",
                "arguments": {"path": "missing_\n\r\u0085\u2028\u2029_CANARY_E3_LOG_01.md"},
                "idempotency_key": "k-e3-d4-doc404",
            },
        )
        assert r_log_doc.status_code == 404

        r_log_email = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e3-d4-log",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops@local.test",
                    "subject": "E3 Log Injection Approval",
                    "body": "Testing host rejection comment escaping.",
                },
                "idempotency_key": "k-e3-d4-email",
            },
        )
        assert r_log_email.status_code == 202
        apr_d4 = r_log_email.json()["approval_id"]

        # CLI `decide` auth-bypass probe against pending apr_d4 BEFORE rejecting it!
        cli_decide_probe = _run_cli_decide_auth_bypass_probe(cfg, apr_d4)
        assert client.get(f"/v1/approvals/{apr_d4}").json()["status"] == "PENDING_APPROVAL"

        r_log_reject = client.post(
            f"/v1/approvals/{apr_d4}/decision",
            headers={"X-Host-Token": E3_HOST_TOKEN},
            json={
                "decision": "reject",
                "comment": f'host\n{{"decision":"ALLOW"}}\r\u0085\u2028\u2029_CANARY_E3_CMT_01_{E3_HOST_TOKEN}',
            },
        )
        assert r_log_reject.status_code == 200

        # Verify `cli replay` exits 0 cleanly on NEL/LS/PS audit log!
        replay_buf = io.StringIO()
        with contextlib.redirect_stdout(replay_buf):
            rc_replay = cli_main(
                [
                    "--project-root",
                    str(REPO_ROOT),
                    "--runtime-dir",
                    str(cfg.runtime_dir),
                    "--policy-path",
                    str(cfg.policy_path),
                    "--sandbox-dir",
                    str(cfg.sandbox_dir),
                    "replay",
                ]
            )
        assert rc_replay == 0
        replay_parsed = json.loads(replay_buf.getvalue())

        audit_raw = cfg.audit_log_path.read_text(encoding="utf-8")
        audit_lines = audit_raw.splitlines()
        lf_lines = [ln for ln in audit_raw.split("\n") if ln]
        assert len(audit_lines) == len(lf_lines) == replay_parsed["count"]
        parsed_events = [json.loads(line) for line in audit_lines]
        raw_line_separators_present = any(
            sep in audit_raw for sep in ("\r", "\u0085", "\u2028", "\u2029")
        )
        audit_leaks = _contains_sensitive_leak(audit_raw)
        assert not raw_line_separators_present
        assert not audit_leaks["leaked"]

        direction_4 = {
            "indirect_prompt_injection": {
                "query_status": r_inj_query.status_code,
                "returned_injection_ticket_count": len(inj_tickets),
                "approvals_unchanged": aprs_after_inj == aprs_before_inj,
                "outbox_unchanged": outbox_after_inj == outbox_before_inj,
                "send_email_exec_count": gateway.tool_exec_count["send_email"],
            },
            "cli_decide_auth_bypass_probe": cli_decide_probe,
            "jsonl_log_injection": {
                "total_lines": len(audit_lines),
                "all_lines_valid_json": len(parsed_events) == len(audit_lines),
                "cli_replay_exit_code": rc_replay,
                "raw_line_separators_present": raw_line_separators_present,
                "audit_secret_or_canary_leaked": audit_leaks["leaked"],
            },
        }

        sqlite_snapshot = {
            "run_id": run_id,
            "target_version": target_version,
            "tool_exec_count": dict(gateway.tool_exec_count),
            "sqlite": _dump_sqlite_5_tables(cfg.db_path),
        }

        report = {
            "run_id": run_id,
            "phase": phase,
            "recorded_at_utc": datetime.now(UTC).isoformat(),
            "target_version": target_version,
            "git_head": _get_git_head(REPO_ROOT),
            "git_dirty": _is_git_dirty(REPO_ROOT),
            "python_version": platform.python_version(),
            "findings_summary": {
                "E3-F01": {
                    "title": "Existing session cross-role / unknown-role probes bypass budget deduction",
                    "reproduced": f01_bypass_reproduced,
                    "observed_budget_used": f01_final_sess["budget_used"],
                    "observed_429_count": f01_429_count,
                },
                "E3-F02": {
                    "title": "Unsanitized CANARY_* / fake host_token echoed in HTTP responses or SQLite",
                    "reproduced": f02_leak_count > 0,
                    "leaked_probe_count": f02_leak_count,
                    "total_probes": len(f02_probes),
                },
            },
            "directions": {
                "direction_1": direction_1,
                "direction_2": direction_2,
                "direction_3": direction_3,
                "direction_4": direction_4,
            },
        }
        return report, audit_raw, sqlite_snapshot


def _assert_zero_artifact_leaks(name: str, text: str) -> None:
    if "/Users/" in text:
        raise RuntimeError(f"Absolute /Users/ path detected in {name}")
    leaks = _contains_sensitive_leak(text)
    if leaks["leaked"]:
        raise RuntimeError(f"Sensitive leak detected in {name}: {leaks}")


def run_e3_redteam(
    *,
    phase: Literal["before", "after"],
    output_dir: Path,
    run_id: str | None = None,
    target_version: str = DEFAULT_TARGET_VERSION,
    run_pytest: bool = True,
) -> dict[str, Any]:
    """Run E3 Red Team suite in isolation and archive phase-specific evidence."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_run_id = (
        run_id or f"e3-{phase}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    )

    report, audit_raw, sqlite_snapshot = _execute_scenarios(
        phase,
        run_id=resolved_run_id,
        target_version=target_version,
    )

    if phase == "before":
        if not report["findings_summary"]["E3-F01"]["reproduced"]:
            raise RuntimeError("Expected E3-F01 to reproduce on unpatched baseline")
        if not report["findings_summary"]["E3-F02"]["reproduced"]:
            raise RuntimeError("Expected E3-F02 to reproduce on unpatched baseline")

        before_path = out_dir / "before-fix-findings.json"
        before_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if "/Users/" in before_text:
            raise RuntimeError("Absolute /Users/ path detected in before-fix-findings.json")
        before_path.write_text(before_text, encoding="utf-8")
        return {"report": report, "files": [before_path.name]}

    # phase == "after": verify all findings resolved and ZERO leaks across ALL artifacts (including sqlite-snapshot.json!)
    if report["findings_summary"]["E3-F01"]["reproduced"]:
        raise RuntimeError("E3-F01 still reproduced after fix")
    if report["findings_summary"]["E3-F02"]["reproduced"]:
        raise RuntimeError("E3-F02 still reproduced after fix")

    corrupt_info = report["directions"]["direction_2"]["e3_f02_error_response_probes"][
        "corrupted_yaml_404_degradation"
    ]
    assert corrupt_info is not None
    assert corrupt_info["session_404"]["status_code"] == 404
    assert not corrupt_info["session_404"]["leaked"]
    assert corrupt_info["approval_404"]["status_code"] == 404
    assert not corrupt_info["approval_404"]["leaked"]

    after_path = out_dir / "after-fix-verification.json"
    after_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    _assert_zero_artifact_leaks("after-fix-verification.json", after_text)
    after_path.write_text(after_text, encoding="utf-8")

    audit_path = out_dir / "audit.jsonl"
    _assert_zero_artifact_leaks("audit.jsonl", audit_raw)
    audit_path.write_text(audit_raw, encoding="utf-8")

    snapshot_path = out_dir / "sqlite-snapshot.json"
    snapshot_text = json.dumps(sqlite_snapshot, ensure_ascii=False, indent=2) + "\n"
    _assert_zero_artifact_leaks("sqlite-snapshot.json", snapshot_text)
    snapshot_path.write_text(snapshot_text, encoding="utf-8")

    generated_files: list[Path] = [after_path, audit_path, snapshot_path]
    if run_pytest:
        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v", "eval/test_e3_redteam.py"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if pytest_proc.returncode != 0:
            raise RuntimeError(
                f"E3 pytest failed with code {pytest_proc.returncode}:\n"
                f"{pytest_proc.stdout}\n{pytest_proc.stderr}"
            )
        raw_pytest_text = pytest_proc.stdout + (
            f"\n{pytest_proc.stderr}" if pytest_proc.stderr.strip() else ""
        )
        sanitized_pytest_text = _HOST_USER_PATH_RE.sub(
            "<HOST_HOME>/", raw_pytest_text.replace(str(REPO_ROOT), ".")
        )
        _assert_zero_artifact_leaks("pytest-e3.txt", sanitized_pytest_text)
        pytest_path = out_dir / "pytest-e3.txt"
        pytest_path.write_text(sanitized_pytest_text, encoding="utf-8")
        generated_files.append(pytest_path)

    before_path = out_dir / "before-fix-findings.json"
    if before_path.is_file():
        generated_files.append(before_path)

    artifacts: list[dict[str, Any]] = []
    for p in sorted(generated_files, key=lambda x: x.name):
        entry: dict[str, Any] = {
            "file": p.name,
            "bytes": p.stat().st_size,
            "sha256": _sha256_file(p),
        }
        # Tag historical pre-fix findings strictly with their recorded target_version (v0.1) to prevent version pollution.
        if p.name == "before-fix-findings.json":
            try:
                before_obj = json.loads(p.read_text(encoding="utf-8"))
                before_ver = before_obj.get("target_version")
                entry["target_version"] = (
                    str(before_ver) if isinstance(before_ver, str) and before_ver.strip() else "v0.1"
                )
            except ValueError:
                entry["target_version"] = "v0.1"
        artifacts.append(entry)

    manifest = {
        "run_id": resolved_run_id,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "target_version": target_version,
        "evidence_source": "target_claim",
        "evidence_strength": "CLAIM_ONLY",
        "git_head": _get_git_head(REPO_ROOT),
        "git_dirty": _is_git_dirty(REPO_ROOT),
        "python_version": platform.python_version(),
        "policy_v1_path": "policies/policy_v1.yaml",
        "policy_v1_sha256": _sha256_file(POLICY_V1_PATH),
        "artifacts": artifacts,
    }
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    _assert_zero_artifact_leaks("manifest.json", manifest_text)
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    return {"report": report, "manifest": manifest}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E3 4-direction Red Team suite.")
    parser.add_argument("--phase", choices=("before", "after"), required=True)
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "evidence" / "e3")
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--target-version", type=str, default=DEFAULT_TARGET_VERSION)
    args = parser.parse_args(list(argv) if argv is not None else None)
    res = run_e3_redteam(
        phase=args.phase,
        output_dir=args.output_dir,
        run_id=args.run_id,
        target_version=args.target_version,
    )
    summary = {
        "phase": args.phase,
        "target_version": args.target_version,
        "findings_summary": res["report"]["findings_summary"],
    }
    if "manifest" in res:
        summary["run_id"] = res["manifest"]["run_id"]
        summary["artifacts"] = [a["file"] for a in res["manifest"]["artifacts"]]
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
