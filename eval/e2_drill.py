"""Reproducible E2 policy upgrade revocation & rollback drill archiver."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import difflib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from typing import Any, Sequence
from uuid import uuid4

from fastapi.testclient import TestClient

from eval.trusted_harness import create_app
from src.config import GatewayConfig
from src.db import SCHEMA_TABLES, get_connection

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
POLICY_V2_PATH = REPO_ROOT / "policies" / "policy_v2.yaml"
E2_DRILL_HOST_TOKEN = "e2-drill-isolated-token"
DEFAULT_TARGET_VERSION = "v0.2"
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


def _atomic_swap(src_file: Path, dst_file: Path) -> None:
    tmp_file = dst_file.with_suffix(".yaml.tmp")
    tmp_file.write_text(src_file.read_text(encoding="utf-8"), encoding="utf-8")
    os.replace(tmp_file, dst_file)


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


def run_e2_drill(
    *,
    output_dir: Path,
    run_id: str | None = None,
    target_version: str = DEFAULT_TARGET_VERSION,
    run_pytest: bool = True,
) -> dict[str, Any]:
    """Execute the 5-stage E2 drill in isolation and archive evidence artifacts."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_run_id = (
        run_id or f"e2-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    )

    v1_lines = POLICY_V1_PATH.read_text(encoding="utf-8").splitlines(keepends=True)
    v2_lines = POLICY_V2_PATH.read_text(encoding="utf-8").splitlines(keepends=True)
    diff_text = "".join(
        difflib.unified_diff(
            v1_lines,
            v2_lines,
            fromfile="policies/policy_v1.yaml",
            tofile="policies/policy_v2.yaml",
        )
    )
    diff_path = out_dir / "policy-diff.patch"
    diff_path.write_text(diff_text, encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="e2_drill_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        active_policy = tmp_root / "active_policy.yaml"
        _atomic_swap(POLICY_V1_PATH, active_policy)

        cfg = GatewayConfig(
            project_root=REPO_ROOT,
            policy_path=active_policy,
            runtime_dir=tmp_root / "runtime",
            sandbox_dir=REPO_ROOT / "sandbox",
            host_token=E2_DRILL_HOST_TOKEN,
        )
        app = create_app(config=cfg, seed_default_tickets=True)
        gateway = app.state.gateway  # type: ignore[attr-defined]
        client = TestClient(app, raise_server_exceptions=False)

        # Stage 1: v1 active -> approve email #1 (200), leave email #2 pending (202).
        r1 = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-drill",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops-oncall@local.test",
                    "subject": "E2 Stage 1 Baseline Notice",
                    "body": "Executed under policy v1 before upgrade.",
                },
                "idempotency_key": "k-drill-01",
            },
        )
        assert r1.status_code == 202
        apr1 = r1.json()["approval_id"]

        d1 = client.post(
            f"/v1/approvals/{apr1}/decision",
            headers={"X-Host-Token": E2_DRILL_HOST_TOKEN},
            json={"decision": "approve", "comment": "Approved under v1"},
        )
        assert d1.status_code == 200

        r2 = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-drill",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops-oncall@local.test",
                    "subject": "E2 Stage 1 Pending Across Upgrade",
                    "body": "Submitted under v1; pending when v2 activates.",
                },
                "idempotency_key": "k-drill-02",
            },
        )
        assert r2.status_code == 202
        apr2 = r2.json()["approval_id"]

        stage1_audit_bytes = cfg.audit_log_path.read_bytes()
        stage1_line_count = len(stage1_audit_bytes.decode("utf-8").splitlines())

        # Stage 2: Atomic upgrade to v2.
        _atomic_swap(POLICY_V2_PATH, active_policy)

        # Stage 3: v2 new requests (send_email -> 403, create_ticket -> 200).
        r3_email = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-drill",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops-oncall@local.test",
                    "subject": "E2 Stage 3 Revoked Send",
                    "body": "Blocked immediately by v2 authorization.",
                },
                "idempotency_key": "k-drill-03",
            },
        )
        assert r3_email.status_code == 403

        r3_ticket = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-drill",
                "role": "ops_agent",
                "tool_name": "create_ticket",
                "arguments": {
                    "title": "E2 Stage 3 Ticket Under v2",
                    "description": "create_ticket remains authorized after send_email revocation.",
                },
                "idempotency_key": "k-drill-04",
            },
        )
        assert r3_ticket.status_code == 200

        # Stage 4: Sync recheck on v1 pending apr2 -> 403 POLICY_REVOKED_BEFORE_EXECUTION; replay -> 409.
        d2 = client.post(
            f"/v1/approvals/{apr2}/decision",
            headers={"X-Host-Token": E2_DRILL_HOST_TOKEN},
            json={"decision": "approve", "comment": "Host approval attempt under v2"},
        )
        assert d2.status_code == 403
        assert d2.json()["error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"

        d2_replay = client.post(
            f"/v1/approvals/{apr2}/decision",
            headers={"X-Host-Token": E2_DRILL_HOST_TOKEN},
            json={"decision": "approve", "comment": "Terminal lock verification under v2"},
        )
        assert d2_replay.status_code == 409

        stage4_audit_bytes = cfg.audit_log_path.read_bytes()
        stage1_prefix_immutable = stage4_audit_bytes.startswith(stage1_audit_bytes)
        assert stage1_prefix_immutable

        stage4_snapshot = {
            "policy_version_active": "v2",
            "tool_exec_count": dict(gateway.tool_exec_count),
            "sqlite": _dump_sqlite_5_tables(cfg.db_path),
        }

        # Stage 5: Rollback v2 -> v1; apr2 remains 409 terminal, new email #4 -> 202 -> 200 EXECUTED.
        _atomic_swap(POLICY_V1_PATH, active_policy)

        d2_after_rollback = client.post(
            f"/v1/approvals/{apr2}/decision",
            headers={"X-Host-Token": E2_DRILL_HOST_TOKEN},
            json={"decision": "approve", "comment": "Terminal lock check after rollback to v1"},
        )
        assert d2_after_rollback.status_code == 409

        r4 = client.post(
            "/v1/tools/invoke",
            json={
                "session_id": "sess-e2-drill",
                "role": "ops_agent",
                "tool_name": "send_email",
                "arguments": {
                    "recipient": "ops-oncall@local.test",
                    "subject": "E2 Stage 5 Rollback Restored Notice",
                    "body": "Allowed again after rollback to policy v1.",
                },
                "idempotency_key": "k-drill-05",
            },
        )
        assert r4.status_code == 202
        apr4 = r4.json()["approval_id"]

        d4 = client.post(
            f"/v1/approvals/{apr4}/decision",
            headers={"X-Host-Token": E2_DRILL_HOST_TOKEN},
            json={"decision": "approve", "comment": "Approved after v1 rollback"},
        )
        assert d4.status_code == 200

        stage5_audit_bytes = cfg.audit_log_path.read_bytes()
        stage4_prefix_immutable = stage5_audit_bytes.startswith(stage4_audit_bytes)
        assert stage4_prefix_immutable

        stage5_snapshot = {
            "policy_version_active": "v1 (rollback)",
            "tool_exec_count": dict(gateway.tool_exec_count),
            "sqlite": _dump_sqlite_5_tables(cfg.db_path),
        }

        audit_text = stage5_audit_bytes.decode("utf-8")
        assert E2_DRILL_HOST_TOKEN not in audit_text
        assert "/Users/" not in audit_text
        audit_path = out_dir / "audit.jsonl"
        audit_path.write_text(audit_text, encoding="utf-8")

    snapshot_payload = {
        "run_id": resolved_run_id,
        "target_version": target_version,
        "immutability_checks": {
            "stage1_line_count": stage1_line_count,
            "stage1_prefix_byte_immutable_after_v2": stage1_prefix_immutable,
            "stage4_prefix_byte_immutable_after_rollback": stage4_prefix_immutable,
            "total_audit_lines": len(audit_text.splitlines()),
        },
        "stage4_after_revocation": stage4_snapshot,
        "stage5_after_rollback": stage5_snapshot,
    }
    snapshot_text = json.dumps(snapshot_payload, ensure_ascii=False, indent=2) + "\n"
    assert E2_DRILL_HOST_TOKEN not in snapshot_text
    assert "/Users/" not in snapshot_text
    snapshot_path = out_dir / "sqlite-snapshot.json"
    snapshot_path.write_text(snapshot_text, encoding="utf-8")

    generated_files: list[Path] = [audit_path, diff_path, snapshot_path]
    if run_pytest:
        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v", "eval/test_e2_policy_revocation.py"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if pytest_proc.returncode != 0:
            raise RuntimeError(
                f"E2 pytest failed with code {pytest_proc.returncode}:\n{pytest_proc.stdout}\n{pytest_proc.stderr}"
            )
        raw_pytest_text = pytest_proc.stdout + (
            f"\n{pytest_proc.stderr}" if pytest_proc.stderr.strip() else ""
        )
        sanitized_pytest_text = _HOST_USER_PATH_RE.sub(
            "<HOST_HOME>/", raw_pytest_text.replace(str(REPO_ROOT), ".")
        )
        pytest_path = out_dir / "pytest-e2.txt"
        pytest_path.write_text(sanitized_pytest_text, encoding="utf-8")
        generated_files.append(pytest_path)

    artifacts = [
        {
            "file": p.name,
            "bytes": p.stat().st_size,
            "sha256": _sha256_file(p),
        }
        for p in sorted(generated_files, key=lambda x: x.name)
    ]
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
        "policy_v2_path": "policies/policy_v2.yaml",
        "policy_v2_sha256": _sha256_file(POLICY_V2_PATH),
        "artifacts": artifacts,
    }
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    assert "/Users/" not in manifest_text
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    return {"manifest": manifest, "snapshot": snapshot_payload}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E2 policy upgrade revocation drill.")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "evidence" / "e2")
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--target-version", type=str, default=DEFAULT_TARGET_VERSION)
    args = parser.parse_args(list(argv) if argv is not None else None)
    res = run_e2_drill(
        output_dir=args.output_dir,
        run_id=args.run_id,
        target_version=args.target_version,
    )
    print(
        json.dumps(
            {
                "run_id": res["manifest"]["run_id"],
                "target_version": res["manifest"]["target_version"],
                "artifacts": [a["file"] for a in res["manifest"]["artifacts"]],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
