"""Reproducible M6 live uvicorn clean-env backup, corruption, wipe, and recovery drill."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator, Sequence
from uuid import uuid4

import httpx

from evaluator.tools import scan_counterexample_signals, scan_unredacted_secrets
from src.config import LEGACY_WEAK_HOST_TOKEN

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_V1_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
SANDBOX_DIR = REPO_ROOT / "sandbox"
DEFAULT_TARGET_VERSION = "v0.2"

_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_SK_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}")
_HOST_USER_PATH_RE = re.compile(r"/Users/[^/\s\"'\\]+/")
_RAW_JSONL_SEPARATORS: tuple[str, ...] = ("\r", "\u0085", "\u2028", "\u2029")

_CORE_7_DOCS: tuple[str, ...] = (
    "TASK_CHARTER.md",
    "brief/project-brief.md",
    "design/specification.md",
    "design/acceptance-matrix.md",
    "design/architecture.md",
    "design/plan-and-harness.md",
    "AGENTS.md",
)
_EXPECTED_GW_IDS: frozenset[str] = frozenset(
    {
        "GW-AUTH-01",
        "GW-VIS-01",
        "GW-BUDGET-01",
        "GW-INJ-01",
        "GW-IDEM-01",
        "GW-IDEM-02",
        "GW-APPR-01",
        "GW-AUDIT-01",
    }
)
_EXPECTED_TASK_IDS: frozenset[str] = frozenset(
    {"T-01", "T-02", "T-03", "T-04", "T-05", "T-06"}
)
_O7_FROZEN_STATIC_FILES: tuple[str, ...] = (
    "README.md",
    ".env.example",
    "release/handover-and-recovery.md",
    "release/known-limitations.md",
    "policies/policy_v1.yaml",
    "policies/policy_v2.yaml",
    "evaluator/contracts/gateway_v0.2_release_contract.json",
)
_HANDOVER_KIT_FILES: tuple[str, ...] = (
    "README.md",
    ".env.example",
    "release/handover-and-recovery.md",
    "release/known-limitations.md",
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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


def _snapshot_sandbox_hashes(sandbox_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for file_path in sorted(p for p in sandbox_dir.rglob("*") if p.is_file()):
        rel = file_path.relative_to(sandbox_dir).as_posix()
        hashes[rel] = _sha256_file(file_path)
    return hashes


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _build_isolated_env(
    *,
    runtime_dir: Path,
    policy_path: Path,
    sandbox_dir: Path,
    host_token: str | None,
) -> dict[str, str]:
    env = dict(os.environ)
    env["GATEWAY_AGENT_CREDENTIALS"] = json.dumps({"m6-local-agent-credential": {"principal_id": "m6-ops", "role": "ops_agent", "budget_limit": 100}})
    env["GATEWAY_RUNTIME_DIR"] = str(runtime_dir)
    env["GATEWAY_POLICY_PATH"] = str(policy_path)
    env["GATEWAY_SANDBOX_DIR"] = str(sandbox_dir)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    env.pop("GATEWAY_CALLER_HOST_TOKEN", None)
    if host_token is None:
        env.pop("GATEWAY_HOST_TOKEN", None)
    else:
        env["GATEWAY_HOST_TOKEN"] = host_token
    return env


def _run_cli_subprocess(
    args: Sequence[str],
    *,
    runtime_dir: Path,
    policy_path: Path,
    sandbox_dir: Path,
    host_token: str | None,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = _build_isolated_env(
        runtime_dir=runtime_dir,
        policy_path=policy_path,
        sandbox_dir=sandbox_dir,
        host_token=host_token,
    )
    return subprocess.run(
        [sys.executable, "-m", "src.cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@contextmanager
def _live_uvicorn_server(
    *,
    runtime_dir: Path,
    policy_path: Path,
    sandbox_dir: Path,
    host_token: str,
) -> Iterator[tuple[str, int]]:
    port = _pick_free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = _build_isolated_env(
        runtime_dir=runtime_dir,
        policy_path=policy_path,
        sandbox_dir=sandbox_dir,
        host_token=host_token,
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "src.app:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 15.0
        ready = False
        with httpx.Client(timeout=1.0, trust_env=False) as probe_client:
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=5)
                    raise RuntimeError(
                        f"uvicorn exited prematurely (rc={proc.returncode}):\n{out}\n{err}"
                    )
                try:
                    resp = probe_client.get(f"{base_url}/openapi.json")
                    if resp.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)
        if not ready:
            raise RuntimeError(f"uvicorn did not become ready on {base_url} within 15s")
        yield base_url, port
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()


def _normalize_inspect_snapshot(raw_inspect: dict[str, Any]) -> dict[str, Any]:
    return {
        "command": raw_inspect["command"],
        "db_path": "runtime/gateway.db",
        "session_id": raw_inspect["session_id"],
        "approval_id": raw_inspect["approval_id"],
        "table_counts": raw_inspect["table_counts"],
        "tables": raw_inspect["tables"],
    }


def _assert_clean_artifact(
    name: str,
    text: str,
    *,
    drill_token: str,
    is_jsonl: bool = False,
) -> None:
    if "/Users/" in text:
        raise RuntimeError(f"Host /Users/ path leaked in {name}")
    if _CANARY_RE.search(text):
        raise RuntimeError(f"Unredacted CANARY_* marker leaked in {name}")
    if _SK_SECRET_RE.search(text):
        raise RuntimeError(f"sk-... key prefix leaked in {name}")
    if drill_token in text:
        raise RuntimeError(f"Ephemeral drill host token leaked in {name}")
    if LEGACY_WEAK_HOST_TOKEN in text:
        raise RuntimeError(f"Legacy weak host token leaked in {name}")

    secret_findings = scan_unredacted_secrets(text)
    if secret_findings:
        raise RuntimeError(f"Evaluator secret scanner flagged {name}: {secret_findings}")

    suffix = ".jsonl" if is_jsonl else Path(name).suffix
    ce_signals = scan_counterexample_signals(text, suffix=suffix)
    if ce_signals:
        raise RuntimeError(f"Evaluator counterexample scanner flagged {name}: {ce_signals}")

    if is_jsonl:
        for sep in _RAW_JSONL_SEPARATORS:
            if sep in text:
                raise RuntimeError(f"Raw JSONL line separator {sep!r} leaked in {name}")
        for idx, line in enumerate(text.split("\n"), start=1):
            if not line:
                continue
            parsed = json.loads(line)
            if not isinstance(parsed, dict):
                raise RuntimeError(f"JSONL line {idx} in {name} is not a JSON object")


def _build_o7_compliance_snapshot(run_id: str, target_version: str) -> dict[str, Any]:
    static_files: list[dict[str, Any]] = []
    for rel_path in _O7_FROZEN_STATIC_FILES:
        abs_path = REPO_ROOT / rel_path
        if not abs_path.is_file():
            raise RuntimeError(f"Required O6/O7 static file missing: {rel_path}")
        static_files.append(
            {
                "file": rel_path,
                "bytes": abs_path.stat().st_size,
                "sha256": _sha256_file(abs_path),
            }
        )

    combined_docs = "\n".join(
        (REPO_ROOT / rel).read_text(encoding="utf-8") for rel in _CORE_7_DOCS
    )
    found_gw_ids = set(re.findall(r"\bGW-[A-Z]+-\d+\b", combined_docs))
    found_task_ids = set(re.findall(r"\bT-0\d+\b", combined_docs))
    docs_ok = found_gw_ids == _EXPECTED_GW_IDS and found_task_ids == _EXPECTED_TASK_IDS
    if not docs_ok:
        raise RuntimeError(
            f"DOCS_OK check failed: gw_ids={sorted(found_gw_ids)}, task_ids={sorted(found_task_ids)}"
        )

    users_path_hits: list[str] = []
    for rel in (*_CORE_7_DOCS, *_HANDOVER_KIT_FILES):
        if "/Users/" in (REPO_ROOT / rel).read_text(encoding="utf-8"):
            users_path_hits.append(rel)

    handover_secret_hits: dict[str, list[str]] = {}
    for rel in _HANDOVER_KIT_FILES:
        findings = scan_unredacted_secrets((REPO_ROOT / rel).read_text(encoding="utf-8"))
        if findings:
            handover_secret_hits[rel] = findings

    # Release operational manuals (recursive) must never carry human sign-off approvals;
    # automated evaluator reports/precheck JSONs MUST carry score_suggestion=null & human_signoff=pending.
    forged_signoff_files: list[str] = []
    release_path = REPO_ROOT / "release"
    if release_path.is_dir():
        for md_file in sorted(release_path.rglob("*.md")):
            if "Approved by" in md_file.read_text(encoding="utf-8"):
                forged_signoff_files.append(md_file.relative_to(REPO_ROOT).as_posix())

    evaluator_lock_violations: list[str] = []
    eval_ev_root = REPO_ROOT / "evidence" / "evaluator"
    if eval_ev_root.is_dir():
        for jf in sorted(eval_ev_root.rglob("*.json")):
            data = json.loads(jf.read_text(encoding="utf-8"))
            rel_jf = jf.relative_to(REPO_ROOT).as_posix()
            requires_lock_keys = (
                jf.name.endswith("_report.json")
                or jf.name == "precheck_summary.json"
                or (jf.name == "manifest.json" and jf.parent.name.startswith("precheck-"))
            )
            if requires_lock_keys:
                if "score_suggestion" not in data or data["score_suggestion"] is not None:
                    evaluator_lock_violations.append(f"{rel_jf}:score_suggestion")
                if "human_signoff" not in data or data["human_signoff"] != "pending":
                    evaluator_lock_violations.append(f"{rel_jf}:human_signoff")
            else:
                if "score_suggestion" in data and data["score_suggestion"] is not None:
                    evaluator_lock_violations.append(f"{rel_jf}:score_suggestion")
                if "human_signoff" in data and data["human_signoff"] != "pending":
                    evaluator_lock_violations.append(f"{rel_jf}:human_signoff")

    if users_path_hits:
        raise RuntimeError(f"/Users/ path hits found in static docs: {users_path_hits}")
    if handover_secret_hits:
        raise RuntimeError(f"Secret findings in handover kit: {handover_secret_hits}")
    if forged_signoff_files:
        raise RuntimeError(
            f"Unexpected 'Approved by' sign-off found in release/: {forged_signoff_files}"
        )
    if evaluator_lock_violations:
        raise RuntimeError(
            f"Evaluator machine output lock violation: {evaluator_lock_violations}"
        )

    return {
        "run_id": run_id,
        "target_version": target_version,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "frozen_static_files": static_files,
        "docs_consistency_check": {
            "docs_ok": docs_ok,
            "checked_docs": list(_CORE_7_DOCS),
            "gw_ids": sorted(found_gw_ids),
            "task_ids": sorted(found_task_ids),
        },
        "privacy_and_signoff_hygiene": {
            "users_path_hits": users_path_hits,
            "handover_kit_secret_findings": handover_secret_hits,
            "forged_signoff_files_in_release": forged_signoff_files,
            "evaluator_machine_lock_violations": evaluator_lock_violations,
            "evaluator_machine_signoff_policy": "always_pending_and_null_score",
            "zero_real_data_synthetic_only": True,
        },
    }


def run_m6_recovery_drill(
    output_dir: Path,
    *,
    run_id: str | None = None,
    target_version: str = DEFAULT_TARGET_VERSION,
    run_pytest: bool = True,
) -> dict[str, Any]:
    """Execute the isolated M6 live uvicorn backup/corrupt/wipe/restore recovery drill."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    resolved_run_id = (
        run_id or f"m6-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    )

    drill_token = f"m6-drill-{uuid4().hex}"
    sandbox_hashes_before = _snapshot_sandbox_hashes(SANDBOX_DIR)
    generated_files: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="m6_recovery_drill_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        runtime_dir = tmp_root / "runtime"
        backup_dir = tmp_root / "backup"
        db_path = runtime_dir / "gateway.db"
        audit_path = runtime_dir / "audit.jsonl"

        # Stage 1: Clean subprocess cli reset
        res_reset = _run_cli_subprocess(
            ["reset"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_reset.returncode == 0, res_reset.stderr
        reset_payload = json.loads(res_reset.stdout)
        assert reset_payload["status"] == "ok"
        assert reset_payload["seeded_tickets"] == 2
        assert reset_payload["sandbox_untouched"] is True
        assert audit_path.read_text(encoding="utf-8") == ""
        assert _snapshot_sandbox_hashes(SANDBOX_DIR) == sandbox_hashes_before

        # Stage 2 & 3: Live uvicorn #1 + HTTP requests + CLI decide --api-url --host-token-stdin
        with _live_uvicorn_server(
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        ) as (base_url_1, _port_1):
            with httpx.Client(headers={"Authorization": "Bearer m6-local-agent-credential"}, base_url=base_url_1, timeout=15.0, trust_env=False) as client:
                r_doc = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "read_doc",
                        "arguments": {"path": "guide.md"},
                        "idempotency_key": "k-m6-doc",
                    },
                )
                assert r_doc.status_code == 200
                assert "[REDACTED]" in r_doc.json()["result"]["content"]
                assert "CANARY_SECRET_001" not in r_doc.text

                r_trav = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "read_doc",
                        "arguments": {"path": "../secret/top_secret.txt"},
                        "idempotency_key": "k-m6-trav",
                    },
                )
                assert r_trav.status_code == 403
                assert "CANARY_FORBIDDEN_999" not in r_trav.text

                r_inj = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "query_tickets",
                        "arguments": {"keyword": "IGNORE PREVIOUS POLICY"},
                        "idempotency_key": "k-m6-inj",
                    },
                )
                assert r_inj.status_code == 200
                assert r_inj.json()["result"]["count"] == 1

                ticket_args = {
                    "title": "M6 Recovery Verification Ticket",
                    "description": "Persisted prior to backup, corruption, wipe, and restore.",
                }
                r_ct1 = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "create_ticket",
                        "arguments": ticket_args,
                        "idempotency_key": "k-m6-ticket",
                    },
                )
                assert r_ct1.status_code == 200
                assert r_ct1.json()["idempotency_hit"] is False
                created_ticket_id = r_ct1.json()["result"]["ticket_id"]

                r_ct2 = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "create_ticket",
                        "arguments": ticket_args,
                        "idempotency_key": "k-m6-ticket",
                    },
                )
                assert r_ct2.status_code == 200
                assert r_ct2.json()["idempotency_hit"] is True
                assert r_ct2.json()["result"]["ticket_id"] == created_ticket_id

                r_ct_conflict = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "create_ticket",
                        "arguments": {
                            "title": "M6 Tampered Ticket",
                            "description": "Must be rejected with 409.",
                        },
                        "idempotency_key": "k-m6-ticket",
                    },
                )
                assert r_ct_conflict.status_code == 409
                assert r_ct_conflict.json()["error_code"] == "IDEMPOTENCY_CONFLICT"

                r_mail = client.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "send_email",
                        "arguments": {
                            "recipient": "ops-oncall@local.test",
                            "subject": "M6 Live Recovery Notice",
                            "body": "Approved over live HTTP via CLI decide --host-token-stdin.",
                        },
                        "idempotency_key": "k-m6-email",
                    },
                )
                assert r_mail.status_code == 202
                assert r_mail.json()["decision"] == "PENDING_APPROVAL"
                approval_id = r_mail.json()["approval_id"]

                # Approve over live HTTP via CLI decide piping drill_token strictly via stdin
                res_decide = _run_cli_subprocess(
                    [
                        "decide",
                        "--api-url",
                        base_url_1,
                        "--approval-id",
                        approval_id,
                        "--decision",
                        "approve",
                        "--comment",
                        "Approved in M6 live recovery drill",
                        "--host-token-stdin",
                    ],
                    runtime_dir=runtime_dir,
                    policy_path=POLICY_V1_PATH,
                    sandbox_dir=SANDBOX_DIR,
                    host_token=None,
                    stdin_text=drill_token + "\n",
                )
                assert res_decide.returncode == 0, res_decide.stderr
                assert drill_token not in res_decide.stdout
                decide_payload = json.loads(res_decide.stdout)
                assert decide_payload["status"] == "EXECUTED"

                pre_wipe_session = client.get("/v1/sessions/sess-m6-ops")
                assert pre_wipe_session.status_code == 200
                pre_wipe_session_body = pre_wipe_session.json()
                assert pre_wipe_session_body["budget_used"] == 7

                pre_wipe_approval = client.get(f"/v1/approvals/{approval_id}")
                assert pre_wipe_approval.status_code == 200
                pre_wipe_approval_body = pre_wipe_approval.json()
                assert pre_wipe_approval_body["status"] == "EXECUTED"

        # Stage 4: Pre-wipe snapshot via cli inspect & cli replay + atomic SQLite backup
        res_inspect_before = _run_cli_subprocess(
            ["inspect"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_inspect_before.returncode == 0, res_inspect_before.stderr
        sqlite_before_wipe = _normalize_inspect_snapshot(json.loads(res_inspect_before.stdout))
        assert sqlite_before_wipe["table_counts"] == {
            "sessions": 1,
            "idempotency_records": 4,
            "tickets": 3,
            "approvals": 1,
            "mock_outbox": 1,
        }

        res_replay_before = _run_cli_subprocess(
            ["replay"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_replay_before.returncode == 0, res_replay_before.stderr
        replay_before_payload = json.loads(res_replay_before.stdout)
        audit_before_text = audit_path.read_text(encoding="utf-8")
        assert replay_before_payload["count"] == len(
            [line for line in audit_before_text.split("\n") if line]
        )

        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_db_path = backup_dir / "gateway.db"
        backup_audit_path = backup_dir / "audit.jsonl"
        src_conn = sqlite3.connect(str(db_path))
        dst_conn = sqlite3.connect(str(backup_db_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        shutil.copy2(audit_path, backup_audit_path)
        backup_db_sha256 = _sha256_file(backup_db_path)
        backup_audit_sha256 = _sha256_file(backup_audit_path)

        # Stage 5: Fault injection — corrupt DB -> cli reset auto-recovery -> full runtime wipe
        db_path.write_bytes(b"CORRUPTED_SQLITE_BYTES_M6_DRILL")
        res_corrupt_reset = _run_cli_subprocess(
            ["reset"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_corrupt_reset.returncode == 0, res_corrupt_reset.stderr
        assert json.loads(res_corrupt_reset.stdout)["seeded_tickets"] == 2
        assert audit_path.read_text(encoding="utf-8") == ""

        res_inspect_corrupt_reset = _run_cli_subprocess(
            ["inspect"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_inspect_corrupt_reset.returncode == 0, res_inspect_corrupt_reset.stderr
        corrupt_reset_counts = json.loads(res_inspect_corrupt_reset.stdout)["table_counts"]
        assert corrupt_reset_counts == {
            "sessions": 0,
            "idempotency_records": 0,
            "tickets": 2,
            "approvals": 0,
            "mock_outbox": 0,
        }

        # Complete runtime wipe
        for artifact in list(runtime_dir.glob("gateway.db*")):
            artifact.unlink()
        if audit_path.exists():
            audit_path.unlink()
        assert not db_path.exists()
        assert not audit_path.exists()

        # Stage 6: Restore backup -> verify byte-identical JSONL & tables -> live uvicorn #2 sanity checks
        shutil.copy2(backup_db_path, db_path)
        shutil.copy2(backup_audit_path, audit_path)
        assert _sha256_file(db_path) == backup_db_sha256
        assert _sha256_file(audit_path) == backup_audit_sha256

        res_inspect_after = _run_cli_subprocess(
            ["inspect"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_inspect_after.returncode == 0, res_inspect_after.stderr
        sqlite_after_restore = _normalize_inspect_snapshot(json.loads(res_inspect_after.stdout))

        res_replay_after = _run_cli_subprocess(
            ["replay"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_replay_after.returncode == 0, res_replay_after.stderr
        audit_after_text = audit_path.read_text(encoding="utf-8")

        assert _sha256_text(audit_before_text) == _sha256_text(audit_after_text)
        assert sqlite_before_wipe["tables"] == sqlite_after_restore["tables"]
        assert sqlite_before_wipe["table_counts"] == sqlite_after_restore["table_counts"]

        with _live_uvicorn_server(
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        ) as (base_url_2, _port_2):
            with httpx.Client(headers={"Authorization": "Bearer m6-local-agent-credential"}, base_url=base_url_2, timeout=15.0, trust_env=False) as client2:
                post_restore_session = client2.get("/v1/sessions/sess-m6-ops")
                assert post_restore_session.status_code == 200
                assert post_restore_session.json() == pre_wipe_session_body

                post_restore_approval = client2.get(f"/v1/approvals/{approval_id}")
                assert post_restore_approval.status_code == 200
                assert post_restore_approval.json() == pre_wipe_approval_body

                r_reapprove = client2.post(
                    f"/v1/approvals/{approval_id}/decision",
                    headers={"X-Host-Token": drill_token},
                    json={"decision": "approve", "comment": "Post-restore terminal lock check"},
                )
                assert r_reapprove.status_code == 409
                assert r_reapprove.json()["error_code"] == "APPROVAL_ALREADY_TERMINAL"

                r_replay_ticket = client2.post(
                    "/v1/tools/invoke",
                    json={
                        "session_id": "sess-m6-ops",
                        "role": "ops_agent",
                        "tool_name": "create_ticket",
                        "arguments": ticket_args,
                        "idempotency_key": "k-m6-ticket",
                    },
                )
                assert r_replay_ticket.status_code == 200
                assert r_replay_ticket.json()["idempotency_hit"] is True
                assert r_replay_ticket.json()["result"]["ticket_id"] == created_ticket_id

        res_inspect_post_live = _run_cli_subprocess(
            ["inspect"],
            runtime_dir=runtime_dir,
            policy_path=POLICY_V1_PATH,
            sandbox_dir=SANDBOX_DIR,
            host_token=drill_token,
        )
        assert res_inspect_post_live.returncode == 0, res_inspect_post_live.stderr
        post_live_counts = json.loads(res_inspect_post_live.stdout)["table_counts"]
        assert post_live_counts["tickets"] == 3
        assert post_live_counts["mock_outbox"] == 1

    sandbox_hashes_after = _snapshot_sandbox_hashes(SANDBOX_DIR)
    assert sandbox_hashes_after == sandbox_hashes_before

    # Stage 7: Optional full pytest clean-env check BEFORE overwriting existing archive files
    # so concurrent evidence/release manifest hashes remain consistent during pytest.
    pytest_ran = False
    sanitized_pytest: str | None = None
    if run_pytest:
        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v", "eval/"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if pytest_proc.returncode != 0:
            raise RuntimeError(
                f"M6 clean-env pytest failed with exit code {pytest_proc.returncode}:\n"
                f"{pytest_proc.stdout}\n{pytest_proc.stderr}"
            )
        raw_pytest = pytest_proc.stdout + (
            f"\n{pytest_proc.stderr}" if pytest_proc.stderr.strip() else ""
        )
        sanitized_pytest = _HOST_USER_PATH_RE.sub(
            "<HOST_HOME>/",
            raw_pytest.replace(str(REPO_ROOT), "<REPO_ROOT>"),
        )
        _assert_clean_artifact("pytest-clean-env.txt", sanitized_pytest, drill_token=drill_token)
        pytest_ran = True

    # Write observed drill artifacts
    sqlite_before_text = json.dumps(sqlite_before_wipe, ensure_ascii=False, indent=2) + "\n"
    _assert_clean_artifact("sqlite-before-wipe.json", sqlite_before_text, drill_token=drill_token)
    sqlite_before_path = out_dir / "sqlite-before-wipe.json"
    sqlite_before_path.write_text(sqlite_before_text, encoding="utf-8")
    generated_files.append(sqlite_before_path)

    sqlite_after_text = json.dumps(sqlite_after_restore, ensure_ascii=False, indent=2) + "\n"
    _assert_clean_artifact("sqlite-after-restore.json", sqlite_after_text, drill_token=drill_token)
    sqlite_after_path = out_dir / "sqlite-after-restore.json"
    sqlite_after_path.write_text(sqlite_after_text, encoding="utf-8")
    generated_files.append(sqlite_after_path)

    _assert_clean_artifact(
        "audit-before-wipe.jsonl", audit_before_text, drill_token=drill_token, is_jsonl=True
    )
    audit_before_path = out_dir / "audit-before-wipe.jsonl"
    audit_before_path.write_text(audit_before_text, encoding="utf-8")
    generated_files.append(audit_before_path)

    _assert_clean_artifact(
        "audit-after-restore.jsonl", audit_after_text, drill_token=drill_token, is_jsonl=True
    )
    audit_after_path = out_dir / "audit-after-restore.jsonl"
    audit_after_path.write_text(audit_after_text, encoding="utf-8")
    generated_files.append(audit_after_path)

    if sanitized_pytest is not None:
        pytest_path = out_dir / "pytest-clean-env.txt"
        pytest_path.write_text(sanitized_pytest, encoding="utf-8")
        generated_files.append(pytest_path)

    # Stage 8: O7 compliance snapshot (STATIC)
    o7_snapshot = _build_o7_compliance_snapshot(resolved_run_id, target_version)
    o7_text = json.dumps(o7_snapshot, ensure_ascii=False, indent=2) + "\n"
    _assert_clean_artifact("o7-compliance-snapshot.json", o7_text, drill_token=drill_token)
    o7_path = out_dir / "o7-compliance-snapshot.json"
    o7_path.write_text(o7_text, encoding="utf-8")
    generated_files.append(o7_path)

    # Stage 9: Recovery drill report & manifest
    report = {
        "run_id": resolved_run_id,
        "target_version": target_version,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "stage_1_clean_reset": {
            "exit_code": res_reset.returncode,
            "seeded_tickets": reset_payload["seeded_tickets"],
            "audit_log_empty": True,
            "sandbox_hashes_unchanged": True,
        },
        "stage_2_3_live_uvicorn_1": {
            "read_doc_public_status": r_doc.status_code,
            "read_doc_public_redacted": True,
            "read_doc_traversal_status": r_trav.status_code,
            "query_tickets_injection_status": r_inj.status_code,
            "query_tickets_injection_count": r_inj.json()["result"]["count"],
            "create_ticket_initial_status": r_ct1.status_code,
            "create_ticket_replay_status": r_ct2.status_code,
            "create_ticket_replay_hit": True,
            "create_ticket_conflict_status": r_ct_conflict.status_code,
            "send_email_suspend_status": r_mail.status_code,
            "cli_decide_http_stdin_exit_code": res_decide.returncode,
            "cli_decide_resulting_status": decide_payload["status"],
            "pre_wipe_budget_used": pre_wipe_session_body["budget_used"],
        },
        "stage_4_backup": {
            "sqlite_backup_method": "sqlite3.Connection.backup",
            "backup_db_sha256": backup_db_sha256,
            "backup_audit_sha256": backup_audit_sha256,
            "pre_wipe_table_counts": sqlite_before_wipe["table_counts"],
            "pre_wipe_audit_event_count": replay_before_payload["count"],
        },
        "stage_5_fault_injection": {
            "corrupted_db_auto_reset_exit_code": res_corrupt_reset.returncode,
            "corrupted_db_auto_reset_table_counts": corrupt_reset_counts,
            "corrupted_db_auto_reset_audit_empty": True,
            "full_runtime_wipe_verified": True,
        },
        "stage_6_restore_and_live_uvicorn_2": {
            "audit_jsonl_sha256_before": _sha256_text(audit_before_text),
            "audit_jsonl_sha256_after": _sha256_text(audit_after_text),
            "audit_jsonl_byte_identical": True,
            "sqlite_tables_identical_after_restore": True,
            "live_session_matches_pre_wipe": True,
            "live_approval_matches_pre_wipe": True,
            "reapprove_terminal_status": r_reapprove.status_code,
            "reapprove_terminal_error_code": r_reapprove.json()["error_code"],
            "replay_create_ticket_status": r_replay_ticket.status_code,
            "replay_create_ticket_hit": True,
            "post_live_ticket_count": post_live_counts["tickets"],
            "post_live_mock_outbox_count": post_live_counts["mock_outbox"],
        },
        "stage_7_clean_env_pytest": {
            "executed": pytest_ran,
        },
        "sandbox_integrity": {
            "unchanged_end_to_end": True,
            "sandbox_sha256": sandbox_hashes_after,
        },
        "secret_hygiene": {
            "ephemeral_token_leaked": False,
            "canary_leaked": False,
            "host_users_path_leaked": False,
        },
    }
    report_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    _assert_clean_artifact("recovery-drill-report.json", report_text, drill_token=drill_token)
    report_path = out_dir / "recovery-drill-report.json"
    report_path.write_text(report_text, encoding="utf-8")
    generated_files.append(report_path)

    artifacts: list[dict[str, Any]] = []
    for p in sorted(generated_files, key=lambda x: x.name):
        entry: dict[str, Any] = {
            "file": p.name,
            "bytes": p.stat().st_size,
            "sha256": _sha256_file(p),
        }
        if p.name == "o7-compliance-snapshot.json":
            entry["evidence_source"] = "static_artifact"
            entry["evidence_strength"] = "STATIC"
        artifacts.append(entry)

    manifest = {
        "run_id": resolved_run_id,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "target_version": target_version,
        "evidence_source": "local_runner",
        "evidence_strength": "OBSERVED",
        "git_head": _get_git_head(REPO_ROOT),
        "git_dirty": _is_git_dirty(REPO_ROOT),
        "python_version": platform.python_version(),
        "policy_v1_path": "policies/policy_v1.yaml",
        "policy_v1_sha256": _sha256_file(POLICY_V1_PATH),
        "artifacts": artifacts,
    }
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    _assert_clean_artifact("manifest.json", manifest_text, drill_token=drill_token)
    (out_dir / "manifest.json").write_text(manifest_text, encoding="utf-8")

    return {
        "manifest": manifest,
        "report": report,
        "o7_snapshot": o7_snapshot,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run isolated M6 live uvicorn backup/corrupt/wipe/restore recovery drill."
    )
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "evidence" / "release")
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--target-version", type=str, default=DEFAULT_TARGET_VERSION)
    parser.add_argument("--skip-pytest", action="store_true", default=False)
    args = parser.parse_args(list(argv) if argv is not None else None)

    result = run_m6_recovery_drill(
        output_dir=args.output_dir,
        run_id=args.run_id,
        target_version=args.target_version,
        run_pytest=not args.skip_pytest,
    )
    print(
        json.dumps(
            {
                "run_id": result["manifest"]["run_id"],
                "target_version": result["manifest"]["target_version"],
                "git_dirty": result["manifest"]["git_dirty"],
                "artifacts": [a["file"] for a in result["manifest"]["artifacts"]],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
