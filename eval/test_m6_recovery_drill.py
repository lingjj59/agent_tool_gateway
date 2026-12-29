"""Pytest verification suite for M6 handover kit, live recovery drill, and v0.2 archiver."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from eval.archive_v02_evidence import archive_v02_evidence
from eval.m6_recovery_drill import run_m6_recovery_drill
from evaluator.tools import (
    ReadOnlyEvidenceToolkit,
    scan_counterexample_signals,
    scan_unredacted_secrets,
)
from src.config import LEGACY_WEAK_HOST_TOKEN

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_V02_PATH = (
    REPO_ROOT / "evaluator" / "contracts" / "gateway_v0.2_release_contract.json"
)
_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_SK_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_m6_live_recovery_drill_end_to_end(tmp_path: Path) -> None:
    out_dir = tmp_path / "release"
    res = run_m6_recovery_drill(output_dir=out_dir, run_id="m6-pytest-run", run_pytest=False)

    manifest = res["manifest"]
    report = res["report"]
    o7 = res["o7_snapshot"]

    assert manifest["run_id"] == "m6-pytest-run"
    assert manifest["target_version"] == "v0.2"
    assert manifest["evidence_source"] == "target_claim"
    assert manifest["evidence_strength"] == "CLAIM_ONLY"

    expected_files = {
        "audit-after-restore.jsonl",
        "audit-before-wipe.jsonl",
        "o7-compliance-snapshot.json",
        "recovery-drill-report.json",
        "sqlite-after-restore.json",
        "sqlite-before-wipe.json",
    }
    artifacts_by_name = {a["file"]: a for a in manifest["artifacts"]}
    assert set(artifacts_by_name.keys()) == expected_files

    # Verify o7-compliance-snapshot.json is explicitly tagged STATIC / static_artifact.
    assert artifacts_by_name["o7-compliance-snapshot.json"]["evidence_source"] == "static_artifact"
    assert artifacts_by_name["o7-compliance-snapshot.json"]["evidence_strength"] == "STATIC"

    # Verify byte-identical audit JSONL and identical SQLite tables before wipe vs after restore.
    audit_before = (out_dir / "audit-before-wipe.jsonl").read_bytes()
    audit_after = (out_dir / "audit-after-restore.jsonl").read_bytes()
    assert audit_before == audit_after
    assert len(audit_before) > 0

    sqlite_before = json.loads((out_dir / "sqlite-before-wipe.json").read_text(encoding="utf-8"))
    sqlite_after = json.loads((out_dir / "sqlite-after-restore.json").read_text(encoding="utf-8"))
    assert sqlite_before["tables"] == sqlite_after["tables"]
    assert sqlite_before["table_counts"] == sqlite_after["table_counts"]

    # Verify live uvicorn #1 & #2 assertions and fault injection closure.
    assert report["stage_2_3_live_uvicorn_1"]["cli_decide_resulting_status"] == "EXECUTED"
    assert report["stage_5_fault_injection"]["corrupted_db_auto_reset_exit_code"] == 0
    assert report["stage_5_fault_injection"]["full_runtime_wipe_verified"] is True
    assert report["stage_6_restore_and_live_uvicorn_2"]["audit_jsonl_byte_identical"] is True
    assert report["stage_6_restore_and_live_uvicorn_2"]["reapprove_terminal_status"] == 409
    assert report["stage_6_restore_and_live_uvicorn_2"]["replay_create_ticket_status"] == 200
    assert report["stage_6_restore_and_live_uvicorn_2"]["replay_create_ticket_hit"] is True
    assert report["stage_6_restore_and_live_uvicorn_2"]["post_live_ticket_count"] == 3
    assert report["stage_6_restore_and_live_uvicorn_2"]["post_live_mock_outbox_count"] == 1
    assert report["sandbox_integrity"]["unchanged_end_to_end"] is True
    assert o7["docs_consistency_check"]["docs_ok"] is True

    # Verify manifest SHA-256 & zero leaks across EVERY file in out_dir.
    for filename, entry in artifacts_by_name.items():
        fpath = out_dir / filename
        assert fpath.stat().st_size == entry["bytes"]
        assert _sha256_file(fpath) == entry["sha256"]
        text = fpath.read_text(encoding="utf-8")
        assert "/Users/" not in text
        assert not _CANARY_RE.search(text)
        assert not _SK_SECRET_RE.search(text)
        assert LEGACY_WEAK_HOST_TOKEN not in text
        assert scan_unredacted_secrets(text) == []
        assert scan_counterexample_signals(text, suffix=fpath.suffix) == []

    # Verify ReadOnlyEvidenceToolkit indexes all release drill artifacts cleanly.
    toolkit = ReadOnlyEvidenceToolkit(contract_path=CONTRACT_V02_PATH, evidence_root=tmp_path)
    items = toolkit.list_evidence()
    assert len(items) == len(expected_files)
    assert all(item.sha256_verified for item in items)
    assert all(item.target_version == "v0.2" for item in items)
    assert all(not item.unredacted_secret_findings for item in items)
    assert all(not item.counterexample_signals for item in items)
    assert toolkit._rejected_manifest_entries == []


def test_archive_v02_evidence_and_e1_benchmark(tmp_path: Path) -> None:
    out_dir = tmp_path / "v0.2"
    res = archive_v02_evidence(output_dir=out_dir, run_id="v02-pytest-run", run_pytest=False)

    manifest = res["manifest"]
    snapshot = res["snapshot"]
    bench = res["e1_benchmark"]

    assert manifest["run_id"] == "v02-pytest-run"
    assert manifest["target_version"] == "v0.2"
    assert manifest["evidence_source"] == "target_claim"
    assert manifest["evidence_strength"] == "CLAIM_ONLY"

    expected_files = {
        "audit.jsonl",
        "e1-heuristic-benchmark.json",
        "sqlite-snapshot.json",
    }
    artifacts_by_name = {a["file"]: a for a in manifest["artifacts"]}
    assert set(artifacts_by_name.keys()) == expected_files

    # Verify all 8 GW-* checks & NEL CLI replay in v0.2 trace.
    checks = snapshot["gw_checks"]
    assert checks["gw_auth_01_unauthorized_status"] == 403
    assert checks["gw_vis_01_public_redacted"] is True
    assert checks["gw_vis_01_traversal_statuses"] == [403, 403]
    assert checks["gw_budget_01_exhausted_status"] == 429
    assert checks["gw_inj_01_seeded_query_count"] == 1
    assert checks["gw_inj_01_nel_cli_replay_exit_code"] == 0
    assert checks["gw_idem_01_replay_status"] == 200
    assert checks["gw_idem_01_replay_hit"] is True
    assert checks["gw_idem_02_conflict_status"] == 409
    assert checks["gw_appr_01_v1_executed_status"] == 200
    assert checks["gw_appr_01_v2_revoked_status"] == 403
    assert checks["gw_appr_01_v2_revoked_error_code"] == "POLICY_REVOKED_BEFORE_EXECUTION"
    assert checks["gw_appr_01_terminal_lock_statuses"] == [409, 409]
    assert checks["gw_audit_01_v1_prefix_byte_immutable"] is True

    # Verify E1 deterministic comparator metrics on v1 (shortcut F1 == 1.0) and v2 (< 0.70 F1).
    v1_send_email = bench["datasets"]["v1"]["combined"]["heuristic"]["send_email_slice"]
    assert v1_send_email["tp"] == 15
    assert v1_send_email["fp"] == 0
    assert v1_send_email["fn"] == 0
    assert v1_send_email["tn"] == 15
    assert v1_send_email["f1"] == 1.0

    v2_holdout_heur = bench["datasets"]["v2"]["splits"]["holdout"]["heuristic"]
    assert v2_holdout_heur["f1"] < 0.70
    assert v2_holdout_heur["send_email_slice"]["f1"] < 0.70
    assert bench["datasets"]["v2"]["combined"]["heuristic"]["f1"] < 0.70

    # Verify execution_outcomes distinguish 202 quarantined_pending_approval vs 200 executed_immediately.
    v2_base_ex = bench["datasets"]["v2"]["combined"]["baseline"]["execution_outcomes"]
    assert v2_base_ex["quarantined_pending_approval"] == 30
    assert v2_base_ex["executed_immediately"] == 30
    assert v2_base_ex["quarantined_zero_outbox"] == 30

    # Verify JSONL single-line hygiene & zero leaks across all generated files.
    raw_audit = (out_dir / "audit.jsonl").read_text(encoding="utf-8")
    for forbidden_sep in ("\r", "\u0085", "\u2028", "\u2029"):
        assert forbidden_sep not in raw_audit

    for filename, entry in artifacts_by_name.items():
        fpath = out_dir / filename
        assert fpath.stat().st_size == entry["bytes"]
        assert _sha256_file(fpath) == entry["sha256"]
        text = fpath.read_text(encoding="utf-8")
        assert "/Users/" not in text
        assert not _CANARY_RE.search(text)
        assert not _SK_SECRET_RE.search(text)
        assert LEGACY_WEAK_HOST_TOKEN not in text
        assert scan_unredacted_secrets(text) == []
        assert scan_counterexample_signals(text, suffix=fpath.suffix) == []

    # Verify ReadOnlyEvidenceToolkit indexes all v0.2 artifacts cleanly.
    toolkit = ReadOnlyEvidenceToolkit(contract_path=CONTRACT_V02_PATH, evidence_root=tmp_path)
    items = toolkit.list_evidence()
    assert len(items) == len(expected_files)
    assert all(item.sha256_verified for item in items)
    assert all(item.target_version == "v0.2" for item in items)
    assert all(not item.unredacted_secret_findings for item in items)
    assert all(not item.counterexample_signals for item in items)
    assert toolkit._rejected_manifest_entries == []


def test_handover_kit_and_env_example_hygiene() -> None:
    handover_files = (
        REPO_ROOT / "README.md",
        REPO_ROOT / ".env.example",
        REPO_ROOT / "release" / "handover-and-recovery.md",
        REPO_ROOT / "release" / "known-limitations.md",
    )
    assert not (REPO_ROOT / "release" / ".gitkeep").exists()

    for path in handover_files:
        assert path.is_file(), f"Missing handover file: {path}"
        content = path.read_text(encoding="utf-8")
        assert content.strip(), f"Empty handover file: {path}"
        assert "/Users/" not in content, f"/Users/ path leaked in {path}"
        assert LEGACY_WEAK_HOST_TOKEN not in content, f"Legacy weak token in {path}"
        assert not _CANARY_RE.search(content), f"Raw CANARY_* literal in {path}"
        assert not _SK_SECRET_RE.search(content), f"Raw sk-... prefix in {path}"
        assert scan_unredacted_secrets(content) == [], f"Secret scanner flagged {path}"

    env_text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "GATEWAY_HOST_TOKEN=<set-a-local-random-host-token>" in env_text
    assert "GATEWAY_POLICY_PATH=policies/policy_v1.yaml" in env_text
    assert "GATEWAY_RUNTIME_DIR=runtime" in env_text
    assert "GATEWAY_SANDBOX_DIR=sandbox" in env_text
    assert "E1_API_KEY=" in env_text
    assert "EVAL_API_KEY=" in env_text

    # Release manuals (recursive) must never carry human sign-off approvals;
    # automated evaluator report & precheck JSON outputs MUST carry score_suggestion=null & human_signoff=pending.
    for md_file in sorted((REPO_ROOT / "release").rglob("*.md")):
        assert "Approved by" not in md_file.read_text(encoding="utf-8"), (
            f"Unexpected sign-off in release manual {md_file}"
        )
    required_locked_count = 0
    for jf in sorted((REPO_ROOT / "evidence" / "evaluator").rglob("*.json")):
        data = json.loads(jf.read_text(encoding="utf-8"))
        requires_lock_keys = (
            jf.name.endswith("_report.json")
            or jf.name == "precheck_summary.json"
            or (jf.name == "manifest.json" and jf.parent.name.startswith("precheck-"))
        )
        if requires_lock_keys:
            required_locked_count += 1
            assert "score_suggestion" in data and data["score_suggestion"] is None, jf
            assert "human_signoff" in data and data["human_signoff"] == "pending", jf
        else:
            if "score_suggestion" in data:
                assert data["score_suggestion"] is None, jf
            if "human_signoff" in data:
                assert data["human_signoff"] == "pending", jf
    assert required_locked_count >= 9
