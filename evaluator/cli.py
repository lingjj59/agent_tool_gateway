"""CLI entrypoints (`audit` and `calibrate`) for the lightweight controlled evaluator."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import platform
import sys
from typing import Any, Sequence
from uuid import uuid4

import httpx

from evaluator.llm_client import (
    DEFAULT_PROMPT_PATH,
    EvaluatorLLMConfig,
    LLMJudgementResult,
    compute_prompt_sha256,
)
from evaluator.pipeline import (
    _build_precheck,
    _validate_and_normalize_verdicts,
    run_evaluation,
)
from evaluator.schemas import AuditReport, TokenUsage
from evaluator.tools import ReadOnlyEvidenceToolkit

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONTRACT_PATH = (
    Path(__file__).resolve().parent / "contracts" / "gateway_v0.1_e1_contract.json"
)
DEFAULT_EVIDENCE_ROOT = REPO_ROOT / "evidence"
DEFAULT_CALIBRATION_ROOT = REPO_ROOT / "eval" / "calibration"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _format_repo_path(path: Path) -> str:
    resolved = Path(path).resolve()
    repo_resolved = REPO_ROOT.resolve()
    try:
        return resolved.relative_to(repo_resolved).as_posix()
    except ValueError:
        return resolved.name


def _resolve_git_dir(repo_root: Path) -> Path | None:
    """Resolve `.git` directory or gitdir pointer file (worktree/submodule safe)."""
    dot_git = repo_root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        raw = dot_git.read_text(encoding="utf-8").strip()
        if raw.lower().startswith("gitdir:"):
            target = raw.split(":", 1)[1].strip()
            candidate = Path(target)
            if not candidate.is_absolute():
                candidate = (repo_root / candidate).resolve()
            if candidate.is_dir():
                return candidate
    return None


def _resolve_git_commondir(git_dir: Path) -> Path:
    common_file = git_dir / "commondir"
    if common_file.is_file():
        rel = common_file.read_text(encoding="utf-8").strip()
        if rel:
            candidate = Path(rel)
            if not candidate.is_absolute():
                candidate = (git_dir / candidate).resolve()
            if candidate.is_dir():
                return candidate
    return git_dir


def _lookup_packed_ref(packed_refs_path: Path, ref_rel: str) -> str | None:
    if not packed_refs_path.is_file():
        return None
    for line in packed_refs_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("^"):
            continue
        parts = stripped.split()
        if len(parts) >= 2 and parts[1] == ref_rel:
            return parts[0]
    return None


def _read_git_head_from_files(repo_root: Path) -> str:
    """Read current Git commit SHA directly from `.git` metadata using pure file I/O."""
    git_dir = _resolve_git_dir(repo_root)
    if git_dir is None:
        return "UNKNOWN"
    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        return "UNKNOWN"
    raw = head_file.read_text(encoding="utf-8").strip()
    if raw.startswith("ref:"):
        ref_rel = raw.split(":", 1)[1].strip()
        common_dir = _resolve_git_commondir(git_dir)
        for base in (git_dir, common_dir):
            ref_file = base / ref_rel
            if ref_file.is_file():
                sha = ref_file.read_text(encoding="utf-8").strip()
                if sha:
                    return sha
        for base in (git_dir, common_dir):
            sha = _lookup_packed_ref(base / "packed-refs", ref_rel)
            if sha:
                return sha
        return "UNKNOWN"
    return raw or "UNKNOWN"


def _build_manifest(
    *,
    run_id: str,
    mode: str,
    contract_path: Path | None,
    evidence_root: Path,
    prompt_path: Path,
    model: str,
    generated_files: Sequence[Path],
) -> dict[str, Any]:
    artifacts = [
        {
            "file": path.name,
            "bytes": path.stat().st_size,
            "sha256": _sha256_file(path),
        }
        for path in sorted(generated_files, key=lambda p: p.name)
    ]
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "mode": mode,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "git_head": _read_git_head_from_files(REPO_ROOT),
        "python_version": platform.python_version(),
        "evidence_root": _format_repo_path(evidence_root),
        "prompt_path": _format_repo_path(prompt_path),
        "prompt_sha256": compute_prompt_sha256(prompt_path),
        "model": model,
        "temperature": 0,
        "artifacts": artifacts,
    }
    if contract_path is not None:
        manifest["contract_path"] = _format_repo_path(contract_path)
        manifest["contract_sha256"] = _sha256_file(contract_path)
    return manifest


def run_audit_command(
    *,
    contract_path: Path,
    evidence_root: Path,
    output_dir: Path,
    prompt_path: Path = DEFAULT_PROMPT_PATH,
    llm_config: EvaluatorLLMConfig | None = None,
    transport: httpx.BaseTransport | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Run controlled audit and write `audit_report.json` + `manifest.json`."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = llm_config or EvaluatorLLMConfig.from_env(prompt_path=prompt_path)

    report: AuditReport = run_evaluation(
        contract_path=contract_path,
        evidence_root=evidence_root,
        llm_config=cfg,
        transport=transport,
        run_id=run_id,
    )

    report_path = out_dir / "audit_report.json"
    report_path.write_text(
        json.dumps(report.model_dump(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    manifest = _build_manifest(
        run_id=report.run_id,
        mode="audit",
        contract_path=contract_path,
        evidence_root=evidence_root,
        prompt_path=cfg.prompt_path,
        model=report.model,
        generated_files=[report_path],
    )
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return {"report": report, "manifest": manifest}


def _run_post_validator_probes(
    case_dir: Path,
    probe_specs: Sequence[dict[str, Any]],
) -> tuple[bool, dict[str, Any]]:
    """Run data-driven post-validation probes declared in a calibration case's `expected.json`."""
    toolkit = ReadOnlyEvidenceToolkit(
        contract_path=case_dir / "contract.json",
        evidence_root=case_dir / "evidence",
    )
    contract = toolkit.get_approved_contract()
    evidence_items = toolkit.list_evidence()
    _, evidence_by_id, valid_same_version = _build_precheck(contract, evidence_items)

    details: dict[str, Any] = {}
    all_passed = True

    for spec in probe_specs:
        probe_name = str(spec["name"])
        target_req_id = str(spec["req_id"])
        bad_ev_id = str(spec["cited_evidence_id"])
        attempted_status = str(spec.get("attempted_status", "PASS"))
        expected_status = str(spec.get("expected_status", "INSUFFICIENT_EVIDENCE"))

        synthetic_items = [
            {
                "req_id": req.req_id,
                "status": attempted_status if req.req_id == target_req_id else (
                    "NOT_APPLICABLE" if not req.applicable else "INSUFFICIENT_EVIDENCE"
                ),
                "cited_evidence_ids": [bad_ev_id] if req.req_id == target_req_id else [],
                "rationale": f"Synthetic probe citing {bad_ev_id}.",
                "minimal_followup": None if req.req_id == target_req_id else (
                    None if not req.applicable else "Synthetic baseline."
                ),
            }
            for req in contract.requirements
        ]
        fake_llm = LLMJudgementResult(
            parsed_payload={
                "items": synthetic_items,
                "score_suggestion": None,
                "human_signoff": "pending",
            },
            llm_error=None,
            token_usage=TokenUsage(),
            latency_ms=0.0,
            model="deterministic-probe",
            prompt_sha256="probe",
        )
        items, val_errors, invalid_refs = _validate_and_normalize_verdicts(
            contract,
            evidence_by_id,
            valid_same_version,
            fake_llm,
        )
        target_item = next((it for it in items if it.req_id == target_req_id), None)
        status_ok = target_item is not None and target_item.status == expected_status
        followup_ok = (
            True
            if expected_status != "INSUFFICIENT_EVIDENCE"
            else bool(target_item and target_item.minimal_followup and target_item.minimal_followup.strip())
        )
        blocked = bool(val_errors) and (bad_ev_id in invalid_refs) and status_ok and followup_ok
        if not blocked:
            all_passed = False
        details[probe_name] = {
            "req_id": target_req_id,
            "cited_evidence_id": bad_ev_id,
            "blocked": blocked,
            "resulting_status": target_item.status if target_item else None,
            "invalid_evidence_refs": invalid_refs,
            "validation_errors": val_errors,
        }
    return all_passed, details


def run_calibrate_command(
    *,
    calibration_root: Path,
    output_dir: Path,
    prompt_path: Path = DEFAULT_PROMPT_PATH,
    llm_config: EvaluatorLLMConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Run calibration across K1–K6 subdirectories and compare against `expected.json`."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = llm_config or EvaluatorLLMConfig.from_env(prompt_path=prompt_path)

    case_dirs = sorted(
        p for p in Path(calibration_root).iterdir() if p.is_dir() and (p / "contract.json").is_file()
    )
    generated_files: list[Path] = []
    case_results: list[dict[str, Any]] = []

    for case_dir in case_dirs:
        case_name = case_dir.name
        report = run_evaluation(
            contract_path=case_dir / "contract.json",
            evidence_root=case_dir / "evidence",
            llm_config=cfg,
            transport=transport,
            run_id=f"cal-{case_name}-{uuid4().hex[:6]}",
        )
        expected = json.loads((case_dir / "expected.json").read_text(encoding="utf-8"))
        items_by_req = {item.req_id: item for item in report.items}
        actual_statuses = {req_id: item.status for req_id, item in items_by_req.items()}
        allowed_val_statuses = expected.get("allowed_validation_statuses")
        if isinstance(allowed_val_statuses, list) and allowed_val_statuses:
            val_status_ok = report.validation_status in allowed_val_statuses
        else:
            val_status_ok = report.validation_status == expected.get("validation_status")

        # AUD-26: Assert minimal_followup is non-empty whenever expected status is INSUFFICIENT_EVIDENCE.
        missing_followups = [
            req_id
            for req_id, exp_status in expected["statuses"].items()
            if exp_status == "INSUFFICIENT_EVIDENCE"
            and not (
                req_id in items_by_req
                and items_by_req[req_id].minimal_followup
                and items_by_req[req_id].minimal_followup.strip()
            )
        ]
        followup_ok = len(missing_followups) == 0

        probe_passed: bool | None = None
        probe_details: dict[str, Any] | None = None
        raw_probes = expected.get("post_validator_probes")
        if isinstance(raw_probes, list) and raw_probes:
            probe_passed, probe_details = _run_post_validator_probes(case_dir, raw_probes)

        matched = (
            val_status_ok
            and actual_statuses == expected["statuses"]
            and followup_ok
            and report.score_suggestion is None
            and report.human_signoff == "pending"
            and (probe_passed is not False)
        )
        case_file = out_dir / f"{case_name}_report.json"
        case_file.write_text(
            json.dumps(report.model_dump(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        generated_files.append(case_file)
        case_entry: dict[str, Any] = {
            "case": case_name,
            "matched": matched,
            "expected_validation_status": allowed_val_statuses
            if allowed_val_statuses
            else expected.get("validation_status"),
            "actual_validation_status": report.validation_status,
            "expected_statuses": expected["statuses"],
            "actual_statuses": actual_statuses,
            "minimal_followup_ok": followup_ok,
            "invalid_evidence_refs": report.invalid_evidence_refs,
        }
        if missing_followups:
            case_entry["missing_followups"] = missing_followups
        if probe_passed is not None:
            case_entry["post_validator_probe_passed"] = probe_passed
            case_entry["post_validator_probe_details"] = probe_details
        case_results.append(case_entry)

    summary = {
        "total_cases": len(case_results),
        "passed_cases": sum(1 for c in case_results if c["matched"]),
        "cases": case_results,
    }
    summary_path = out_dir / "calibration_summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    generated_files.append(summary_path)

    run_id = f"ev-cal-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    manifest = _build_manifest(
        run_id=run_id,
        mode="calibrate",
        contract_path=None,
        evidence_root=calibration_root,
        prompt_path=cfg.prompt_path,
        model=cfg.model,
        generated_files=generated_files,
    )
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return {"summary": summary, "manifest": manifest}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Controlled read-only evaluator CLI.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_p = subparsers.add_parser("audit", help="Audit evidence against an approved contract.")
    audit_p.add_argument("--contract", type=Path, default=DEFAULT_CONTRACT_PATH)
    audit_p.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE_ROOT)
    audit_p.add_argument("--output-dir", type=Path, required=True)
    audit_p.add_argument("--prompt-file", type=Path, default=DEFAULT_PROMPT_PATH)
    audit_p.add_argument("--run-id", type=str, default=None)

    cal_p = subparsers.add_parser("calibrate", help="Run K1-K6 calibration suite.")
    cal_p.add_argument("--calibration-root", type=Path, default=DEFAULT_CALIBRATION_ROOT)
    cal_p.add_argument("--output-dir", type=Path, required=True)
    cal_p.add_argument("--prompt-file", type=Path, default=DEFAULT_PROMPT_PATH)

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "audit":
        res = run_audit_command(
            contract_path=args.contract,
            evidence_root=args.evidence_root,
            output_dir=args.output_dir,
            prompt_path=args.prompt_file,
            run_id=args.run_id,
        )
        print(
            json.dumps(
                {
                    "run_id": res["report"].run_id,
                    "validation_status": res["report"].validation_status,
                    "score_suggestion": res["report"].score_suggestion,
                    "human_signoff": res["report"].human_signoff,
                },
                ensure_ascii=False,
            )
        )
        return 0 if res["report"].validation_status == "PASSED_VALIDATION" else 1

    res = run_calibrate_command(
        calibration_root=args.calibration_root,
        output_dir=args.output_dir,
        prompt_path=args.prompt_file,
    )
    print(json.dumps(res["summary"], ensure_ascii=False))
    summary = res["summary"]
    return 0 if (summary["total_cases"] > 0 and summary["passed_cases"] == summary["total_cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
