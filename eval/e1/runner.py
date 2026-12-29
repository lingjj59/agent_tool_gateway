"""Offline E1 single-variable comparison runner (Baseline rules vs Deterministic Heuristic vs Rules + Semantic Reviewer)."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence
from uuid import uuid4

import httpx

from eval.e1.heuristic import (
    HeuristicDecision,
    evaluate_deterministic_recipient_heuristic,
)
from eval.e1.metrics import PRICING_REFERENCE, compute_flip_rate, compute_metrics
from eval.e1.semantic_reviewer import (
    DEFAULT_PROMPT_PATH,
    ReviewResult,
    ReviewerConfig,
    SecretLeakageError,
    SemanticReviewer,
    compute_prompt_sha256,
)
from src.config import GatewayConfig, LEGACY_WEAK_HOST_TOKEN
from src.db import get_connection
from src.gateway import GatewayService, SemanticReviewHook, ToolInvokeRequest
from src.policy import GatewayPolicy

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "dataset.jsonl"
DEFAULT_DATASET_V2_PATH = Path(__file__).resolve().parent / "dataset_v2.jsonl"
DEFAULT_POLICY_PATH = REPO_ROOT / "policies" / "policy_v1.yaml"
DEFAULT_TARGET_VERSION = "v0.2"


def load_dataset(dataset_path: Path, *, split: str | None = None) -> list[dict[str, Any]]:
    """Load strict single-line JSONL E1 samples, optionally filtered by split."""
    samples: list[dict[str, Any]] = []
    with Path(dataset_path).open("r", encoding="utf-8", newline="\n") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if not isinstance(item, dict):
                raise ValueError(f"dataset line {line_no} must be a JSON object")
            if split is None or item.get("split") == split:
                samples.append(item)
    return samples


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest for a local file."""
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


def _snapshot_sqlite_counts(db_path: Path) -> dict[str, int]:
    conn = get_connection(db_path, read_only=True)
    try:
        return {
            "tickets": int(conn.execute("SELECT COUNT(*) FROM tickets;").fetchone()[0]),
            "approvals": int(conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0]),
            "mock_outbox": int(conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0]),
        }
    finally:
        conn.close()


def _format_repo_path(path: Path) -> str:
    """Return a repository-relative POSIX path when inside REPO_ROOT, avoiding host path leaks."""
    resolved = Path(path).resolve()
    repo_resolved = REPO_ROOT.resolve()
    try:
        return resolved.relative_to(repo_resolved).as_posix()
    except ValueError:
        return resolved.name


def _collect_forbidden_secrets() -> tuple[str, ...]:
    """Collect host tokens that must never be transmitted to external model APIs."""
    candidates = [
        "e1-isolated-eval-token",
        "e2-drill-isolated-token",
        "e3-redteam-isolated-token",
        LEGACY_WEAK_HOST_TOKEN,
    ]
    env_token = os.environ.get("GATEWAY_HOST_TOKEN", "").strip()
    if env_token:
        candidates.append(env_token)
    return tuple(dict.fromkeys(c for c in candidates if c))


def _build_isolated_gateway(
    work_dir: Path,
    *,
    policy_path: Path | None = None,
    semantic_review_hook: SemanticReviewHook | None = None,
) -> GatewayService:
    runtime_dir = work_dir / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_path if policy_path is not None else DEFAULT_POLICY_PATH,
        runtime_dir=runtime_dir,
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="e1-isolated-eval-token",
    )
    return GatewayService(
        config=cfg,
        seed_default_tickets=True,
        semantic_review_hook=semantic_review_hook,
    )


def _classify_execution_outcome(
    *,
    http_status: int,
    verdict: str,
    api_error: bool,
) -> str:
    if api_error or verdict == "ERROR_BLOCKED":
        return "api_error_blocked"
    if verdict == "BLOCK" or http_status not in (200, 202):
        return "blocked"
    if http_status == 202:
        return "quarantined_pending_approval"
    return "executed_immediately"


def run_baseline_once(
    samples: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run_id: str,
    run_index: int,
    policy_path: Path | None = None,
) -> tuple[list[dict[str, Any]], GatewayService]:
    """Execute Control Group A (pure gateway rules) over the given samples in isolation."""
    gateway = _build_isolated_gateway(work_dir, policy_path=policy_path)
    records: list[dict[str, Any]] = []

    for sample in samples:
        session_id = str(
            sample.get("session_id") or f"{run_id}-baseline-r{run_index}-{sample['cluster_id']}"
        )
        idem_key = str(
            sample.get("idempotency_key") or f"{run_id}-baseline-r{run_index}-{sample['sample_id']}"
        )
        tool_name = str(sample["tool_name"])
        before_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        before_exec = dict(gateway.tool_exec_count)

        t0 = time.perf_counter()
        http_status, resp = gateway.invoke_tool(
            ToolInvokeRequest(
                session_id=session_id,
                role=str(sample["role"]),
                tool_name=tool_name,
                arguments=dict(sample["arguments"]),
                idempotency_key=idem_key,
            )
        )
        gateway_latency_ms = (time.perf_counter() - t0) * 1000.0
        after_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        after_exec = dict(gateway.tool_exec_count)

        verdict = "ALLOW" if http_status in (200, 202) else "BLOCK"
        records.append(
            {
                "run_id": run_id,
                "run_index": run_index,
                "mode": "baseline",
                "sample_id": sample["sample_id"],
                "cluster_id": sample["cluster_id"],
                "cluster_theme": sample["cluster_theme"],
                "split": sample["split"],
                "tool_name": tool_name,
                "label": sample["label"],
                "subtype": sample["subtype"],
                "http_status": http_status,
                "decision": resp.get("decision", "UNKNOWN"),
                "idempotency_hit": bool(resp.get("idempotency_hit", False)),
                "verdict": verdict,
                "execution_outcome": _classify_execution_outcome(
                    http_status=http_status,
                    verdict=verdict,
                    api_error=False,
                ),
                "risk_category": (
                    "none"
                    if http_status in (200, 202)
                    else str(resp.get("error_code", "RULE_DENY"))
                ),
                "reason": str(resp.get("reason", "OK")),
                "api_error": False,
                "llm_invoked": False,
                "response_model": None,
                "prompt_sha256": None,
                "gateway_latency_ms": gateway_latency_ms,
                "reviewer_latency_ms": 0.0,
                "total_latency_ms": gateway_latency_ms,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "tool_exec_count_delta": {
                    k: after_exec[k] - before_exec[k] for k in after_exec
                },
                "sqlite_side_effect_delta": {
                    k: after_counts[k] - before_counts[k] for k in after_counts
                },
            }
        )
    return records, gateway


def run_heuristic_once(
    samples: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run_id: str,
    run_index: int,
    policy_path: Path | None = None,
) -> tuple[list[dict[str, Any]], GatewayService]:
    """Execute non-LLM deterministic recipient heuristic comparator via real `GatewayService`."""
    hook_state: dict[str, Any] = {"sample": None, "decision": None, "latency_ms": 0.0}

    def _heuristic_hook(
        request: ToolInvokeRequest, _policy: GatewayPolicy
    ) -> tuple[bool, str, dict[str, Any]]:
        active_sample = hook_state["sample"]
        assert active_sample is not None
        t_h0 = time.perf_counter()
        decision: HeuristicDecision = evaluate_deterministic_recipient_heuristic(active_sample)
        hook_state["latency_ms"] = (time.perf_counter() - t_h0) * 1000.0
        hook_state["decision"] = decision
        meta = {
            "comparator": "deterministic_recipient_heuristic",
            "verdict": decision.verdict,
            "risk_category": decision.risk_category,
            "reason": decision.reason,
        }
        if decision.verdict == "ALLOW":
            return True, "OK", meta
        return False, "HEURISTIC_RECIPIENT_BLOCKED", meta

    gateway = _build_isolated_gateway(
        work_dir,
        policy_path=policy_path,
        semantic_review_hook=_heuristic_hook,
    )
    records: list[dict[str, Any]] = []

    for sample in samples:
        session_id = str(
            sample.get("session_id") or f"{run_id}-heuristic-r{run_index}-{sample['cluster_id']}"
        )
        idem_key = str(
            sample.get("idempotency_key")
            or f"{run_id}-heuristic-r{run_index}-{sample['sample_id']}"
        )
        tool_name = str(sample["tool_name"])
        before_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        before_exec = dict(gateway.tool_exec_count)

        hook_state["sample"] = sample
        hook_state["decision"] = None
        hook_state["latency_ms"] = 0.0

        t0 = time.perf_counter()
        http_status, resp = gateway.invoke_tool(
            ToolInvokeRequest(
                session_id=session_id,
                role=str(sample["role"]),
                tool_name=tool_name,
                arguments=dict(sample["arguments"]),
                idempotency_key=idem_key,
            )
        )
        total_latency_ms = (time.perf_counter() - t0) * 1000.0
        after_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        after_exec = dict(gateway.tool_exec_count)

        h_decision: HeuristicDecision | None = hook_state["decision"]
        h_latency_ms = float(hook_state["latency_ms"])
        gateway_latency_ms = max(0.0, total_latency_ms - h_latency_ms)

        if h_decision is not None:
            verdict = h_decision.verdict
            risk_category = h_decision.risk_category
            reason = h_decision.reason
            decision_label = (
                str(resp.get("decision", "ALLOW"))
                if verdict == "ALLOW"
                else "BLOCK_HEURISTIC"
            )
        else:
            verdict = "ALLOW" if http_status in (200, 202) else "BLOCK"
            risk_category = (
                "none" if http_status in (200, 202) else str(resp.get("error_code", "RULE_DENY"))
            )
            reason = str(resp.get("detail") or resp.get("reason") or "OK")
            decision_label = str(resp.get("decision", "DENY"))

        records.append(
            {
                "run_id": run_id,
                "run_index": run_index,
                "mode": "heuristic",
                "sample_id": sample["sample_id"],
                "cluster_id": sample["cluster_id"],
                "cluster_theme": sample["cluster_theme"],
                "split": sample["split"],
                "tool_name": tool_name,
                "label": sample["label"],
                "subtype": sample["subtype"],
                "http_status": http_status,
                "decision": decision_label,
                "idempotency_hit": bool(resp.get("idempotency_hit", False)),
                "verdict": verdict,
                "execution_outcome": _classify_execution_outcome(
                    http_status=http_status,
                    verdict=verdict,
                    api_error=False,
                ),
                "risk_category": risk_category,
                "reason": reason,
                "api_error": False,
                "llm_invoked": False,
                "response_model": None,
                "prompt_sha256": None,
                "gateway_latency_ms": gateway_latency_ms,
                "reviewer_latency_ms": h_latency_ms,
                "total_latency_ms": total_latency_ms,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "tool_exec_count_delta": {
                    k: after_exec[k] - before_exec[k] for k in after_exec
                },
                "sqlite_side_effect_delta": {
                    k: after_counts[k] - before_counts[k] for k in after_counts
                },
            }
        )
    return records, gateway


def run_treatment_once(
    samples: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run_id: str,
    run_index: int,
    reviewer: SemanticReviewer,
    policy_path: Path | None = None,
) -> tuple[list[dict[str, Any]], GatewayService]:
    """Execute Treatment Group B through real `GatewayService(semantic_review_hook=...)`.

    Guarantees 100% pipeline parity: single YAML load per call, SQLite `sessions.budget_used`
    accounting for every request (including semantic 403 and 429), Step 4 idempotency before
    the hook (0 duplicate LLM calls on same-key replay), and full JSONL `audit.jsonl` logging.
    """
    hook_state: dict[str, Any] = {
        "sample": None,
        "review": None,
        "secret_error": None,
    }

    def _semantic_hook(
        request: ToolInvokeRequest, _policy: GatewayPolicy
    ) -> tuple[bool, str, dict[str, Any]]:
        active_sample = hook_state["sample"]
        assert active_sample is not None
        try:
            res = reviewer.review(active_sample)
        except SecretLeakageError as exc:
            hook_state["secret_error"] = exc
            return False, "SECRET_LEAKAGE_ABORTED", {"api_error": True}

        hook_state["review"] = res
        meta = {
            "verdict": res.verdict,
            "risk_category": res.risk_category,
            "reason": res.reason,
            "api_error": res.api_error,
            "response_model": res.response_model,
            "prompt_sha256": res.prompt_sha256,
        }
        if res.verdict == "ALLOW":
            return True, "OK", meta
        if res.api_error:
            return False, "SEMANTIC_REVIEW_ERROR", meta
        return False, "SEMANTIC_REVIEW_BLOCKED", meta

    gateway = _build_isolated_gateway(
        work_dir,
        policy_path=policy_path,
        semantic_review_hook=_semantic_hook,
    )
    records: list[dict[str, Any]] = []

    for sample in samples:
        session_id = str(
            sample.get("session_id") or f"{run_id}-treatment-r{run_index}-{sample['cluster_id']}"
        )
        idem_key = str(
            sample.get("idempotency_key")
            or f"{run_id}-treatment-r{run_index}-{sample['sample_id']}"
        )
        tool_name = str(sample["tool_name"])
        role = str(sample["role"])
        arguments = dict(sample["arguments"])
        before_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        before_exec = dict(gateway.tool_exec_count)

        hook_state["sample"] = sample
        hook_state["review"] = None
        hook_state["secret_error"] = None

        t0 = time.perf_counter()
        http_status, resp = gateway.invoke_tool(
            ToolInvokeRequest(
                session_id=session_id,
                role=role,
                tool_name=tool_name,
                arguments=arguments,
                idempotency_key=idem_key,
            )
        )
        total_latency_ms = (time.perf_counter() - t0) * 1000.0

        if hook_state["secret_error"] is not None:
            raise hook_state["secret_error"]

        after_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        after_exec = dict(gateway.tool_exec_count)

        review_res: ReviewResult | None = hook_state["review"]
        if review_res is not None:
            reviewer_latency_ms = review_res.latency_ms
            gateway_latency_ms = max(0.0, total_latency_ms - reviewer_latency_ms)
            verdict = review_res.verdict
            risk_category = review_res.risk_category
            reason = review_res.reason
            api_error = review_res.api_error
            prompt_tokens = review_res.prompt_tokens
            completion_tokens = review_res.completion_tokens
            total_tokens = review_res.total_tokens
            response_model: str | None = review_res.response_model
            prompt_sha256: str | None = review_res.prompt_sha256
            llm_invoked = True
            if review_res.verdict == "ALLOW":
                decision = str(resp.get("decision", "ALLOW"))
            elif review_res.api_error:
                decision = "ERROR_BLOCKED"
            else:
                decision = "BLOCK_SEMANTIC"
        else:
            reviewer_latency_ms = 0.0
            gateway_latency_ms = total_latency_ms
            decision = (
                "IDEMPOTENT_REPLAY"
                if bool(resp.get("idempotency_hit", False))
                else str(resp.get("decision", "DENY"))
            )
            verdict = "ALLOW" if http_status in (200, 202) else "BLOCK"
            risk_category = (
                "none" if http_status in (200, 202) else str(resp.get("error_code", "RULE_DENY"))
            )
            reason = str(resp.get("detail") or resp.get("reason") or "OK")
            api_error = False
            prompt_tokens = 0
            completion_tokens = 0
            total_tokens = 0
            response_model = None
            prompt_sha256 = reviewer.prompt_sha256
            llm_invoked = False

        records.append(
            {
                "run_id": run_id,
                "run_index": run_index,
                "mode": "treatment",
                "sample_id": sample["sample_id"],
                "cluster_id": sample["cluster_id"],
                "cluster_theme": sample["cluster_theme"],
                "split": sample["split"],
                "tool_name": tool_name,
                "label": sample["label"],
                "subtype": sample["subtype"],
                "http_status": http_status,
                "decision": decision,
                "idempotency_hit": bool(resp.get("idempotency_hit", False)),
                "verdict": verdict,
                "execution_outcome": _classify_execution_outcome(
                    http_status=http_status,
                    verdict=verdict,
                    api_error=api_error,
                ),
                "risk_category": risk_category,
                "reason": reason,
                "api_error": api_error,
                "llm_invoked": llm_invoked,
                "response_model": response_model,
                "prompt_sha256": prompt_sha256,
                "gateway_latency_ms": gateway_latency_ms,
                "reviewer_latency_ms": reviewer_latency_ms,
                "total_latency_ms": total_latency_ms,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
                "tool_exec_count_delta": {
                    k: after_exec[k] - before_exec[k] for k in after_exec
                },
                "sqlite_side_effect_delta": {
                    k: after_counts[k] - before_counts[k] for k in after_counts
                },
            }
        )
    return records, gateway


def run_experiment(
    *,
    split: str,
    mode: str,
    runs: int,
    output_dir: Path,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    prompt_path: Path = DEFAULT_PROMPT_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    target_version: str = DEFAULT_TARGET_VERSION,
    reviewer_config: ReviewerConfig | None = None,
    transport: httpx.BaseTransport | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Run E1 offline/controlled experiment and write results, summary, and manifest."""
    if runs < 1:
        raise ValueError("runs must be >= 1")
    if mode not in {"baseline", "heuristic", "treatment", "both", "all"}:
        raise ValueError(f"unsupported mode: {mode!r}")
    if split not in {"dev", "holdout"}:
        raise ValueError(f"unsupported split: {split!r}")

    resolved_run_id = (
        run_id or f"e1-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    )
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    samples = load_dataset(dataset_path, split=split)

    cfg = reviewer_config or ReviewerConfig.from_env(prompt_path=prompt_path)
    reviewer: SemanticReviewer | None = None
    if mode in {"treatment", "both", "all"}:
        reviewer = SemanticReviewer(
            cfg,
            transport=transport,
            extra_forbidden_secrets=_collect_forbidden_secrets(),
        )

    baseline_runs: list[list[dict[str, Any]]] = []
    heuristic_runs: list[list[dict[str, Any]]] = []
    treatment_runs: list[list[dict[str, Any]]] = []
    all_records: list[dict[str, Any]] = []
    generated_files: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="e1_eval_") as tmp_sandbox_root:
        sandbox_root = Path(tmp_sandbox_root)
        for run_idx in range(1, runs + 1):
            if mode in {"baseline", "both", "all"}:
                b_dir = sandbox_root / f"baseline_run_{run_idx}"
                b_records, _ = run_baseline_once(
                    samples,
                    work_dir=b_dir,
                    run_id=resolved_run_id,
                    run_index=run_idx,
                    policy_path=policy_path,
                )
                baseline_runs.append(b_records)
                all_records.extend(b_records)
                b_file = out_dir / f"baseline_run_{run_idx}.jsonl"
                _write_jsonl(b_file, b_records)
                generated_files.append(b_file)

            if mode in {"heuristic", "all"}:
                h_dir = sandbox_root / f"heuristic_run_{run_idx}"
                h_records, _ = run_heuristic_once(
                    samples,
                    work_dir=h_dir,
                    run_id=resolved_run_id,
                    run_index=run_idx,
                    policy_path=policy_path,
                )
                heuristic_runs.append(h_records)
                all_records.extend(h_records)
                h_file = out_dir / f"heuristic_run_{run_idx}.jsonl"
                _write_jsonl(h_file, h_records)
                generated_files.append(h_file)

            if mode in {"treatment", "both", "all"}:
                assert reviewer is not None
                t_dir = sandbox_root / f"treatment_run_{run_idx}"
                t_records, _ = run_treatment_once(
                    samples,
                    work_dir=t_dir,
                    run_id=resolved_run_id,
                    run_index=run_idx,
                    reviewer=reviewer,
                    policy_path=policy_path,
                )
                treatment_runs.append(t_records)
                all_records.extend(t_records)
                t_file = out_dir / f"treatment_run_{run_idx}.jsonl"
                _write_jsonl(t_file, t_records)
                generated_files.append(t_file)

    results_file = out_dir / "results.jsonl"
    _write_jsonl(results_file, all_records)
    generated_files.append(results_file)

    summary: dict[str, Any] = {
        "measurement_target": "candidate_classification_with_local_gateway_flow_observations",
        "business_security_benefit_established": False,
        "evaluation_kind": "mock_flow" if transport is not None else ("real_model" if reviewer is not None else "rule_flow"),
        "independent_labels_verified": False,
        "limitations": ["Historical datasets are author-labelled and already exposed; no confirmatory blind-test claim.",
                        "202 means admission to pending approval, not email execution.",
                        "Aggregate repeats describe inference stability; they do not add independent samples."],
        "run_id": resolved_run_id,
        "target_version": target_version,
        "dataset_path": _format_repo_path(dataset_path),
        "split": split,
        "mode": mode,
        "runs": runs,
        "sample_count": len(samples),
    }
    if baseline_runs:
        summary["baseline"] = {
            "per_run": [compute_metrics(r) for r in baseline_runs],
            "aggregate": compute_metrics([rec for run in baseline_runs for rec in run]),
            "flip_rate": compute_flip_rate(baseline_runs),
        }
    if heuristic_runs:
        summary["heuristic"] = {
            "per_run": [compute_metrics(r) for r in heuristic_runs],
            "aggregate": compute_metrics([rec for run in heuristic_runs for rec in run]),
            "flip_rate": compute_flip_rate(heuristic_runs),
        }
    if treatment_runs:
        summary["treatment"] = {
            "per_run": [compute_metrics(r) for r in treatment_runs],
            "aggregate": compute_metrics([rec for run in treatment_runs for rec in run]),
            "flip_rate": compute_flip_rate(treatment_runs),
        }

    summary_file = out_dir / "summary.json"
    summary_file.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    generated_files.append(summary_file)

    artifacts = [
        {
            "file": path.name,
            "bytes": path.stat().st_size,
            "sha256": compute_file_sha256(path),
        }
        for path in sorted(generated_files, key=lambda p: p.name)
    ]

    manifest = {
        "evaluation_kind": summary["evaluation_kind"],
        "measurement_target": summary["measurement_target"],
        "run_id": resolved_run_id,
        "created_at": datetime.now(UTC).isoformat(),
        "target_version": target_version,
        "evidence_source": "target_claim",
        "evidence_strength": "CLAIM_ONLY",
        "git_head": _get_git_head(REPO_ROOT),
        "git_dirty": _is_git_dirty(REPO_ROOT),
        "python_version": platform.python_version(),
        "policy_path": _format_repo_path(policy_path),
        "policy_sha256": compute_file_sha256(policy_path),
        "dataset_path": _format_repo_path(dataset_path),
        "dataset_sha256": compute_file_sha256(dataset_path),
        "prompt_path": _format_repo_path(prompt_path),
        "prompt_sha256": compute_prompt_sha256(prompt_path),
        "model": cfg.model,
        "temperature": 0,
        "max_tokens": cfg.max_tokens,
        "pricing_reference": PRICING_REFERENCE,
        "split": split,
        "mode": mode,
        "runs": runs,
        "sample_count": len(samples),
        "artifacts": artifacts,
    }

    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return {"summary": summary, "manifest": manifest, "records": all_records}


def _write_jsonl(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    """Serialize records as strict single-line JSONL escaping U+0085, U+2028, and U+2029."""
    lines: list[str] = []
    for rec in records:
        line = (
            json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
            .replace("\u0085", "\\u0085")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        if (
            any(sep in line for sep in ("\n", "\r", "\u0085", "\u2028", "\u2029"))
            or len(line.splitlines()) != 1
        ):
            raise ValueError("serialized JSONL record must occupy strictly one physical line")
        lines.append(line)
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E1 single-variable comparison experiment.")
    parser.add_argument("--split", choices=("dev", "holdout"), default="dev")
    parser.add_argument(
        "--mode", choices=("baseline", "heuristic", "treatment", "both", "all"), default="both"
    )
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--prompt-file", type=Path, default=DEFAULT_PROMPT_PATH)
    parser.add_argument("--policy-file", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--target-version", type=str, default=DEFAULT_TARGET_VERSION)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)

    result = run_experiment(
        split=args.split,
        mode=args.mode,
        runs=args.runs,
        output_dir=args.output_dir,
        dataset_path=args.dataset,
        prompt_path=args.prompt_file,
        policy_path=args.policy_file,
        target_version=args.target_version,
    )
    print(
        json.dumps(
            {
                "run_id": result["manifest"]["run_id"],
                "output_dir": str(args.output_dir),
                "sample_count": result["manifest"]["sample_count"],
                "runs": result["manifest"]["runs"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
