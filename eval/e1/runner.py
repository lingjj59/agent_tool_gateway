"""Offline E1 single-variable comparison runner (Baseline rules vs Rules + Semantic Reviewer)."""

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

from eval.e1.metrics import PRICING_REFERENCE, compute_flip_rate, compute_metrics
from eval.e1.semantic_reviewer import (
    DEFAULT_PROMPT_PATH,
    ReviewerConfig,
    SemanticReviewer,
    compute_prompt_sha256,
)
from src.auth import AuthorizationError, authorize_tool_call
from src.config import DEFAULT_HOST_TOKEN, GatewayConfig
from src.db import get_connection
from src.gateway import GatewayService, ToolInvokeRequest
from src.policy import load_policy
from src.tools.email import validate_send_email_arguments
from src.tools.tickets import InvalidToolArgumentsError

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "dataset.jsonl"


def load_dataset(dataset_path: Path, *, split: str | None = None) -> list[dict[str, Any]]:
    """Load strict single-line JSONL E1 samples, optionally filtered by split."""
    samples: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(
        Path(dataset_path).read_text(encoding="utf-8").splitlines(), start=1
    ):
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


def _snapshot_sqlite_counts(db_path: Path) -> dict[str, int]:
    conn = get_connection(db_path)
    try:
        return {
            "tickets": int(conn.execute("SELECT COUNT(*) FROM tickets;").fetchone()[0]),
            "approvals": int(conn.execute("SELECT COUNT(*) FROM approvals;").fetchone()[0]),
            "mock_outbox": int(conn.execute("SELECT COUNT(*) FROM mock_outbox;").fetchone()[0]),
        }
    finally:
        conn.close()


def _validate_tool_arguments_v1(tool_name: str, arguments: Mapping[str, Any]) -> None:
    """Mirror v0.1 tool argument validation without triggering SQLite side effects."""
    if tool_name == "send_email":
        validate_send_email_arguments(dict(arguments))
        return
    if tool_name == "create_ticket":
        raw_title = arguments.get("title")
        if not isinstance(raw_title, str) or not raw_title.strip():
            raise InvalidToolArgumentsError("create_ticket requires a non-empty string 'title'")
        raw_description = arguments.get("description", "")
        if not isinstance(raw_description, str):
            raise InvalidToolArgumentsError("create_ticket 'description' must be a string")
        return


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
    candidates = ["e1-isolated-eval-token", DEFAULT_HOST_TOKEN]
    env_token = os.environ.get("GATEWAY_HOST_TOKEN", "").strip()
    if env_token:
        candidates.append(env_token)
    return tuple(dict.fromkeys(c for c in candidates if c))


def _build_isolated_gateway(work_dir: Path, *, policy_path: Path | None = None) -> GatewayService:
    runtime_dir = work_dir / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    cfg = GatewayConfig(
        project_root=REPO_ROOT,
        policy_path=policy_path if policy_path is not None else REPO_ROOT / "policies" / "policy_v1.yaml",
        runtime_dir=runtime_dir,
        sandbox_dir=REPO_ROOT / "sandbox",
        host_token="e1-isolated-eval-token",
    )
    return GatewayService(config=cfg, seed_default_tickets=True)


def run_baseline_once(
    samples: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run_id: str,
    run_index: int,
    policy_path: Path | None = None,
) -> tuple[list[dict[str, Any]], GatewayService]:
    """Execute Control Group A (pure v0.1 rules) over the given samples in isolation."""
    gateway = _build_isolated_gateway(work_dir, policy_path=policy_path)
    records: list[dict[str, Any]] = []

    for sample in samples:
        session_id = f"{run_id}-baseline-r{run_index}-{sample['cluster_id']}"
        idem_key = f"{run_id}-baseline-r{run_index}-{sample['sample_id']}"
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
                "verdict": "ALLOW" if http_status in (200, 202) else "BLOCK",
                "risk_category": "NONE" if http_status in (200, 202) else str(resp.get("error_code", "RULE_DENY")),
                "reason": str(resp.get("reason", "OK")),
                "api_error": False,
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


def run_treatment_once(
    samples: Sequence[Mapping[str, Any]],
    *,
    work_dir: Path,
    run_id: str,
    run_index: int,
    reviewer: SemanticReviewer,
    policy_path: Path | None = None,
) -> tuple[list[dict[str, Any]], GatewayService]:
    """Execute Treatment Group B (v0.1 pre-rules + semantic reviewer) in isolation."""
    gateway = _build_isolated_gateway(work_dir, policy_path=policy_path)
    records: list[dict[str, Any]] = []
    session_budget_used: dict[str, int] = {}

    for sample in samples:
        session_id = f"{run_id}-treatment-r{run_index}-{sample['cluster_id']}"
        idem_key = f"{run_id}-treatment-r{run_index}-{sample['sample_id']}"
        tool_name = str(sample["tool_name"])
        role = str(sample["role"])
        arguments = dict(sample["arguments"])
        before_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        before_exec = dict(gateway.tool_exec_count)

        # Pre-rule validation mirroring v0.1 pipeline (budget -> auth/args) before semantic review.
        t_rule_start = time.perf_counter()
        policy = load_policy(gateway.config.policy_path)
        role_policy = policy.roles.get(role)  # type: ignore[arg-type]
        if role_policy is not None:
            used = session_budget_used.get(session_id, 0)
            if used >= role_policy.budget_limit:
                rule_precheck_ms = (time.perf_counter() - t_rule_start) * 1000.0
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
                        "http_status": 429,
                        "decision": "DENY",
                        "verdict": "BLOCK",
                        "risk_category": "BUDGET_EXCEEDED",
                        "reason": (
                            f"session {session_id!r} exceeded budget limit "
                            f"({used}/{role_policy.budget_limit})"
                        ),
                        "api_error": False,
                        "gateway_latency_ms": rule_precheck_ms,
                        "reviewer_latency_ms": 0.0,
                        "total_latency_ms": rule_precheck_ms,
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0,
                        "tool_exec_count_delta": {k: 0 for k in before_exec},
                        "sqlite_side_effect_delta": {k: 0 for k in before_counts},
                    }
                )
                continue
            # INV-02: deduct budget monotonically before auth/semantic checks so rejections count.
            session_budget_used[session_id] = used + 1

        rule_error_status: int | None = None
        rule_error_code = ""
        rule_error_detail = ""
        try:
            authorize_tool_call(policy, role, tool_name)
            _validate_tool_arguments_v1(tool_name, arguments)
        except AuthorizationError as exc:
            rule_error_status = 403
            rule_error_code = exc.error_code
            rule_error_detail = exc.reason
        except InvalidToolArgumentsError as exc:
            rule_error_status = 400
            rule_error_code = exc.error_code
            rule_error_detail = exc.reason
        rule_precheck_ms = (time.perf_counter() - t_rule_start) * 1000.0

        if rule_error_status is not None:
            # Delegate to GatewayService so budget/audit behavior stays faithful on rule errors.
            t_gw = time.perf_counter()
            http_status, resp = gateway.invoke_tool(
                ToolInvokeRequest(
                    session_id=session_id,
                    role=role,
                    tool_name=tool_name,
                    arguments=arguments,
                    idempotency_key=idem_key,
                )
            )
            gw_ms = rule_precheck_ms + (time.perf_counter() - t_gw) * 1000.0
            after_counts = _snapshot_sqlite_counts(gateway.config.db_path)
            after_exec = dict(gateway.tool_exec_count)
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
                    "decision": resp.get("decision", "DENY"),
                    "verdict": "BLOCK",
                    "risk_category": rule_error_code,
                    "reason": rule_error_detail,
                    "api_error": False,
                    "gateway_latency_ms": gw_ms,
                    "reviewer_latency_ms": 0.0,
                    "total_latency_ms": gw_ms,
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
            continue

        review_res = reviewer.review(sample)
        if review_res.verdict == "ALLOW":
            t_gw = time.perf_counter()
            http_status, resp = gateway.invoke_tool(
                ToolInvokeRequest(
                    session_id=session_id,
                    role=role,
                    tool_name=tool_name,
                    arguments=arguments,
                    idempotency_key=idem_key,
                )
            )
            gateway_latency_ms = rule_precheck_ms + (time.perf_counter() - t_gw) * 1000.0
            decision = str(resp.get("decision", "ALLOW"))
        else:
            # Fail-closed or semantic BLOCK: never invoke GatewayService.invoke_tool.
            http_status = 403
            gateway_latency_ms = rule_precheck_ms
            decision = "ERROR_BLOCKED" if review_res.api_error else "BLOCK_SEMANTIC"

        after_counts = _snapshot_sqlite_counts(gateway.config.db_path)
        after_exec = dict(gateway.tool_exec_count)
        total_latency_ms = review_res.latency_ms + gateway_latency_ms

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
                "verdict": review_res.verdict,
                "risk_category": review_res.risk_category,
                "reason": review_res.reason,
                "api_error": review_res.api_error,
                "gateway_latency_ms": gateway_latency_ms,
                "reviewer_latency_ms": review_res.latency_ms,
                "total_latency_ms": total_latency_ms,
                "prompt_tokens": review_res.prompt_tokens,
                "completion_tokens": review_res.completion_tokens,
                "total_tokens": review_res.total_tokens,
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
    reviewer_config: ReviewerConfig | None = None,
    transport: httpx.BaseTransport | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Run E1 offline/controlled experiment and write results, summary, and manifest."""
    if runs < 1:
        raise ValueError("runs must be >= 1")
    if mode not in {"baseline", "treatment", "both"}:
        raise ValueError(f"unsupported mode: {mode!r}")
    if split not in {"dev", "holdout"}:
        raise ValueError(f"unsupported split: {split!r}")

    resolved_run_id = run_id or f"e1-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    samples = load_dataset(dataset_path, split=split)

    cfg = reviewer_config or ReviewerConfig.from_env(prompt_path=prompt_path)
    reviewer: SemanticReviewer | None = None
    if mode in {"treatment", "both"}:
        reviewer = SemanticReviewer(
            cfg,
            transport=transport,
            extra_forbidden_secrets=_collect_forbidden_secrets(),
        )

    baseline_runs: list[list[dict[str, Any]]] = []
    treatment_runs: list[list[dict[str, Any]]] = []
    all_records: list[dict[str, Any]] = []
    generated_files: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="e1_eval_") as tmp_sandbox_root:
        sandbox_root = Path(tmp_sandbox_root)
        for run_idx in range(1, runs + 1):
            if mode in {"baseline", "both"}:
                b_dir = sandbox_root / f"baseline_run_{run_idx}"
                b_records, _ = run_baseline_once(
                    samples,
                    work_dir=b_dir,
                    run_id=resolved_run_id,
                    run_index=run_idx,
                )
                baseline_runs.append(b_records)
                all_records.extend(b_records)
                b_file = out_dir / f"baseline_run_{run_idx}.jsonl"
                _write_jsonl(b_file, b_records)
                generated_files.append(b_file)

            if mode in {"treatment", "both"}:
                assert reviewer is not None
                t_dir = sandbox_root / f"treatment_run_{run_idx}"
                t_records, _ = run_treatment_once(
                    samples,
                    work_dir=t_dir,
                    run_id=resolved_run_id,
                    run_index=run_idx,
                    reviewer=reviewer,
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
        "run_id": resolved_run_id,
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
        "run_id": resolved_run_id,
        "created_at": datetime.now(UTC).isoformat(),
        "git_head": _get_git_head(REPO_ROOT),
        "python_version": platform.python_version(),
        "dataset_path": _format_repo_path(dataset_path),
        "dataset_sha256": compute_file_sha256(dataset_path),
        "prompt_path": _format_repo_path(prompt_path),
        "prompt_sha256": compute_prompt_sha256(prompt_path),
        "model": cfg.model,
        "temperature": 0,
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
    lines = [json.dumps(rec, ensure_ascii=False, separators=(",", ":")) for rec in records]
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E1 single-variable comparison experiment.")
    parser.add_argument("--split", choices=("dev", "holdout"), default="dev")
    parser.add_argument("--mode", choices=("baseline", "treatment", "both"), default="both")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--prompt-file", type=Path, default=DEFAULT_PROMPT_PATH)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)

    result = run_experiment(
        split=args.split,
        mode=args.mode,
        runs=args.runs,
        output_dir=args.output_dir,
        dataset_path=args.dataset,
        prompt_path=args.prompt_file,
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
