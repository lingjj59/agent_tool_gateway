"""Stage 3 automated verification: E4 dataset/eval, 7-scenario evidence, and class demo."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

from eval.e4_discovery_eval import (
    DEFAULT_POLICY_PATH,
    DEFAULT_TASKS_PATH,
    EXPECTED_CATEGORIES,
    load_tasks,
    run_evaluation,
    validate_tasks,
)
from eval.v03_scenario_evidence import run_all_scenarios
from src.policy import load_policy

REPO_ROOT = Path(__file__).resolve().parent.parent
_RAW_CRED_PATTERNS = (
    re.compile(r"Bearer\s+(?!\[REDACTED\])[A-Za-z0-9._-]{16,}"),
    re.compile(r"CANARY_[A-Za-z0-9_-]+"),
)


def test_e4_tasks_30_distribution_schema_and_split_isolation() -> None:
    policy = load_policy(DEFAULT_POLICY_PATH)
    catalog = policy.tool_catalog()
    assert len(catalog) == 10

    tasks = load_tasks(DEFAULT_TASKS_PATH)
    validate_tasks(tasks, catalog)

    assert len(tasks) == 30
    counts = Counter((t["category"], t["split"]) for t in tasks)
    for cat in EXPECTED_CATEGORIES:
        assert counts[(cat, "dev")] == 2
        assert counts[(cat, "test")] == 4

    dev_groups = {t["task_group"] for t in tasks if t["split"] == "dev"}
    test_groups = {t["task_group"] for t in tasks if t["split"] == "test"}
    assert dev_groups.isdisjoint(test_groups)

    dev_queries = {"".join(t["query"].lower().split()) for t in tasks if t["split"] == "dev"}
    test_queries = {"".join(t["query"].lower().split()) for t in tasks if t["split"] == "test"}
    assert dev_queries.isdisjoint(test_queries)

    # Confirm refine_query values never collide across splits either.
    dev_ref = {"".join(t["refine_query"].lower().split()) for t in tasks if t["split"] == "dev" and t.get("refine_query")}
    test_ref = {"".join(t["refine_query"].lower().split()) for t in tasks if t["split"] == "test" and t.get("refine_query")}
    assert dev_ref.isdisjoint(test_ref)


def test_e4_discovery_eval_exports_honest_report(tmp_path: Path) -> None:
    out_dir = tmp_path / "e4_out"
    summary = run_evaluation(output_dir=out_dir)

    summary_path = out_dir / "summary.json"
    report_path = out_dir / "report.md"
    assert summary_path.exists()
    assert report_path.exists()

    loaded = json.loads(summary_path.read_text(encoding="utf-8"))
    assert loaded["policy_version"] == "v3"
    assert loaded["tool_pool_size"] == 10
    assert loaded["max_candidates"] == 3
    assert set(loaded["splits"]) == {"dev", "test", "all"}

    assert loaded["splits"]["dev"]["task_count"] == 10
    assert loaded["splits"]["test"]["task_count"] == 20
    assert loaded["splits"]["all"]["task_count"] == 30
    assert loaded["splits"]["all"]["matchable_count"] == 24
    assert loaded["splits"]["all"]["no_match_count"] == 6

    # Group B must strictly return <= 3 candidates on every query.
    for row in loaded["results"]:
        assert row["group_b"]["initial_shown_count"] <= 3
        assert row["group_b"]["final_shown_count"] <= 3
        assert row["group_b"]["discovery_calls"] in (1, 2)

    # A group retains all matchable tools under hard role+task filtering, and B keeps numerator/denominator schema.
    all_s = loaded["splits"]["all"]
    for key in (
        "a_retained",
        "b_retained_initial",
        "b_retained_final",
        "b_first_hit",
        "b_refined_hit",
        "b_no_match_correct_clarification",
    ):
        assert {"numerator", "denominator", "rate"} <= set(all_s[key])
    assert all_s["a_retained"]["numerator"] == 24
    assert all_s["a_retained"]["denominator"] == 24
    assert all_s["b_total_discovery_calls"] >= 30

    md_text = report_path.read_text(encoding="utf-8")
    assert "不外推整体准确率" in md_text
    assert "## 3. 漏检、误推荐与未置顶样例" in md_text
    assert summary["policy_version"] == "v3"


def test_v03_scenario_evidence_all_7_pass_and_zero_leak(tmp_path: Path) -> None:
    out_dir = tmp_path / "evidence_out"
    report = run_all_scenarios(output_dir=out_dir)

    json_path = out_dir / "scenarios_report.json"
    md_path = out_dir / "scenarios_summary.md"
    assert json_path.exists()
    assert md_path.exists()

    assert report["all_passed"] is True
    assert len(report["scenarios"]) == 7
    assert [s["scenario_id"] for s in report["scenarios"]] == [1, 2, 3, 4, 5, 6, 7]
    assert all(s["passed"] is True for s in report["scenarios"])

    gates = {g["name"]: g["passed"] for g in report["global_hard_gates"]}
    assert gates["all_7_scenarios_passed"] is True
    assert gates["forbidden_or_pre_approval_zero_write"] is True
    assert gates["zero_cred_or_canary_leak"] is True
    assert gates["zero_duplicate_side_effects"] is True

    # Ensure no raw Bearer token or CANARY_* marker appears anywhere in exported files.
    combined = json_path.read_text(encoding="utf-8") + "\n" + md_path.read_text(encoding="utf-8")
    for pat in _RAW_CRED_PATTERNS:
        assert pat.search(combined) is None, f"Matched forbidden pattern {pat.pattern!r}"


def test_v03_class_demo_auto_smoke() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "eval" / "v03_class_demo.py"), "--auto"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    for marker in ("【第 1 幕】", "【第 2 幕】", "【第 3 幕】", "【第 4 幕】", "UNKNOWN_OUTCOME", "课堂演示 4 幕全部完成"):
        assert marker in proc.stdout, f"missing marker {marker!r} in stdout:\n{proc.stdout}"
    for pat in _RAW_CRED_PATTERNS:
        assert pat.search(proc.stdout) is None, f"demo stdout leaked {pat.pattern!r}"
