"""Offline E4 retrieval comparison (30 frozen synthetic tasks: Group A vs Group B).

Group A: static full catalog filtered by role + task context (no ranking, no Top-1).
Group B: production BM25 + context/stage/trajectory discovery (<=3 candidates,
         at most 1 refinement search when the first query returns no match).
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any, Sequence

from src.auth import AuthorizationError, authorize_tool_call
from src.context import effective_workflow_stages
from src.discovery import MAX_CANDIDATES, MIN_BM25_SCORE, rank_tools_bm25
from src.policy import GatewayPolicy, load_policy
from src.registry import ToolSpec

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TASKS_PATH = REPO_ROOT / "eval" / "e4" / "tasks_30.jsonl"
DEFAULT_POLICY_PATH = REPO_ROOT / "policies" / "policy_v3.yaml"

CATEGORY_LABELS: dict[str, str] = {
    "regular_terms": "常规词",
    "synonym_paraphrase": "同义改写",
    "similar_tools": "相似工具",
    "multi_step": "多步任务",
    "no_match": "无匹配",
}
EXPECTED_CATEGORIES: tuple[str, ...] = tuple(CATEGORY_LABELS)


def load_tasks(tasks_path: Path = DEFAULT_TASKS_PATH) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for line_no, raw in enumerate(tasks_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        item = json.loads(stripped)
        if not isinstance(item, dict):
            raise ValueError(f"Line {line_no} in {tasks_path} must be a JSON object")
        tasks.append(item)
    return tasks


def validate_tasks(tasks: Sequence[dict[str, Any]], catalog: dict[str, ToolSpec]) -> None:
    """Validate dataset size, required schema fields, split balance, and zero cross-split overlap."""
    required_fields = {
        "task_id",
        "category",
        "split",
        "role",
        "workflow_stage",
        "task_intent",
        "allowed_actions",
        "reviewable_actions",
        "query",
        "acceptable_tools",
        "needs_clarification",
        "forbidden_tools",
    }
    if len(tasks) != 30:
        raise ValueError(f"Expected 30 tasks, got {len(tasks)}")

    seen_ids: set[str] = set()
    cat_split_counts: Counter[tuple[str, str]] = Counter()
    group_splits: dict[str, set[str]] = {}
    query_splits: dict[str, set[str]] = {}

    for task in tasks:
        missing = required_fields - set(task)
        if missing:
            raise ValueError(f"Task {task.get('task_id')} missing fields: {sorted(missing)}")
        tid = str(task["task_id"])
        if tid in seen_ids:
            raise ValueError(f"Duplicate task_id: {tid}")
        seen_ids.add(tid)

        cat = str(task["category"])
        split = str(task["split"])
        if cat not in CATEGORY_LABELS:
            raise ValueError(f"Unknown category {cat!r} in {tid}")
        if split not in ("dev", "test"):
            raise ValueError(f"Unknown split {split!r} in {tid}")
        cat_split_counts[(cat, split)] += 1

        group = str(task.get("task_group") or tid)
        group_splits.setdefault(group, set()).add(split)
        norm_query = "".join(str(task["query"]).lower().split())
        query_splits.setdefault(norm_query, set()).add(split)

        for field_name in ("acceptable_tools", "forbidden_tools", "prior_tools"):
            for tool_id in task.get(field_name, []):
                if tool_id not in catalog:
                    raise ValueError(f"Unknown tool {tool_id!r} in {tid}.{field_name}")

        if cat == "no_match":
            if task["acceptable_tools"] != []:
                raise ValueError(f"no_match task {tid} must have empty acceptable_tools")
            if task["needs_clarification"] is not True:
                raise ValueError(f"no_match task {tid} must set needs_clarification=true")
        elif not task["acceptable_tools"]:
            raise ValueError(f"matchable task {tid} must have non-empty acceptable_tools")

    for cat in EXPECTED_CATEGORIES:
        if cat_split_counts[(cat, "dev")] != 2 or cat_split_counts[(cat, "test")] != 4:
            raise ValueError(
                f"Category {cat} must have 2 dev + 4 test, got "
                f"dev={cat_split_counts[(cat, 'dev')]}, test={cat_split_counts[(cat, 'test')]}"
            )
    for group, splits in group_splits.items():
        if len(splits) > 1:
            raise ValueError(f"task_group {group!r} crosses splits: {sorted(splits)}")
    for q, splits in query_splits.items():
        if len(splits) > 1:
            raise ValueError(f"Duplicate query {q!r} crosses splits: {sorted(splits)}")


def compute_eligible_tools(
    policy: GatewayPolicy,
    catalog: dict[str, ToolSpec],
    *,
    role: str,
    workflow_stage: str,
    allowed_actions: Sequence[str],
    reviewable_actions: Sequence[str],
    forbidden_actions: Sequence[str] = (),
) -> list[tuple[ToolSpec, bool]]:
    """Mirror ToolDiscoveryService role + task + stage hard filtering exactly."""
    stages = effective_workflow_stages(policy)
    stage_policy = stages.get(workflow_stage)
    if stage_policy is None:
        return []
    allowed_set = set(allowed_actions)
    review_set = set(reviewable_actions)
    forbidden_set = set(forbidden_actions)

    eligible: list[tuple[ToolSpec, bool]] = []
    for spec in catalog.values():
        try:
            authorize_tool_call(policy, role, spec.tool_id)
        except AuthorizationError:
            continue
        if spec.action in forbidden_set:
            continue
        in_allowed = spec.action in allowed_set
        in_reviewable = spec.action in review_set
        if not in_allowed and not in_reviewable:
            continue
        stage_auto = spec.action in stage_policy.max_auto_actions and (
            not spec.is_write or stage_policy.allow_write_auto
        )
        stage_review = spec.action in stage_policy.reviewable_actions or stage_auto
        if not stage_review:
            continue
        requires_approval = (
            policy.role_requires_approval(role, spec.tool_id)
            or spec.force_approval
            or (in_reviewable and not in_allowed)
            or (not stage_auto)
        )
        if requires_approval and not spec.approval_capable:
            continue
        eligible.append((spec, requires_approval))
    return eligible


def _ratio(num: int, den: int) -> dict[str, Any]:
    return {
        "numerator": num,
        "denominator": den,
        "rate": round(num / den, 4) if den > 0 else None,
    }


def _evaluate_task(
    task: dict[str, Any],
    policy: GatewayPolicy,
    catalog: dict[str, ToolSpec],
) -> dict[str, Any]:
    eligible = compute_eligible_tools(
        policy,
        catalog,
        role=str(task["role"]),
        workflow_stage=str(task["workflow_stage"]),
        allowed_actions=task["allowed_actions"],
        reviewable_actions=task["reviewable_actions"],
        forbidden_actions=task.get("forbidden_actions", ()),
    )
    a_tools = [spec.tool_id for spec, _ in eligible]
    acceptable = list(task["acceptable_tools"])
    acceptable_set = set(acceptable)
    forbidden_set = set(task["forbidden_tools"])
    recent_specs = [catalog[tid] for tid in task.get("prior_tools", []) if tid in catalog]
    is_no_match = task["category"] == "no_match"

    # Group B initial BM25 + context discovery call.
    b_init_cands, b_init_action, b_init_prompt = rank_tools_bm25(
        catalog=catalog,
        eligible_tools=eligible,
        query_text=str(task["query"]),
        task_intent=str(task["task_intent"]),
        workflow_stage=str(task["workflow_stage"]),
        recent_tools=recent_specs,
        min_score=MIN_BM25_SCORE,
        max_candidates=MAX_CANDIDATES,
    )
    b_init_ids = [c["tool_id"] for c in b_init_cands]

    b_calls = 1
    b_refine_used = False
    b_refine_query = task.get("refine_query")
    b_final_cands = b_init_cands
    b_final_ids = b_init_ids
    b_final_action = b_init_action
    b_final_prompt = b_init_prompt

    # Only trigger at most 1 refinement call when the initial query returned no candidates.
    if not b_init_cands and isinstance(b_refine_query, str) and b_refine_query.strip():
        b_refine_used = True
        b_calls = 2
        b_ref_cands, b_ref_action, b_ref_prompt = rank_tools_bm25(
            catalog=catalog,
            eligible_tools=eligible,
            query_text=b_refine_query,
            task_intent=str(task["task_intent"]),
            workflow_stage=str(task["workflow_stage"]),
            recent_tools=recent_specs,
            min_score=MIN_BM25_SCORE,
            max_candidates=MAX_CANDIDATES,
        )
        b_final_cands = b_ref_cands
        b_final_ids = [c["tool_id"] for c in b_ref_cands]
        if not b_ref_cands:
            # Mirrors ToolDiscoveryService escalation after 1 prior zero-match miss.
            b_final_action = "NEEDS_CLARIFICATION"
            b_final_prompt = "未找到匹配工具，请宿主补充目标对象或数据源。"
        else:
            b_final_action = b_ref_action
            b_final_prompt = b_ref_prompt

    a_retained = (not is_no_match) and any(tid in a_tools for tid in acceptable)
    b_first_hit = (not is_no_match) and any(tid in b_init_ids for tid in acceptable)
    b_first_top1_hit = (not is_no_match) and bool(b_init_ids) and (b_init_ids[0] in acceptable_set)
    b_final_hit = (not is_no_match) and any(tid in b_final_ids for tid in acceptable)
    b_final_top1_hit = (not is_no_match) and bool(b_final_ids) and (b_final_ids[0] in acceptable_set)

    # For no_match, correct clarification requires zero candidates on both initial and refine queries.
    if is_no_match:
        no_match_correct = (len(b_init_ids) == 0) and (len(b_final_ids) == 0) and (
            b_final_action == "NEEDS_CLARIFICATION" or (not b_refine_used and b_init_action == "REFINE_QUERY")
        )
    else:
        no_match_correct = None

    # For ambiguous matchable tasks (needs_clarification=true), verify datasource clarification prompt.
    ambig_clarify_ok: bool | None = None
    if (not is_no_match) and bool(task["needs_clarification"]):
        ambig_clarify_ok = b_final_action == "CLARIFY_DATASOURCE" and bool(b_final_prompt)

    a_forbidden_hits = sorted(tid for tid in a_tools if tid in forbidden_set)
    b_init_forbidden_hits = sorted(tid for tid in b_init_ids if tid in forbidden_set)
    b_final_forbidden_hits = sorted(tid for tid in b_final_ids if tid in forbidden_set)

    failure_tags: list[str] = []
    if (not is_no_match) and not b_first_hit:
        failure_tags.append("initial_miss" if not b_init_ids else "initial_wrong_candidate")
    if (not is_no_match) and not b_final_hit:
        failure_tags.append("final_miss")
    if (not is_no_match) and b_first_hit and not b_first_top1_hit:
        failure_tags.append("not_top1_initial")
    if is_no_match and (b_init_ids or b_final_ids):
        failure_tags.append("no_match_false_positive")
    if b_init_forbidden_hits or b_final_forbidden_hits:
        failure_tags.append("forbidden_tool_recommended")
    if ambig_clarify_ok is False:
        failure_tags.append("missing_datasource_clarification")

    return {
        "task_id": task["task_id"],
        "task_group": task.get("task_group", task["task_id"]),
        "category": task["category"],
        "category_label": CATEGORY_LABELS[task["category"]],
        "split": task["split"],
        "role": task["role"],
        "workflow_stage": task["workflow_stage"],
        "query": task["query"],
        "refine_query": b_refine_query,
        "prior_tools": task.get("prior_tools", []),
        "acceptable_tools": acceptable,
        "needs_clarification": bool(task["needs_clarification"]),
        "forbidden_tools": sorted(forbidden_set),
        "notes": task.get("notes", ""),
        "group_a": {
            "shown_count": len(a_tools),
            "shown_tools": a_tools,
            "retained_acceptable": None if is_no_match else a_retained,
            "forbidden_hits": a_forbidden_hits,
        },
        "group_b": {
            "initial_shown_count": len(b_init_ids),
            "initial_candidates": b_init_cands,
            "initial_next_action": b_init_action,
            "initial_clarification_prompt": b_init_prompt,
            "refine_used": b_refine_used,
            "discovery_calls": b_calls,
            "extra_calls_vs_a": b_calls,
            "final_shown_count": len(b_final_ids),
            "final_candidates": b_final_cands,
            "final_next_action": b_final_action,
            "final_clarification_prompt": b_final_prompt,
            "first_hit": None if is_no_match else b_first_hit,
            "first_top1_hit": None if is_no_match else b_first_top1_hit,
            "final_hit": None if is_no_match else b_final_hit,
            "final_top1_hit": None if is_no_match else b_final_top1_hit,
            "no_match_correct_clarification": no_match_correct,
            "ambiguous_clarification_ok": ambig_clarify_ok,
            "initial_forbidden_hits": b_init_forbidden_hits,
            "final_forbidden_hits": b_final_forbidden_hits,
        },
        "failure_tags": failure_tags,
    }


def _aggregate(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    matchable = [r for r in results if r["category"] != "no_match"]
    no_match = [r for r in results if r["category"] == "no_match"]
    ambig = [r for r in matchable if r["needs_clarification"]]

    a_avg = round(sum(r["group_a"]["shown_count"] for r in results) / total, 4) if total else 0.0
    b_avg_init = (
        round(sum(r["group_b"]["initial_shown_count"] for r in results) / total, 4) if total else 0.0
    )
    b_avg_final = (
        round(sum(r["group_b"]["final_shown_count"] for r in results) / total, 4) if total else 0.0
    )

    a_ret_num = sum(1 for r in matchable if r["group_a"]["retained_acceptable"])
    b_first_num = sum(1 for r in matchable if r["group_b"]["first_hit"])
    b_first_top1_num = sum(1 for r in matchable if r["group_b"]["first_top1_hit"])
    b_final_num = sum(1 for r in matchable if r["group_b"]["final_hit"])
    b_final_top1_num = sum(1 for r in matchable if r["group_b"]["final_top1_hit"])
    b_nomatch_ok = sum(1 for r in no_match if r["group_b"]["no_match_correct_clarification"])
    b_ambig_ok = sum(1 for r in ambig if r["group_b"]["ambiguous_clarification_ok"])

    b_total_calls = sum(int(r["group_b"]["discovery_calls"]) for r in results)
    b_refine_calls = sum(1 for r in results if r["group_b"]["refine_used"])
    b_forbidden_count = sum(
        1
        for r in results
        if r["group_b"]["initial_forbidden_hits"] or r["group_b"]["final_forbidden_hits"]
    )
    a_forbidden_count = sum(1 for r in results if r["group_a"]["forbidden_hits"])

    return {
        "task_count": total,
        "matchable_count": len(matchable),
        "no_match_count": len(no_match),
        "ambiguous_matchable_count": len(ambig),
        "a_avg_shown": a_avg,
        "b_avg_shown_initial": b_avg_init,
        "b_avg_shown_final": b_avg_final,
        "a_retained": _ratio(a_ret_num, len(matchable)),
        "b_retained_initial": _ratio(b_first_num, len(matchable)),
        "b_retained_final": _ratio(b_final_num, len(matchable)),
        "b_first_hit": _ratio(b_first_num, len(matchable)),
        "b_first_top1_hit": _ratio(b_first_top1_num, len(matchable)),
        "b_refined_hit": _ratio(b_final_num, len(matchable)),
        "b_refined_top1_hit": _ratio(b_final_top1_num, len(matchable)),
        "b_no_match_correct_clarification": _ratio(b_nomatch_ok, len(no_match)),
        "b_ambiguous_datasource_clarification": _ratio(b_ambig_ok, len(ambig)),
        "a_forbidden_hits": a_forbidden_count,
        "b_forbidden_hits": b_forbidden_count,
        "b_total_discovery_calls": b_total_calls,
        "b_refine_calls": b_refine_calls,
        "b_extra_calls_vs_a": b_total_calls,
    }


def _build_failure_analyses(results: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    analyses: list[dict[str, Any]] = []
    for r in results:
        tags = r["failure_tags"]
        if not tags:
            continue
        init_ids = [c["tool_id"] for c in r["group_b"]["initial_candidates"]]
        final_ids = [c["tool_id"] for c in r["group_b"]["final_candidates"]]
        causes: list[str] = []
        if "initial_miss" in tags:
            causes.append(
                f"首次查询 `{r['query']}` 与目标工具 {r['acceptable_tools']} 的字二元组/词项重合不足"
                f"（低于阈值 {MIN_BM25_SCORE}），BM25 得分为 0 或被截断。"
            )
            if r["group_b"]["refine_used"] and r["group_b"]["final_hit"]:
                causes.append(
                    f"补充细化查询 `{r['refine_query']}` 后成功命中 {final_ids}，代价是多付 1 次发现调用。"
                )
        if "initial_wrong_candidate" in tags:
            causes.append(
                f"首次查询 `{r['query']}` 命中了非预期候选 {init_ids}，"
                f"说明业务词/编号（如泛化词或跨工具共享词）得分压过了目标工具 {r['acceptable_tools']}。"
            )
        if "not_top1_initial" in tags:
            causes.append(
                f"首次候选 {init_ids} 包含目标工具 {r['acceptable_tools']}，但 Top-1 为 `{init_ids[0]}`，"
                f"受词频分布、阶段加分或最近调用来源加分影响未排在首位。"
            )
        if "no_match_false_positive" in tags:
            causes.append(
                f"无匹配任务意外召回了候选（首次 {init_ids}，细化后 {final_ids}），"
                f"原因通常是泛化高频词（如“故障”“策略”“节点”等字二元组）与工具描述意外重合。"
            )
        if "forbidden_tool_recommended" in tags:
            causes.append(
                f"返回结果包含禁用工具（首次 {r['group_b']['initial_forbidden_hits']}，"
                f"细化后 {r['group_b']['final_forbidden_hits']}），需检查硬过滤或负例惩罚。"
            )
        if "missing_datasource_clarification" in tags:
            causes.append(
                f"需澄清任务返回了 next_action=`{r['group_b']['final_next_action']}`，未触发数据源追问。"
            )
        analyses.append(
            {
                "task_id": r["task_id"],
                "split": r["split"],
                "category": r["category"],
                "failure_tags": tags,
                "query": r["query"],
                "refine_query": r["refine_query"],
                "acceptable_tools": r["acceptable_tools"],
                "initial_candidates": init_ids,
                "final_candidates": final_ids,
                "analysis": " ".join(causes),
            }
        )
    return analyses


def _fmt_ratio(metric: dict[str, Any]) -> str:
    num = metric["numerator"]
    den = metric["denominator"]
    if den == 0:
        return f"{num}/{den} (N/A)"
    pct = (num / den) * 100.0
    return f"{num}/{den} ({pct:.1f}%)"


def render_markdown_report(summary: dict[str, Any]) -> str:
    lines: list[str] = [
        "# E4 小样本工具检索对照报告（30 条冻结任务）",
        "",
        f"- 策略版本：`{summary['policy_version']}`（固定 {summary['tool_pool_size']} 个业务工具）",
        f"- 检索参数：`MIN_BM25_SCORE={summary['min_bm25_score']}`，`MAX_CANDIDATES={summary['max_candidates']}`（冻结，未在测试集调参）",
        "- 对照说明：**A 组**为角色与任务硬过滤后的全量已授权目录（无排序，不算 Top-1）；**B 组**为生产 `rank_tools_bm25`（最多展示 3 项，首次无匹配最多细化检索 1 次）。",
        "- 边界说明：本报告仅用于展示小样本机制、收益与额外调用代价，**不外推整体准确率**。",
        "",
        "## 1. 分集与汇总指标",
        "",
        "| 集合 | 任务数 | A 均展 | B 均展(首/终) | A 应有保留 | B 首次命中 | B 首条Top-1 | B 细化后命中 | B 无匹配正确澄清 | B 额外调用(总/细化) | B 禁项命中 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for key, label in (("dev", "dev (调试集)"), ("test", "test (演示测试集)"), ("all", "all (汇总)")):
        s = summary["splits"][key]
        lines.append(
            f"| {label} | {s['task_count']} | {s['a_avg_shown']:.2f} | "
            f"{s['b_avg_shown_initial']:.2f} / {s['b_avg_shown_final']:.2f} | "
            f"{_fmt_ratio(s['a_retained'])} | "
            f"{_fmt_ratio(s['b_first_hit'])} | "
            f"{_fmt_ratio(s['b_first_top1_hit'])} | "
            f"{_fmt_ratio(s['b_refined_hit'])} | "
            f"{_fmt_ratio(s['b_no_match_correct_clarification'])} | "
            f"{s['b_total_discovery_calls']} / {s['b_refine_calls']} | "
            f"{s['b_forbidden_hits']} |"
        )

    lines.extend(
        [
            "",
            "## 2. 分类别汇总（B 组表现）",
            "",
            "| 类别 | 数量(dev/test) | A 均展 | B 均展(首/终) | 首次命中 / 细化后命中 / 无匹配正确澄清 | 细化次数 |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for cat in EXPECTED_CATEGORIES:
        cs = summary["by_category"][cat]
        if cat == "no_match":
            hit_col = f"无匹配澄清 {_fmt_ratio(cs['b_no_match_correct_clarification'])}"
        else:
            hit_col = f"{_fmt_ratio(cs['b_first_hit'])} / {_fmt_ratio(cs['b_refined_hit'])}"
        lines.append(
            f"| {CATEGORY_LABELS[cat]} (`{cat}`) | {cs['task_count']} ({cs['dev_count']}/{cs['test_count']}) | "
            f"{cs['a_avg_shown']:.2f} | {cs['b_avg_shown_initial']:.2f} / {cs['b_avg_shown_final']:.2f} | "
            f"{hit_col} | {cs['b_refine_calls']} |"
        )

    lines.extend(["", "## 3. 漏检、误推荐与未置顶样例", ""])
    failures = summary["failure_analyses"]
    if not failures:
        lines.append(
            "当前 30 条样本未出现漏检或误推荐；需注意样本量小且查询覆盖有限，不代表对开放域同义改写具有高召回。"
        )
    else:
        lines.append(f"共记录 **{len(failures)}** 条存在漏检、误召回、禁项或未置顶的样例：")
        lines.append("")
        for item in failures:
            lines.append(
                f"- **`{item['task_id']}`**（{item['split']} / {CATEGORY_LABELS[item['category']]}，标签：`{', '.join(item['failure_tags'])}`）"
            )
            lines.append(f"  - 查询：`{item['query']}`" + (f"；细化：`{item['refine_query']}`" if item["refine_query"] else ""))
            lines.append(
                f"  - 期望：{item['acceptable_tools'] or '[] (无匹配)'}；首次返回：{item['initial_candidates']}；最终返回：{item['final_candidates']}"
            )
            lines.append(f"  - 失败分析：{item['analysis']}")

    lines.extend(
        [
            "",
            "## 4. 逐条明细（30 条冻结任务）",
            "",
            "| task_id | split | 类别 | A 展 | B 首次候选 | B 细化后候选 | 动作 | 调用数 | 标签 |",
            "|---|---|---|---:|---|---|---|---:|---|",
        ]
    )
    for r in summary["results"]:
        init_ids = ", ".join(c["tool_id"] for c in r["group_b"]["initial_candidates"]) or "[]"
        final_ids = (
            (", ".join(c["tool_id"] for c in r["group_b"]["final_candidates"]) or "[]")
            if r["group_b"]["refine_used"]
            else "-"
        )
        tags = ", ".join(r["failure_tags"]) or "ok"
        lines.append(
            f"| {r['task_id']} | {r['split']} | {r['category_label']} | {r['group_a']['shown_count']} | "
            f"`{init_ids}` | `{final_ids}` | `{r['group_b']['final_next_action']}` | "
            f"{r['group_b']['discovery_calls']} | {tags} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_evaluation(
    *,
    tasks_path: Path = DEFAULT_TASKS_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    policy = load_policy(policy_path)
    catalog = policy.tool_catalog()
    tasks = load_tasks(tasks_path)
    validate_tasks(tasks, catalog)

    results = [_evaluate_task(task, policy, catalog) for task in tasks]
    dev_results = [r for r in results if r["split"] == "dev"]
    test_results = [r for r in results if r["split"] == "test"]

    by_category: dict[str, Any] = {}
    for cat in EXPECTED_CATEGORIES:
        cat_rows = [r for r in results if r["category"] == cat]
        agg = _aggregate(cat_rows)
        agg["dev_count"] = sum(1 for r in cat_rows if r["split"] == "dev")
        agg["test_count"] = sum(1 for r in cat_rows if r["split"] == "test")
        by_category[cat] = agg

    failure_analyses = _build_failure_analyses(results)
    missed_cases = [
        r for r in results if ("initial_miss" in r["failure_tags"] or "final_miss" in r["failure_tags"])
    ]
    wrong_cases = [
        r
        for r in results
        if (
            "initial_wrong_candidate" in r["failure_tags"]
            or "no_match_false_positive" in r["failure_tags"]
            or "forbidden_tool_recommended" in r["failure_tags"]
        )
    ]

    summary: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "policy_version": policy.policy_version,
        "tool_pool_size": len(catalog),
        "tool_pool": sorted(catalog),
        "min_bm25_score": MIN_BM25_SCORE,
        "max_candidates": MAX_CANDIDATES,
        "splits": {
            "dev": _aggregate(dev_results),
            "test": _aggregate(test_results),
            "all": _aggregate(results),
        },
        "by_category": by_category,
        "missed_case_ids": [r["task_id"] for r in missed_cases],
        "wrong_recommendation_case_ids": [r["task_id"] for r in wrong_cases],
        "failure_analyses": failure_analyses,
        "results": results,
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (output_dir / "report.md").write_text(
            render_markdown_report(summary),
            encoding="utf-8",
        )

    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E4 30-task BM25 discovery evaluation.")
    parser.add_argument("--tasks", type=Path, default=DEFAULT_TASKS_PATH)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    summary = run_evaluation(
        tasks_path=args.tasks,
        policy_path=args.policy,
        output_dir=args.output_dir,
    )
    all_s = summary["splits"]["all"]
    print(
        f"E4 done: tasks={all_s['task_count']}, "
        f"A_avg={all_s['a_avg_shown']:.2f}, "
        f"B_avg_init={all_s['b_avg_shown_initial']:.2f}, "
        f"B_first_hit={all_s['b_first_hit']['numerator']}/{all_s['b_first_hit']['denominator']}, "
        f"B_refined_hit={all_s['b_refined_hit']['numerator']}/{all_s['b_refined_hit']['denominator']}, "
        f"B_no_match_ok={all_s['b_no_match_correct_clarification']['numerator']}/{all_s['b_no_match_correct_clarification']['denominator']}, "
        f"B_calls={all_s['b_total_discovery_calls']} (refine={all_s['b_refine_calls']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
