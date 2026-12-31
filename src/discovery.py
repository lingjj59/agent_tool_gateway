"""Pure-Python BM25 tool discovery with CJK bigrams, stage/trajectory bias, and 6-item LRU."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
import json
import math
import re
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger
from src.auth import AuthorizationError, authorize_tool_call
from src.config import GatewayConfig
from src.context import (
    activate_tools_for_session,
    effective_active_tool_limit,
    effective_workflow_stages,
    get_session_context_row,
)
from src.db import transaction
from src.policy import GatewayPolicy, PolicyValidationError, load_current_policy
from src.registry import ToolSpec

MIN_BM25_SCORE = 0.35
MAX_CANDIDATES = 3
_BM25_K1 = 1.5
_BM25_B = 0.75
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*")
_STOP_BIGRAMS = frozenset({"一下", "我要", "我想", "请帮", "帮我", "能否", "是否", "这个", "那个", "然后"})


class ToolDiscoverRequest(BaseModel):
    """Request payload schema for `POST /v1/tools/discover`."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    context_version: int | None = Field(default=None, ge=1)
    query: str | None = None


def tokenize_text(text: str) -> list[str]:
    """Tokenize mixed Chinese/English/business-ID text using CJK bigrams + word tokens."""
    if not text:
        return []
    lowered = text.lower()
    tokens: list[str] = []

    for match in _ASCII_TOKEN_RE.finditer(lowered):
        whole = match.group(0)
        tokens.append(whole)
        parts = [p for p in re.split(r"[._/-]+", whole) if p]
        if len(parts) > 1:
            tokens.extend(parts)

    for match in _CJK_RUN_RE.finditer(lowered):
        run = match.group(0)
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                bg = run[i : i + 2]
                if bg not in _STOP_BIGRAMS:
                    tokens.append(bg)
    return tokens


def _positive_doc_tokens(spec: ToolSpec) -> list[str]:
    parts = [
        spec.tool_id,
        spec.short_name or "",
        spec.effective_upstream_name,
        spec.action,
        spec.purpose,
        *spec.synonyms,
        *spec.tags,
    ]
    return tokenize_text(" ".join(parts))


def _negative_doc_tokens(spec: ToolSpec) -> set[str]:
    return set(tokenize_text(" ".join(spec.negative_examples)))


def _bm25_score(
    query_tokens: Sequence[str],
    doc_counter: Counter[str],
    doc_len: int,
    *,
    avgdl: float,
    df: Counter[str],
    total_docs: int,
) -> float:
    if not query_tokens or doc_len <= 0 or avgdl <= 0:
        return 0.0
    score = 0.0
    for term in set(query_tokens):
        tf = doc_counter.get(term, 0)
        if tf <= 0:
            continue
        term_df = df.get(term, 0)
        idf = math.log((total_docs - term_df + 0.5) / (term_df + 0.5) + 1.0)
        denom = tf + _BM25_K1 * (1.0 - _BM25_B + _BM25_B * (doc_len / avgdl))
        score += idf * ((tf * (_BM25_K1 + 1.0)) / denom)
    return score


def _recent_successful_tools(conn, session_id: str, catalog: dict[str, ToolSpec]) -> list[ToolSpec]:
    rows = conn.execute(
        """
        SELECT event_json
        FROM audit_events
        ORDER BY sequence DESC
        LIMIT 80;
        """
    ).fetchall()
    found: list[ToolSpec] = []
    for row in rows:
        try:
            ev = json.loads(str(row["event_json"]))
        except (ValueError, TypeError):
            continue
        if ev.get("session_id") != session_id:
            continue
        if ev.get("http_status") != 200 or ev.get("decision") != "ALLOW":
            continue
        tool_name = ev.get("tool_name")
        if tool_name in ("context", "policy", "discover", "unknown"):
            continue
        spec = catalog.get(tool_name)
        if spec is None:
            spec = next((s for s in catalog.values() if s.short_name == tool_name), None)
        if spec is not None:
            found.append(spec)
            if len(found) >= 2:
                break
    return found


def _prior_zero_match_count(conn, session_id: str, context_version: int) -> int:
    rows = conn.execute(
        """
        SELECT event_json
        FROM audit_events
        ORDER BY sequence DESC
        LIMIT 100;
        """
    ).fetchall()
    count = 0
    for row in rows:
        try:
            ev = json.loads(str(row["event_json"]))
        except (ValueError, TypeError):
            continue
        if ev.get("session_id") != session_id or ev.get("tool_name") != "discover":
            continue
        details = ev.get("details") or {}
        if details.get("context_version") != context_version:
            continue
        reason = ev.get("reason")
        if reason in ("NO_MATCH_REFINE", "NEEDS_CLARIFICATION"):
            count += 1
        elif reason == "DISCOVERY_OK":
            break
    return count


def _mentions_local_or_upstream(raw_text: str) -> tuple[bool, bool]:
    low = raw_text.lower()
    mentions_local = ("本地" in raw_text) or ("local" in low) or ("sqlite" in low)
    mentions_upstream = ("上游" in raw_text) or ("ops_hub" in low) or bool(re.search(r"\bt-\d+", low))
    return mentions_local, mentions_upstream


def rank_tools_bm25(
    *,
    catalog: dict[str, ToolSpec],
    eligible_tools: list[tuple[ToolSpec, bool]],
    query_text: str,
    task_intent: str,
    workflow_stage: str,
    recent_tools: Sequence[ToolSpec] = (),
    min_score: float = MIN_BM25_SCORE,
    max_candidates: int = MAX_CANDIDATES,
) -> tuple[list[dict[str, Any]], str, str | None]:
    """Rank filtered tools using BM25 + stage/trajectory bias + negative penalty.

    Returns `(candidates, next_action, clarification_prompt)`.
    Stage and trajectory boosts NEVER apply when lexical BM25 score is 0.
    """
    all_specs = list(catalog.values())
    doc_tokens_map = {spec.tool_id: _positive_doc_tokens(spec) for spec in all_specs}
    doc_counters = {tid: Counter(toks) for tid, toks in doc_tokens_map.items()}
    df: Counter[str] = Counter()
    for counter in doc_counters.values():
        for term in counter:
            df[term] += 1
    total_docs = max(1, len(all_specs))
    avgdl = sum(len(toks) for toks in doc_tokens_map.values()) / total_docs

    has_explicit_query = bool(query_text and query_text.strip())
    primary_text = query_text.strip() if has_explicit_query else task_intent.strip()
    primary_tokens = tokenize_text(primary_text)
    intent_tokens = tokenize_text(task_intent) if has_explicit_query else []

    recent_sources = {s.source for s in recent_tools}
    recent_actions = {s.action for s in recent_tools}
    scored: list[tuple[float, ToolSpec, bool, list[str]]] = []

    for spec, requires_approval in eligible_tools:
        doc_counter = doc_counters[spec.tool_id]
        doc_len = len(doc_tokens_map[spec.tool_id])
        lex_score = _bm25_score(
            primary_tokens,
            doc_counter,
            doc_len,
            avgdl=avgdl,
            df=df,
            total_docs=total_docs,
        )
        # Hard lexical gate: stage/trajectory/intent bonuses can never invent a match.
        if lex_score <= 0.0:
            continue

        reasons: list[str] = ["bm25_lexical_match"]
        score = lex_score

        if intent_tokens:
            intent_bonus = 0.2 * _bm25_score(
                intent_tokens,
                doc_counter,
                doc_len,
                avgdl=avgdl,
                df=df,
                total_docs=total_docs,
            )
            if intent_bonus > 0:
                score += intent_bonus
                reasons.append("task_intent_boost")

        # Small stage bias only after lexical match is confirmed.
        if workflow_stage in ("inspect", "read_only", "investigate") and spec.read_only:
            score += 0.15
            reasons.append("stage_read_bias")
        elif workflow_stage == "execute" and spec.is_write:
            score += 0.15
            reasons.append("stage_write_bias")

        # Recent trajectory bias (last 2 successful calls).
        if spec.source in recent_sources:
            score += 0.1
            reasons.append("recent_source_bias")
        elif recent_actions and spec.action not in recent_actions and spec.read_only:
            score += 0.05

        # Negative example penalty (only against the explicit primary query).
        neg_tokens = _negative_doc_tokens(spec)
        neg_hits = set(primary_tokens) & neg_tokens
        if neg_hits:
            # Penalize more strongly when negative phrases outnumber unique positive hits.
            pos_hits = set(primary_tokens) & set(doc_counter)
            penalty = 0.6 * len(neg_hits)
            if len(neg_hits) >= len(pos_hits):
                penalty += 0.8
            score -= penalty
            reasons.append("negative_example_penalty")

        if score >= min_score:
            scored.append((score, spec, requires_approval, reasons))

    scored.sort(key=lambda item: (-item[0], item[1].tool_id))
    top = scored[:max_candidates]

    candidates = [
        {
            "tool_id": spec.tool_id,
            "source": spec.source,
            "action": spec.action,
            "purpose": spec.purpose,
            "input_schema": spec.input_schema or {"type": "object"},
            "requires_approval": requires_approval,
            "score": round(score, 4),
            "reason": ", ".join(reasons),
        }
        for score, spec, requires_approval, reasons in top
    ]

    if not candidates:
        return [], "REFINE_QUERY", None

    # Disambiguation check between local.query_tickets and ops_hub.search_tickets.
    top_ids = {c["tool_id"]: c["score"] for c in candidates}
    if "local.query_tickets" in top_ids and "ops_hub.search_tickets" in top_ids:
        m_local, m_upstream = _mentions_local_or_upstream(primary_text)
        if not m_local and not m_upstream and abs(top_ids["local.query_tickets"] - top_ids["ops_hub.search_tickets"]) <= 0.8:
            return candidates, "CLARIFY_DATASOURCE", "本地记录还是上游工单？"

    return candidates, "SELECT_AND_INVOKE", None


class ToolDiscoveryService:
    """Budgeted, context-aware BM25 discovery endpoint backing `POST /v1/tools/discover`."""

    def __init__(self, config: GatewayConfig, mcp_client: Any | None = None) -> None:
        self.config = config
        self.mcp_client = mcp_client

    def _build_audit_logger(self, policy: GatewayPolicy) -> AuditLogger:
        secrets = tuple(
            s for s in (self.config.host_token, *self.config.agent_credentials) if s
        )
        return AuditLogger(
            self.config.audit_log_path,
            db_path=self.config.db_path,
            secret_values=secrets,
            redact_patterns=(DEFAULT_CANARY_PATTERN, *policy.read_doc.redact_patterns),
            placeholder=policy.read_doc.redacted_placeholder,
        )

    def _build_fallback_audit_logger(self) -> AuditLogger:
        secrets = tuple(
            s for s in (self.config.host_token, *self.config.agent_credentials) if s
        )
        return AuditLogger(
            self.config.audit_log_path,
            db_path=self.config.db_path,
            secret_values=secrets,
            redact_patterns=(DEFAULT_CANARY_PATTERN,),
            placeholder="[REDACTED]",
        )

    def discover(
        self,
        request: ToolDiscoverRequest,
        *,
        principal: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Run BM25 discovery, keeping southbound MCP init strictly outside SQLite write lock."""
        from src.audit import try_export_committed_events

        def _finish(result: tuple[int, dict[str, Any]]) -> tuple[int, dict[str, Any]]:
            if try_export_committed_events(self.config.db_path, self.config.audit_log_path) is None:
                if isinstance(result[1], dict):
                    result[1]["audit_export_pending"] = True
            return result

        request_id = f"req-{uuid4().hex[:12]}"
        try:
            policy = load_current_policy(self.config)
        except PolicyValidationError:
            fallback = self._build_fallback_audit_logger()
            fallback.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=request.role,
                tool_name="discover",
                policy_version="unknown",
                http_status=503,
                decision="DENY",
                reason="INVALID_POLICY",
            )
            return _finish(
                (
                    503,
                    fallback.sanitize(
                        {
                            "request_id": request_id,
                            "http_status": 503,
                            "decision": "DENY",
                            "error_code": "INVALID_POLICY",
                            "reason": "INVALID_POLICY",
                        }
                    ),
                )
            )

        audit = self._build_audit_logger(policy)
        catalog = policy.tool_catalog()

        # Initialize MCP servers and verify upstream schemas OUTSIDE any SQLite write lock.
        disabled_tools: dict[str, str] = {}
        if self.mcp_client is not None:
            disabled_tools = self.mcp_client.initialize_all(catalog)

        result = self._discover_in_tx(
            request=request,
            request_id=request_id,
            disabled_tools=disabled_tools,
            principal=principal,
        )
        return _finish(result)

    def _discover_in_tx(
        self,
        *,
        request: ToolDiscoverRequest,
        request_id: str,
        disabled_tools: dict[str, str],
        principal: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any]]:
        with transaction(self.config.db_path) as conn:
            # Reload active policy under the writer lock in case policy changed during MCP init.
            try:
                policy = load_current_policy(self.config)
            except PolicyValidationError:
                fallback = self._build_fallback_audit_logger()
                fallback.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=request.role,
                    tool_name="discover",
                    policy_version="unknown",
                    http_status=503,
                    decision="DENY",
                    reason="INVALID_POLICY",
                )
                return 503, fallback.sanitize(
                    {
                        "request_id": request_id,
                        "http_status": 503,
                        "decision": "DENY",
                        "error_code": "INVALID_POLICY",
                        "reason": "INVALID_POLICY",
                    }
                )
            audit = self._build_audit_logger(policy)
            catalog = policy.tool_catalog()
            if self.mcp_client is not None:
                disabled_tools = self.mcp_client.disabled_tools()
            effective_role = request.role
            pid: str | None = None
            if principal is not None:
                pid = str(principal["principal_id"])
                audit.principal_id = pid
                effective_role = str(principal["role"])
                conn.execute("INSERT OR IGNORE INTO principal_budgets(principal_id) VALUES (?)", (pid,))
                p_used = int(
                    conn.execute(
                        "SELECT budget_used FROM principal_budgets WHERE principal_id = ?",
                        (pid,),
                    ).fetchone()[0]
                )
                if p_used >= int(principal["budget_limit"]):
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=effective_role,
                        tool_name="discover",
                        policy_version=policy.policy_version,
                        http_status=429,
                        decision="DENY",
                        reason="BUDGET_EXCEEDED",
                    )
                    return 429, audit.sanitize(
                        {
                            "request_id": request_id,
                            "http_status": 429,
                            "decision": "DENY",
                            "error_code": "BUDGET_EXCEEDED",
                            "reason": "BUDGET_EXCEEDED",
                            "detail": "principal budget exhausted",
                        }
                    )
                owner = conn.execute(
                    "SELECT principal_id FROM session_owners WHERE session_id = ?",
                    (request.session_id,),
                ).fetchone()
                legacy_sess = conn.execute(
                    "SELECT 1 FROM sessions WHERE session_id = ?",
                    (request.session_id,),
                ).fetchone()
                if (owner is not None and str(owner[0]) != pid) or (owner is None and legacy_sess is not None):
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=effective_role,
                        tool_name="discover",
                        policy_version=policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="SESSION_OWNER_MISMATCH",
                    )
                    return 403, audit.sanitize(
                        {
                            "request_id": request_id,
                            "http_status": 403,
                            "decision": "DENY",
                            "error_code": "SESSION_OWNER_MISMATCH",
                            "reason": "SESSION_OWNER_MISMATCH",
                        }
                    )

            role_policy = policy.get_role_policy(effective_role)
            sess_row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?",
                (request.session_id,),
            ).fetchone()
            if sess_row is None:
                if role_policy is None:
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=effective_role,
                        tool_name="discover",
                        policy_version=policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="UNAUTHORIZED_ROLE",
                    )
                    return 403, audit.sanitize(
                        {
                            "request_id": request_id,
                            "http_status": 403,
                            "decision": "DENY",
                            "error_code": "UNAUTHORIZED_ROLE",
                            "reason": "UNAUTHORIZED_ROLE",
                        }
                    )
                from datetime import UTC, datetime

                now = datetime.now(UTC).isoformat()
                budget_limit = role_policy.budget_limit
                budget_used = 0
                conn.execute(
                    """
                    INSERT INTO sessions (session_id, role, budget_limit, budget_used, created_at, updated_at)
                    VALUES (?, ?, ?, 0, ?, ?);
                    """,
                    (request.session_id, effective_role, budget_limit, now, now),
                )
                if pid is not None:
                    conn.execute(
                        "INSERT OR IGNORE INTO session_owners(session_id, principal_id) VALUES (?, ?)",
                        (request.session_id, pid),
                    )
            else:
                session_role = str(sess_row["role"])
                live_rp = policy.get_role_policy(session_role)
                budget_limit = live_rp.budget_limit if live_rp is not None else int(sess_row["budget_limit"])
                budget_used = int(sess_row["budget_used"])

            if budget_used >= budget_limit:
                audit.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=effective_role,
                    tool_name="discover",
                    policy_version=policy.policy_version,
                    http_status=429,
                    decision="DENY",
                    reason="BUDGET_EXCEEDED",
                )
                return 429, audit.sanitize(
                    {
                        "request_id": request_id,
                        "http_status": 429,
                        "decision": "DENY",
                        "error_code": "BUDGET_EXCEEDED",
                        "reason": "BUDGET_EXCEEDED",
                    }
                )

            # Charge 1 unit of session & principal budget for every accepted discovery request.
            from datetime import UTC, datetime

            now = datetime.now(UTC).isoformat()
            conn.execute(
                "UPDATE sessions SET budget_used = budget_used + 1, budget_limit = ?, updated_at = ? WHERE session_id = ?;",
                (budget_limit, now, request.session_id),
            )
            if pid is not None:
                conn.execute(
                    "INSERT OR IGNORE INTO session_owners(session_id, principal_id) VALUES (?, ?)",
                    (request.session_id, pid),
                )
                conn.execute(
                    "UPDATE principal_budgets SET budget_used = budget_used + 1 WHERE principal_id = ?",
                    (pid,),
                )
                if request.role != effective_role:
                    audit.log_event(
                        request_id=request_id,
                        session_id=request.session_id,
                        role=effective_role,
                        tool_name="discover",
                        policy_version=policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="ROLE_CLAIM_MISMATCH",
                        details={"claimed_role": request.role},
                    )
                    return 403, audit.sanitize(
                        {
                            "request_id": request_id,
                            "http_status": 403,
                            "decision": "DENY",
                            "error_code": "ROLE_CLAIM_MISMATCH",
                            "reason": "ROLE_CLAIM_MISMATCH",
                        }
                    )

            ctx = get_session_context_row(conn, request.session_id)
            if ctx is None:
                audit.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=effective_role,
                    tool_name="discover",
                    policy_version=policy.policy_version,
                    http_status=409,
                    decision="DENY",
                    reason="CONTEXT_REQUIRED",
                )
                return 409, audit.sanitize(
                    {
                        "request_id": request_id,
                        "http_status": 409,
                        "decision": "DENY",
                        "error_code": "CONTEXT_REQUIRED",
                        "reason": "CONTEXT_REQUIRED",
                        "detail": "session requires a host-bound task context before discovery",
                        "next_action": "bind_context",
                    }
                )

            if request.context_version is not None and request.context_version != ctx.context_version:
                audit.log_event(
                    request_id=request_id,
                    session_id=request.session_id,
                    role=effective_role,
                    tool_name="discover",
                    policy_version=policy.policy_version,
                    http_status=409,
                    decision="DENY",
                    reason="CONTEXT_STALE",
                    details={"context_version": ctx.context_version},
                )
                return 409, audit.sanitize(
                    {
                        "request_id": request_id,
                        "http_status": 409,
                        "decision": "DENY",
                        "error_code": "CONTEXT_STALE",
                        "reason": "CONTEXT_STALE",
                        "context_version": ctx.context_version,
                        "detail": "client context_version does not match current session context",
                    }
                )

            stages = effective_workflow_stages(policy)
            stage_policy = stages.get(ctx.workflow_stage)
            eligible: list[tuple[ToolSpec, bool]] = []
            for spec in catalog.values():
                if spec.tool_id in disabled_tools:
                    continue
                try:
                    authorize_tool_call(policy, effective_role, spec.tool_id)
                except AuthorizationError:
                    continue
                if spec.action in ctx.forbidden_actions:
                    continue
                in_allowed = spec.action in ctx.allowed_actions
                in_reviewable = spec.action in ctx.reviewable_actions
                if not in_allowed and not in_reviewable:
                    continue
                if stage_policy is None:
                    continue
                stage_auto = spec.action in stage_policy.max_auto_actions and (
                    not spec.is_write or stage_policy.allow_write_auto
                )
                stage_review = spec.action in stage_policy.reviewable_actions or stage_auto
                if not stage_review:
                    continue
                role_req_apr = policy.role_requires_approval(effective_role, spec.tool_id)
                requires_approval = (
                    role_req_apr
                    or spec.force_approval
                    or (in_reviewable and not in_allowed)
                    or (not stage_auto)
                )
                if requires_approval and not spec.approval_capable:
                    continue
                eligible.append((spec, requires_approval))

            recent_tools = _recent_successful_tools(conn, request.session_id, catalog)
            candidates, next_action, clarification_prompt = rank_tools_bm25(
                catalog=catalog,
                eligible_tools=eligible,
                query_text=request.query or "",
                task_intent=ctx.task_intent,
                workflow_stage=ctx.workflow_stage,
                recent_tools=recent_tools,
            )

            if not candidates:
                prior_misses = _prior_zero_match_count(conn, request.session_id, ctx.context_version)
                if prior_misses >= 1:
                    next_action = "NEEDS_CLARIFICATION"
                    reason = "NEEDS_CLARIFICATION"
                    clarification_prompt = "未找到匹配工具，请宿主补充目标对象或数据源。"
                else:
                    next_action = "REFINE_QUERY"
                    reason = "NO_MATCH_REFINE"
            else:
                reason = "DISCOVERY_OK"
                activate_tools_for_session(
                    self.config.db_path,
                    session_id=request.session_id,
                    tool_ids=[c["tool_id"] for c in candidates],
                    context_version=ctx.context_version,
                    policy_version=policy.policy_version,
                    limit=effective_active_tool_limit(policy),
                    source="discovery",
                    catalog=catalog,
                )

            active_count = int(
                conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM active_tool_sets
                    WHERE session_id = ? AND context_version = ? AND policy_version = ?;
                    """,
                    (request.session_id, ctx.context_version, policy.policy_version),
                ).fetchone()[0]
            )
            sess_remaining = max(0, budget_limit - (budget_used + 1))
            if pid is not None:
                p_used_now = int(
                    conn.execute(
                        "SELECT budget_used FROM principal_budgets WHERE principal_id = ?",
                        (pid,),
                    ).fetchone()[0]
                )
                remaining_budget = min(sess_remaining, max(0, int(principal["budget_limit"]) - p_used_now))
            else:
                remaining_budget = sess_remaining

            audit.log_event(
                request_id=request_id,
                session_id=request.session_id,
                role=effective_role,
                tool_name="discover",
                policy_version=policy.policy_version,
                http_status=200,
                decision="ALLOW",
                reason=reason,
                details={
                    "context_version": ctx.context_version,
                    "query": request.query or "",
                    "candidates": [c["tool_id"] for c in candidates],
                    "next_action": next_action,
                    "active_tool_count": active_count,
                },
            )

        body: dict[str, Any] = {
            "request_id": request_id,
            "session_id": request.session_id,
            "context_version": ctx.context_version,
            "policy_version": policy.policy_version,
            "query": request.query or "",
            "candidates": candidates,
            "next_action": next_action,
            "active_tool_count": active_count,
            "remaining_budget": remaining_budget,
            "http_status": 200,
            "decision": "ALLOW",
            "reason": reason,
        }
        if clarification_prompt is not None:
            body["clarification_prompt"] = clarification_prompt
        return 200, audit.sanitize(body)
