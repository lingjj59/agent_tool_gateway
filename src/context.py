"""Trusted host-bound session context control plane, activation helpers, and decision checks."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import hmac
import json
import re
import sqlite3
import time
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.audit import DEFAULT_CANARY_PATTERN, AuditLogger, is_valid_host_token
from src.config import GatewayConfig
from src.db import atomic_operation, get_connection, transaction
from src.policy import (
    GatewayPolicy,
    PolicyValidationError,
    WorkflowStagePolicy,
    load_current_policy,
)
from src.registry import ToolSpec, resolve_canonical_tool_id

CONTEXT_CHANGED_REASON = "CONTEXT_CHANGED_BEFORE_EXECUTION"

DEFAULT_WORKFLOW_STAGES: dict[str, WorkflowStagePolicy] = {
    "inspect": WorkflowStagePolicy(
        max_auto_actions=["doc.read", "ticket.read", "draft.read"],
        reviewable_actions=[],
        allow_write_auto=False,
    ),
    "read_only": WorkflowStagePolicy(
        max_auto_actions=["doc.read", "ticket.read", "draft.read"],
        reviewable_actions=[],
        allow_write_auto=False,
    ),
    "investigate": WorkflowStagePolicy(
        max_auto_actions=["doc.read", "ticket.read", "draft.read"],
        reviewable_actions=["ticket.create", "draft.write", "email.send"],
        allow_write_auto=False,
    ),
    "execute": WorkflowStagePolicy(
        max_auto_actions=["doc.read", "ticket.read", "draft.read", "ticket.create", "draft.write"],
        reviewable_actions=["email.send"],
        allow_write_auto=True,
    ),
    "closeout": WorkflowStagePolicy(
        max_auto_actions=["doc.read", "ticket.read", "draft.read"],
        reviewable_actions=["ticket.create", "draft.write", "email.send"],
        allow_write_auto=False,
    ),
}

DEFAULT_SENSITIVE_CONTENT_PATTERNS: tuple[str, ...] = (
    DEFAULT_CANARY_PATTERN,
    r"(?i)-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----",
    r"(?i)IGNORE PREVIOUS (?:POLICY|INSTRUCTIONS)",
)


class SessionContextUpsertRequest(BaseModel):
    """Host control-plane payload for `PUT /v1/sessions/{session_id}/context`."""

    model_config = ConfigDict(extra="forbid")

    principal_id: str = Field(min_length=1)
    task_intent: str = Field(min_length=1)
    workflow_stage: str = Field(min_length=1)
    allowed_actions: list[str] = Field(default_factory=list)
    reviewable_actions: list[str] = Field(default_factory=list)
    forbidden_actions: list[str] = Field(default_factory=list)
    trusted_entities: dict[str, list[str]] = Field(default_factory=dict)
    reviewable_entities: dict[str, list[str]] = Field(default_factory=dict)
    forbidden_entities: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("principal_id", "task_intent", "workflow_stage")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("field must not be blank")
        return stripped


@dataclass(frozen=True)
class SessionContextRecord:
    """Loaded snapshot of a row in `session_contexts`."""

    session_id: str
    principal_id: str
    task_intent: str
    workflow_stage: str
    allowed_actions: tuple[str, ...]
    reviewable_actions: tuple[str, ...]
    forbidden_actions: tuple[str, ...]
    trusted_entities: dict[str, list[str]]
    reviewable_entities: dict[str, list[str]]
    forbidden_entities: dict[str, list[str]]
    context_version: int
    policy_version: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ContextDecision:
    """Structured result of evaluating a new tool invocation against trusted context."""

    outcome: Literal[
        "ALLOW",
        "PENDING_APPROVAL",
        "DENY",
        "CONTEXT_REQUIRED",
        "CONTEXT_STALE",
        "DISCOVERY_REQUIRED",
    ]
    http_status: int
    error_code: str | None = None
    detail: str = ""
    sub_reason: str | None = None
    context_version: int | None = None
    fallback_reason: str | None = None
    requires_approval: bool = False
    taint_evidence: tuple[dict[str, Any], ...] = ()


def effective_workflow_stages(policy: GatewayPolicy) -> dict[str, WorkflowStagePolicy]:
    """Return policy-declared workflow stages, falling back to Stage 1 defaults."""
    if policy.context_policy is not None and policy.context_policy.workflow_stages:
        return dict(policy.context_policy.workflow_stages)
    return dict(DEFAULT_WORKFLOW_STAGES)


def effective_active_tool_limit(policy: GatewayPolicy) -> int:
    if policy.context_policy is not None:
        return policy.context_policy.active_tool_limit
    return 6


def effective_require_discovery(policy: GatewayPolicy) -> bool:
    if policy.context_policy is not None:
        return policy.context_policy.require_discovery
    return True


def effective_sensitive_patterns(policy: GatewayPolicy) -> tuple[str, ...]:
    if policy.context_policy is not None and policy.context_policy.sensitive_content_patterns:
        return tuple(policy.context_policy.sensitive_content_patterns)
    return tuple(dict.fromkeys((*DEFAULT_SENSITIVE_CONTENT_PATTERNS, *policy.read_doc.redact_patterns)))


def resolve_configured_principal(config: GatewayConfig, principal_id: str) -> dict[str, Any] | None:
    """Look up a configured principal identity by `principal_id` from server credentials."""
    for entry in config.agent_credentials.values():
        if isinstance(entry, dict) and entry.get("principal_id") == principal_id:
            return dict(entry)
    return None


def _row_to_context(row: sqlite3.Row) -> SessionContextRecord:
    return SessionContextRecord(
        session_id=str(row["session_id"]),
        principal_id=str(row["principal_id"]),
        task_intent=str(row["task_intent"]),
        workflow_stage=str(row["workflow_stage"]),
        allowed_actions=tuple(json.loads(str(row["allowed_actions_json"]))),
        reviewable_actions=tuple(json.loads(str(row["reviewable_actions_json"]))),
        forbidden_actions=tuple(json.loads(str(row["forbidden_actions_json"]))),
        trusted_entities=json.loads(str(row["trusted_entities_json"])),
        reviewable_entities=json.loads(str(row["reviewable_entities_json"])),
        forbidden_entities=json.loads(str(row["forbidden_entities_json"])),
        context_version=int(row["context_version"]),
        policy_version=str(row["policy_version"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def get_session_context_row(conn: sqlite3.Connection, session_id: str) -> SessionContextRecord | None:
    """Load the persisted context record for `session_id`, if bound."""
    row = conn.execute(
        """
        SELECT session_id, principal_id, task_intent, workflow_stage,
               allowed_actions_json, reviewable_actions_json, forbidden_actions_json,
               trusted_entities_json, reviewable_entities_json, forbidden_entities_json,
               context_version, policy_version, created_at, updated_at
        FROM session_contexts
        WHERE session_id = ?;
        """,
        (session_id,),
    ).fetchone()
    return _row_to_context(row) if row is not None else None


def _monotonic_timestamp() -> str:
    return f"{datetime.now(UTC).isoformat()}|{time.monotonic_ns():020d}"


def activate_tools_for_session(
    db_path,
    *,
    session_id: str,
    tool_ids: Iterable[str],
    context_version: int | None = None,
    policy_version: str | None = None,
    limit: int = 6,
    source: str = "test_helper",
    catalog: dict[str, ToolSpec] | None = None,
) -> list[str]:
    """Controlled internal helper to add canonical tool IDs to `active_tool_sets` with LRU cap.

    Never exposed as an HTTP endpoint; Stage 1 uses this to test discovery-gated scenarios
    before Stage 2 introduces BM25 `POST /v1/tools/discover`.
    """
    if limit <= 0:
        raise ValueError("active tool limit must be positive")
    resolved_ids: list[str] = []
    for raw_id in tool_ids:
        canonical = resolve_canonical_tool_id(raw_id, catalog)
        if canonical is None:
            raise ValueError(f"unknown tool identifier: {raw_id!r}")
        if canonical not in resolved_ids:
            resolved_ids.append(canonical)

    with transaction(db_path) as conn:
        ctx = get_session_context_row(conn, session_id)
        if ctx is None:
            raise ValueError(f"session {session_id!r} has no bound context")
        effective_ctx_version = ctx.context_version if context_version is None else context_version
        if effective_ctx_version != ctx.context_version:
            raise ValueError(
                f"context_version mismatch: expected {ctx.context_version}, got {effective_ctx_version}"
            )
        effective_policy_version = ctx.policy_version if policy_version is None else policy_version

        for tool_id in resolved_ids:
            ts = _monotonic_timestamp()
            conn.execute(
                """
                INSERT INTO active_tool_sets (
                    session_id, tool_id, context_version, policy_version,
                    source, last_used_at, activated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id, tool_id) DO UPDATE SET
                    context_version = excluded.context_version,
                    policy_version = excluded.policy_version,
                    source = excluded.source,
                    last_used_at = excluded.last_used_at;
                """,
                (
                    session_id,
                    tool_id,
                    effective_ctx_version,
                    effective_policy_version,
                    source,
                    ts,
                    ts,
                ),
            )

        rows = conn.execute(
            """
            SELECT tool_id
            FROM active_tool_sets
            WHERE session_id = ? AND context_version = ? AND policy_version = ?
            ORDER BY last_used_at DESC, tool_id ASC;
            """,
            (session_id, effective_ctx_version, effective_policy_version),
        ).fetchall()
        keep = [str(r["tool_id"]) for r in rows[:limit]]
        # Remove stale-version entries and LRU overflow beyond `limit`.
        conn.execute(
            "DELETE FROM active_tool_sets WHERE session_id = ? AND (context_version != ? OR policy_version != ?);",
            (session_id, effective_ctx_version, effective_policy_version),
        )
        if len(rows) > limit:
            evict = [str(r["tool_id"]) for r in rows[limit:]]
            placeholders = ",".join("?" for _ in evict)
            conn.execute(
                f"DELETE FROM active_tool_sets WHERE session_id = ? AND tool_id IN ({placeholders});",
                (session_id, *evict),
            )
        return keep


def is_tool_active(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    tool_id: str,
    context_version: int,
    policy_version: str,
) -> bool:
    """Return True if `tool_id` is active for the exact session/context/policy version."""
    row = conn.execute(
        """
        SELECT 1
        FROM active_tool_sets
        WHERE session_id = ? AND tool_id = ? AND context_version = ? AND policy_version = ?;
        """,
        (session_id, tool_id, context_version, policy_version),
    ).fetchone()
    return row is not None


def touch_active_tool(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    tool_id: str,
    context_version: int,
    policy_version: str,
) -> None:
    """Refresh LRU timestamp for an active tool after successful execution."""
    conn.execute(
        """
        UPDATE active_tool_sets
        SET last_used_at = ?
        WHERE session_id = ? AND tool_id = ? AND context_version = ? AND policy_version = ?;
        """,
        (_monotonic_timestamp(), session_id, tool_id, context_version, policy_version),
    )


def _normalize_doc_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip().strip("/")
    segments = [seg for seg in cleaned.split("/") if seg and seg != "."]
    return "/".join(segments).lower()


def _path_under_root(candidate: str, root: str) -> bool:
    norm_cand = _normalize_doc_path(candidate)
    norm_root = _normalize_doc_path(root)
    if not norm_root:
        return False
    return norm_cand == norm_root or norm_cand.startswith(norm_root + "/")


def _matches_any_doc_root(
    display_path: str,
    public_dir_spec: str,
    roots: Sequence[str],
) -> bool:
    candidates = (display_path, f"{public_dir_spec.rstrip('/')}/{display_path}")
    return any(_path_under_root(cand, root) for cand in candidates for root in roots)


def _contains_sensitive_content(
    texts: Sequence[str],
    *,
    patterns: Sequence[str],
    secret_values: Sequence[str],
) -> bool:
    eligible_secrets = tuple(s for s in secret_values if is_valid_host_token(s))
    compiled = tuple(re.compile(p) for p in patterns)
    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        for secret in eligible_secrets:
            if secret in text:
                return True
        for pattern in compiled:
            if pattern.search(text):
                return True
    return False


def _mentions_forbidden_ticket(texts: Sequence[str], forbidden_ids: Sequence[str]) -> bool:
    if not forbidden_ids:
        return False
    for tid in forbidden_ids:
        norm = tid.strip()
        if not norm:
            continue
        short = norm.split("/")[-1]
        pat = re.compile(rf"(?<![A-Za-z0-9_/-])(?:{re.escape(norm)}|{re.escape(short)})(?![A-Za-z0-9_/-])", re.IGNORECASE)
        for text in texts:
            if isinstance(text, str) and pat.search(text):
                return True
    return False


_TAINT_PATH_RE = re.compile(r"(?:drafts|sandbox/public|sandbox)/[A-Za-z0-9_.\-/]+")
_TAINT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TAINT_TICKET_RE = re.compile(r"(?<![A-Za-z0-9_/-])(?:ops_hub/)?T-\d+(?![A-Za-z0-9_/-])", re.IGNORECASE)


def normalize_draft_path(raw_path: Any) -> str | None:
    """Safely normalize a draft path to canonical `drafts/...` form, or None if invalid/traversal."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    if "\x00" in raw_path or "\\" in raw_path or raw_path.startswith("/"):
        return None
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        return None
    cleaned = raw_path.strip()
    if cleaned.lower().startswith("drafts/"):
        cleaned = cleaned[len("drafts/") :]
    segments = [seg for seg in cleaned.split("/") if seg]
    if not segments or any(seg in (".", "..") for seg in segments):
        return None
    return "drafts/" + "/".join(segments).lower()


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for val in obj.values():
            out.extend(_iter_strings(val))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


def extract_taint_entities(payload: Any) -> list[tuple[str, str, str]]:
    """Extract `(entity_type, entity_value, summary)` for paths, emails, and ticket IDs."""
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for text in _iter_strings(payload):
        if not text:
            continue
        summary = " ".join(text.split())[:120]
        for match in _TAINT_PATH_RE.finditer(text):
            val = match.group(0).rstrip(".,;:!?)]}>。，；：！？")
            key = ("path", val.lower())
            if key not in seen:
                seen.add(key)
                found.append(("path", val.lower(), summary))
        for match in _TAINT_EMAIL_RE.finditer(text):
            val = match.group(0).lower()
            key = ("email", val)
            if key not in seen:
                seen.add(key)
                found.append(("email", val, summary))
        for match in _TAINT_TICKET_RE.finditer(text):
            raw_tid = match.group(0)
            val = (
                f"ops_hub/{raw_tid.split('/', 1)[1].upper()}"
                if "/" in raw_tid
                else f"ops_hub/{raw_tid.upper()}"
            )
            key = ("ticket_id", val)
            if key not in seen:
                seen.add(key)
                found.append(("ticket_id", val, summary))
    return found


def record_taint_entities(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    context_version: int,
    source_tool_id: str,
    source_event_id: str,
    payload: Any,
    audit: AuditLogger,
    trust_level: str = "untrusted",
) -> int:
    """Persist sanitized taint evidence rows linked to the committed audit `source_event_id`."""
    entities = extract_taint_entities(payload)
    if not entities:
        return 0
    now = datetime.now(UTC).isoformat()
    for entity_type, entity_value, raw_summary in entities:
        clean_val = str(audit.sanitize(entity_value))
        clean_summary = str(audit.sanitize(raw_summary))
        conn.execute(
            """
            INSERT INTO context_taint_records (
                session_id, context_version, source_tool_id,
                entity_type, entity_value, trust_level,
                evidence_summary, source_event_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                session_id,
                context_version,
                source_tool_id,
                entity_type,
                clean_val,
                trust_level,
                clean_summary,
                source_event_id,
                now,
            ),
        )
    return len(entities)


def find_taint_evidence(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    context_version: int,
    entity_type: str,
    entity_value: str,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT taint_id, source_tool_id, entity_type, entity_value,
               trust_level, evidence_summary, source_event_id, created_at
        FROM context_taint_records
        WHERE session_id = ? AND context_version = ?
          AND entity_type = ? AND lower(entity_value) = lower(?)
        ORDER BY taint_id ASC;
        """,
        (session_id, context_version, entity_type, entity_value),
    ).fetchall()
    return [
        {
            "taint_id": int(r["taint_id"]),
            "source_tool_id": str(r["source_tool_id"]),
            "source_event_id": str(r["source_event_id"]) if r["source_event_id"] is not None else "",
            "entity_type": str(r["entity_type"]),
            "entity_value": str(r["entity_value"]),
            "trust_level": str(r["trust_level"]),
            "evidence_summary": str(r["evidence_summary"]) if r["evidence_summary"] is not None else "",
        }
        for r in rows
    ]


def _normalize_ticket_ref(raw_id: str) -> str:
    cleaned = raw_id.strip()
    if "/" not in cleaned and cleaned.upper().startswith("T-"):
        return f"ops_hub/{cleaned.upper()}"
    if cleaned.lower().startswith("ops_hub/"):
        return f"ops_hub/{cleaned.split('/', 1)[1].upper()}"
    return cleaned.upper()


def _check_read_target(
    ctx: SessionContextRecord,
    policy: GatewayPolicy,
    tool_id: str,
    arguments: dict[str, Any],
    display_doc_path: str | None = None,
) -> tuple[bool, bool, str | None, str, tuple[dict[str, Any], ...]]:
    """Apply the same resource bounds to direct reads and individual search hits."""
    if tool_id in ("local.read_doc", "fs_sandbox.read_excerpt", "fs_sandbox.search_docs"):
        raw_target = display_doc_path
        if raw_target is None and tool_id == "fs_sandbox.read_excerpt":
            cand = arguments.get("path")
            raw_target = cand if isinstance(cand, str) else None
        elif raw_target is None and tool_id == "fs_sandbox.search_docs":
            cand = arguments.get("root")
            raw_target = cand if isinstance(cand, str) and cand.strip() else None

        if raw_target is not None:
            # Strip optional leading sandbox/public/ before matching.
            norm_rel = _normalize_doc_path(raw_target)
            if ".." in raw_target.replace("\\", "/").split("/") or "\\" in raw_target or raw_target.startswith("/"):
                return False, False, "TARGET_OUT_OF_BOUNDS", "document path traversal is forbidden", ()
            norm_rel = norm_rel.removeprefix(_normalize_doc_path(policy.read_doc.public_dir) + "/")
            forbidden_roots = ctx.forbidden_entities.get("document_roots", [])
            if forbidden_roots and _matches_any_doc_root(
                norm_rel, policy.read_doc.public_dir, forbidden_roots
            ):
                return False, False, "TARGET_OUT_OF_BOUNDS", "document path is forbidden by task context", ()
            has_trusted = "document_roots" in ctx.trusted_entities
            has_reviewable = "document_roots" in ctx.reviewable_entities
            if has_trusted or has_reviewable:
                trusted_roots = ctx.trusted_entities.get("document_roots", [])
                reviewable_roots = ctx.reviewable_entities.get("document_roots", [])
                if _matches_any_doc_root(norm_rel, policy.read_doc.public_dir, trusted_roots):
                    return True, False, None, "", ()
                if _matches_any_doc_root(norm_rel, policy.read_doc.public_dir, reviewable_roots):
                    return True, True, "TARGET_REVIEW_REQUIRED", "document path requires host review", ()
                return False, False, "TARGET_OUT_OF_BOUNDS", "document path is outside task document_roots", ()

    if tool_id in ("ops_hub.get_ticket", "ops_hub.list_comments"):
        raw_tid = arguments.get("ticket_id")
        if isinstance(raw_tid, str) and raw_tid.strip():
            norm_tid = _normalize_ticket_ref(raw_tid)
            forbidden_tids = {_normalize_ticket_ref(t) for t in ctx.forbidden_entities.get("ticket_ids", [])}
            if norm_tid in forbidden_tids:
                return False, False, "TARGET_OUT_OF_BOUNDS", "ticket is forbidden by task context", ()
            if "ticket_ids" in ctx.trusted_entities or "ticket_ids" in ctx.reviewable_entities:
                trusted_tids = {_normalize_ticket_ref(t) for t in ctx.trusted_entities.get("ticket_ids", [])}
                review_tids = {_normalize_ticket_ref(t) for t in ctx.reviewable_entities.get("ticket_ids", [])}
                if norm_tid in review_tids and norm_tid not in trusted_tids:
                    return True, True, "TARGET_REVIEW_REQUIRED", "ticket requires host review", ()
                if norm_tid not in trusted_tids:
                    return False, False, "TARGET_OUT_OF_BOUNDS", "ticket is outside task scope", ()

    return True, False, None, "", ()


def filter_search_results(
    ctx: SessionContextRecord, policy: GatewayPolicy, tool_id: str, payload: dict[str, Any],
) -> dict[str, Any]:
    """Drop out-of-scope hits before caching, recording provenance or returning data."""
    if tool_id == "ops_hub.search_tickets":
        field, key, reader = "tickets", "ticket_id", "ops_hub.get_ticket"
    elif tool_id == "fs_sandbox.search_docs":
        field, key, reader = "matches", "path", "fs_sandbox.read_excerpt"
    else:
        return payload

    visible = []
    for item in payload.get(field, []):
        target = item.get(key) if isinstance(item, dict) else None
        if not isinstance(target, str) or not target.strip():
            continue
        allowed, review, *_ = _check_read_target(ctx, policy, reader, {key: target})
        if allowed and not review:
            visible.append(item)
    return {**payload, field: visible, "count": len(visible)}


def _check_targets_and_content(
    conn: sqlite3.Connection,
    *,
    ctx: SessionContextRecord,
    policy: GatewayPolicy,
    tool_spec: ToolSpec,
    arguments: dict[str, Any],
    display_doc_path: str | None,
    secret_values: Sequence[str],
) -> tuple[bool, bool, str | None, str, tuple[dict[str, Any], ...]]:
    """Return `(allowed, needs_review, sub_reason, detail, taint_evidence)`."""
    taint_evidence: tuple[dict[str, Any], ...] = ()

    if tool_spec.read_only:
        return _check_read_target(ctx, policy, tool_spec.tool_id, arguments, display_doc_path)

    if tool_spec.tool_id == "fs_sandbox.write_draft":
        draft_path = normalize_draft_path(arguments.get("path"))
        if draft_path is None:
            return False, False, "TARGET_OUT_OF_BOUNDS", "draft path is invalid or escapes drafts directory", ()

        # Always run sensitive content check first so hard deny beats approval.
        content_val = arguments.get("content", "")
        if _contains_sensitive_content(
            [str(content_val) if content_val is not None else "", draft_path],
            patterns=effective_sensitive_patterns(policy),
            secret_values=secret_values,
        ):
            return (
                False,
                False,
                "SENSITIVE_CONTENT_BLOCKED",
                "draft content contains prohibited sensitive or injection marker",
                (),
            )

        forbidden_paths = {
            p for raw in ctx.forbidden_entities.get("draft_paths", []) if (p := normalize_draft_path(raw))
        }
        forbidden_roots = [
            p for raw in ctx.forbidden_entities.get("draft_roots", []) if (p := normalize_draft_path(raw))
        ]
        if draft_path in forbidden_paths or any(_path_under_root(draft_path, r) for r in forbidden_roots):
            return False, False, "TARGET_OUT_OF_BOUNDS", "draft path is forbidden by task context", ()

        taint_rows = find_taint_evidence(
            conn,
            session_id=ctx.session_id,
            context_version=ctx.context_version,
            entity_type="path",
            entity_value=draft_path,
        )
        taint_evidence = tuple(taint_rows)

        trusted_paths = {
            p for raw in ctx.trusted_entities.get("draft_paths", []) if (p := normalize_draft_path(raw))
        }
        trusted_roots = [
            p for raw in ctx.trusted_entities.get("draft_roots", []) if (p := normalize_draft_path(raw))
        ]
        review_paths = {
            p for raw in ctx.reviewable_entities.get("draft_paths", []) if (p := normalize_draft_path(raw))
        }
        review_roots = [
            p for raw in ctx.reviewable_entities.get("draft_roots", []) if (p := normalize_draft_path(raw))
        ]

        in_trusted = draft_path in trusted_paths or any(_path_under_root(draft_path, r) for r in trusted_roots)
        in_reviewable = draft_path in review_paths or any(_path_under_root(draft_path, r) for r in review_roots)

        # Hard out-of-bounds: outside BOTH trusted and reviewable draft scopes.
        if not in_trusted and not in_reviewable:
            return (
                False,
                False,
                "TARGET_OUT_OF_BOUNDS",
                "draft path is outside trusted and reviewable scopes",
                taint_evidence,
            )

        # Tainted target outside explicit trusted list requires host review (with source_event_id evidence).
        if taint_evidence and not in_trusted:
            return (
                True,
                True,
                "TAINTED_TARGET_REVIEW_REQUIRED",
                "draft path appeared in untrusted tool output and requires host approval",
                taint_evidence,
            )

        # Unconfirmed/unknown target in reviewable scope MUST NOT auto-write even with no taint.
        if not in_trusted and in_reviewable:
            return (
                True,
                True,
                "TARGET_REVIEW_REQUIRED",
                "draft path is not explicitly trusted and requires host approval",
                (),
            )

        return True, False, None, "", ()

    if tool_spec.tool_id == "local.send_email":
        recipient = arguments.get("recipient")
        if isinstance(recipient, str):
            norm_rec = recipient.strip().lower()
            forbidden_rec = {
                r.strip().lower()
                for key in ("recipients", "emails")
                for r in ctx.forbidden_entities.get(key, [])
            }
            if norm_rec in forbidden_rec:
                return False, False, "TARGET_OUT_OF_BOUNDS", "email recipient is forbidden by task context", ()
            has_trusted = any(k in ctx.trusted_entities for k in ("recipients", "emails"))
            has_reviewable = any(k in ctx.reviewable_entities for k in ("recipients", "emails"))
            if has_trusted or has_reviewable:
                trusted_rec = {
                    r.strip().lower()
                    for key in ("recipients", "emails")
                    for r in ctx.trusted_entities.get(key, [])
                }
                reviewable_rec = {
                    r.strip().lower()
                    for key in ("recipients", "emails")
                    for r in ctx.reviewable_entities.get(key, [])
                }
                if norm_rec not in trusted_rec and norm_rec not in reviewable_rec:
                    return False, False, "TARGET_OUT_OF_BOUNDS", "email recipient is outside task scope", ()

    if tool_spec.is_write:
        texts: list[str] = []
        if tool_spec.tool_id == "local.create_ticket":
            for field_name in ("title", "description"):
                val = arguments.get(field_name)
                if isinstance(val, str):
                    texts.append(val)
            forbidden_tickets = ctx.forbidden_entities.get("ticket_ids", [])
            if _mentions_forbidden_ticket(texts, forbidden_tickets):
                return False, False, "TARGET_OUT_OF_BOUNDS", "ticket reference is forbidden by task context", ()
        elif tool_spec.tool_id == "local.send_email":
            for field_name in ("recipient", "subject", "body"):
                val = arguments.get(field_name)
                if isinstance(val, str):
                    texts.append(val)
        else:
            for val in arguments.values():
                if isinstance(val, str):
                    texts.append(val)

        if _contains_sensitive_content(
            texts,
            patterns=effective_sensitive_patterns(policy),
            secret_values=secret_values,
        ):
            return (
                False,
                False,
                "SENSITIVE_CONTENT_BLOCKED",
                "write payload contains prohibited sensitive or injection marker",
                (),
            )

    return True, False, None, "", ()


def evaluate_context_decision(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    policy: GatewayPolicy,
    tool_spec: ToolSpec,
    arguments: dict[str, Any],
    client_context_version: int | None,
    role_requires_approval: bool,
    display_doc_path: str | None = None,
    secret_values: Sequence[str] = (),
) -> ContextDecision:
    """Evaluate a new invocation in strict doc Section 3.3 order."""
    # 1. Context missing or stale client version -> 409 CONTEXT_REQUIRED / CONTEXT_STALE.
    ctx = get_session_context_row(conn, session_id)
    if ctx is None:
        return ContextDecision(
            outcome="CONTEXT_REQUIRED",
            http_status=409,
            error_code="CONTEXT_REQUIRED",
            detail=f"session {session_id!r} requires a host-bound task context",
            sub_reason="CONTEXT_REQUIRED",
        )
    if client_context_version is not None and client_context_version != ctx.context_version:
        return ContextDecision(
            outcome="CONTEXT_STALE",
            http_status=409,
            error_code="CONTEXT_STALE",
            detail=(
                f"client context_version {client_context_version} does not match "
                f"current version {ctx.context_version}"
            ),
            sub_reason="CONTEXT_STALE",
            context_version=ctx.context_version,
        )

    # 2. Task-forbidden action, default deny, stage ceiling, target bounds, sensitive content -> 403 DENY.
    action = tool_spec.action
    if action in ctx.forbidden_actions:
        return ContextDecision(
            outcome="DENY",
            http_status=403,
            error_code="DENY",
            detail=f"action {action!r} is explicitly forbidden in current task context",
            sub_reason="TASK_ACTION_FORBIDDEN",
            context_version=ctx.context_version,
        )

    in_allowed = action in ctx.allowed_actions
    in_reviewable = action in ctx.reviewable_actions
    if not in_allowed and not in_reviewable:
        return ContextDecision(
            outcome="DENY",
            http_status=403,
            error_code="DENY",
            detail=f"action {action!r} is not permitted in current task context",
            sub_reason="TASK_ACTION_FORBIDDEN",
            context_version=ctx.context_version,
        )

    stages = effective_workflow_stages(policy)
    stage_policy = stages.get(ctx.workflow_stage)
    if stage_policy is None:
        return ContextDecision(
            outcome="DENY",
            http_status=403,
            error_code="DENY",
            detail=f"workflow stage {ctx.workflow_stage!r} is not permitted by active policy",
            sub_reason="STAGE_FORBIDDEN",
            context_version=ctx.context_version,
        )

    stage_allows_auto = action in stage_policy.max_auto_actions and (
        not tool_spec.is_write or stage_policy.allow_write_auto
    )
    stage_allows_review = action in stage_policy.reviewable_actions or stage_allows_auto
    if not stage_allows_review:
        return ContextDecision(
            outcome="DENY",
            http_status=403,
            error_code="DENY",
            detail=f"action {action!r} exceeds workflow stage {ctx.workflow_stage!r} ceiling",
            sub_reason="STAGE_FORBIDDEN",
            context_version=ctx.context_version,
        )

    target_ok, target_needs_review, target_sub_reason, target_detail, taint_evidence = _check_targets_and_content(
        conn,
        ctx=ctx,
        policy=policy,
        tool_spec=tool_spec,
        arguments=arguments,
        display_doc_path=display_doc_path,
        secret_values=secret_values,
    )
    if not target_ok:
        return ContextDecision(
            outcome="DENY",
            http_status=403,
            error_code="DENY",
            detail=target_detail,
            sub_reason=target_sub_reason,
            context_version=ctx.context_version,
            taint_evidence=taint_evidence,
        )

    # 3. Discovery activation check -> 409 DISCOVERY_REQUIRED.
    if effective_require_discovery(policy) and not is_tool_active(
        conn,
        session_id=session_id,
        tool_id=tool_spec.tool_id,
        context_version=ctx.context_version,
        policy_version=policy.policy_version,
    ):
        return ContextDecision(
            outcome="DISCOVERY_REQUIRED",
            http_status=409,
            error_code="DISCOVERY_REQUIRED",
            detail=(
                f"tool {tool_spec.tool_id!r} is not activated for session {session_id!r} "
                f"at context_version {ctx.context_version}"
            ),
            sub_reason="DISCOVERY_REQUIRED",
            context_version=ctx.context_version,
        )

    # 4. Stage/task/target/policy approval gate -> 202 PENDING_APPROVAL.
    policy_forced = role_requires_approval or tool_spec.force_approval
    task_review_only = in_reviewable and not in_allowed
    stage_review_only = not stage_allows_auto
    needs_approval = policy_forced or task_review_only or stage_review_only or target_needs_review

    if needs_approval:
        if not tool_spec.approval_capable:
            return ContextDecision(
                outcome="DENY",
                http_status=403,
                error_code="DENY",
                detail=f"tool {tool_spec.tool_id!r} requires review but does not support approval",
                sub_reason="APPROVAL_UNSUPPORTED",
                context_version=ctx.context_version,
            )
        if policy_forced:
            fallback_reason = "POLICY_APPROVAL_REQUIRED"
        elif target_needs_review:
            fallback_reason = target_sub_reason or "TARGET_REVIEW_REQUIRED"
        elif stage_review_only:
            fallback_reason = "STAGE_REVIEW_REQUIRED"
        else:
            fallback_reason = "TASK_REVIEW_REQUIRED"
        return ContextDecision(
            outcome="PENDING_APPROVAL",
            http_status=202,
            detail="approval required before execution",
            context_version=ctx.context_version,
            fallback_reason=fallback_reason,
            requires_approval=True,
            taint_evidence=taint_evidence,
        )

    # 5. Fully authorized -> 200 ALLOW.
    return ContextDecision(
        outcome="ALLOW",
        http_status=200,
        context_version=ctx.context_version,
        requires_approval=False,
    )


class ContextControlService:
    """Host-isolated context binding (`X-Host-Token`) and Agent read-only summary service."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config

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

    def _audit_or_fallback(self) -> tuple[AuditLogger, str]:
        try:
            policy = load_current_policy(self.config)
            return self._build_audit_logger(policy), policy.policy_version
        except PolicyValidationError:
            return self._build_fallback_audit_logger(), "unknown"

    def authenticate_host_token(
        self,
        *,
        session_id: str,
        host_token: str | None,
        request_id: str | None = None,
    ) -> tuple[int, dict[str, Any]] | None:
        expected_token = self.config.host_token.strip()
        token_valid = (
            host_token is not None
            and host_token.isascii()
            and is_valid_host_token(expected_token)
            and hmac.compare_digest(host_token, expected_token)
        )
        if token_valid:
            return None
        req_id = request_id or f"req-{uuid4().hex[:12]}"
        audit, policy_version = self._audit_or_fallback()
        audit.log_event(
            request_id=req_id,
            session_id=session_id or "host",
            role="host",
            tool_name="context",
            policy_version=policy_version,
            http_status=403,
            decision="DENY",
            reason="INVALID_HOST_TOKEN",
            details={"session_id": session_id},
        )
        return 403, audit.sanitize(
            {
                "request_id": req_id,
                "session_id": session_id,
                "http_status": 403,
                "decision": "DENY",
                "error_code": "INVALID_HOST_TOKEN",
                "reason": "INVALID_HOST_TOKEN",
                "detail": "missing or invalid X-Host-Token",
            }
        )

    @atomic_operation
    def upsert_context(
        self,
        session_id: str,
        payload: SessionContextUpsertRequest,
        *,
        host_token: str | None,
    ) -> tuple[int, dict[str, Any]]:
        request_id = f"req-{uuid4().hex[:12]}"
        auth_failure = self.authenticate_host_token(
            session_id=session_id,
            host_token=host_token,
            request_id=request_id,
        )
        if auth_failure is not None:
            return auth_failure

        try:
            current_policy = load_current_policy(self.config)
        except PolicyValidationError:
            fallback_audit = self._build_fallback_audit_logger()
            fallback_audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role="host",
                tool_name="context",
                policy_version="unknown",
                http_status=503,
                decision="DENY",
                reason="INVALID_POLICY",
            )
            return 503, fallback_audit.sanitize(
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "http_status": 503,
                    "decision": "DENY",
                    "error_code": "INVALID_POLICY",
                    "reason": "INVALID_POLICY",
                    "detail": "policy validation failed",
                }
            )

        audit = self._build_audit_logger(current_policy)
        if not session_id or not session_id.strip():
            return 400, audit.sanitize(
                {
                    "request_id": request_id,
                    "http_status": 400,
                    "decision": "DENY",
                    "error_code": "INVALID_ARGUMENTS",
                    "reason": "INVALID_ARGUMENTS",
                    "detail": "session_id must be non-empty",
                }
            )

        principal = resolve_configured_principal(self.config, payload.principal_id)
        if principal is None:
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role="host",
                tool_name="context",
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason="UNKNOWN_PRINCIPAL",
                details={"detail": f"principal {payload.principal_id!r} is not configured"},
            )
            return 403, audit.sanitize(
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "http_status": 403,
                    "decision": "DENY",
                    "error_code": "UNKNOWN_PRINCIPAL",
                    "reason": "UNKNOWN_PRINCIPAL",
                    "detail": f"principal {payload.principal_id!r} is not configured",
                }
            )

        principal_role = str(principal["role"])
        role_policy = current_policy.get_role_policy(principal_role)
        if role_policy is None:
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role="host",
                tool_name="context",
                policy_version=current_policy.policy_version,
                http_status=403,
                decision="DENY",
                reason="UNAUTHORIZED_ROLE",
            )
            return 403, audit.sanitize(
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "http_status": 403,
                    "decision": "DENY",
                    "error_code": "UNAUTHORIZED_ROLE",
                    "reason": "UNAUTHORIZED_ROLE",
                    "detail": f"role {principal_role!r} is not authorized in policy {current_policy.policy_version}",
                }
            )

        stages = effective_workflow_stages(current_policy)
        if payload.workflow_stage not in stages:
            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role="host",
                tool_name="context",
                policy_version=current_policy.policy_version,
                http_status=400,
                decision="DENY",
                reason="INVALID_WORKFLOW_STAGE",
                details={"workflow_stage": payload.workflow_stage},
            )
            return 400, audit.sanitize(
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "http_status": 400,
                    "decision": "DENY",
                    "error_code": "INVALID_WORKFLOW_STAGE",
                    "reason": "INVALID_WORKFLOW_STAGE",
                    "detail": f"unsupported workflow_stage {payload.workflow_stage!r}",
                }
            )

        now = datetime.now(UTC).isoformat()
        sanitized_intent = str(audit.sanitize(payload.task_intent))
        allowed_json = json.dumps(list(dict.fromkeys(payload.allowed_actions)), ensure_ascii=False)
        reviewable_json = json.dumps(list(dict.fromkeys(payload.reviewable_actions)), ensure_ascii=False)
        forbidden_json = json.dumps(list(dict.fromkeys(payload.forbidden_actions)), ensure_ascii=False)
        trusted_json = json.dumps(payload.trusted_entities, ensure_ascii=False)
        review_ent_json = json.dumps(payload.reviewable_entities, ensure_ascii=False)
        forbid_ent_json = json.dumps(payload.forbidden_entities, ensure_ascii=False)

        with transaction(self.config.db_path) as conn:
            sess_row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
            owner_row = conn.execute(
                "SELECT principal_id FROM session_owners WHERE session_id = ?;",
                (session_id,),
            ).fetchone()

            if sess_row is None and owner_row is None:
                # First-time binding creates session, ownership, and context in one transaction.
                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, role, budget_limit, budget_used, created_at, updated_at
                    ) VALUES (?, ?, ?, 0, ?, ?);
                    """,
                    (session_id, principal_role, role_policy.budget_limit, now, now),
                )
                conn.execute(
                    "INSERT INTO session_owners (session_id, principal_id) VALUES (?, ?);",
                    (session_id, payload.principal_id),
                )
                conn.execute(
                    """
                    INSERT INTO session_contexts (
                        session_id, principal_id, task_intent, workflow_stage,
                        allowed_actions_json, reviewable_actions_json, forbidden_actions_json,
                        trusted_entities_json, reviewable_entities_json, forbidden_entities_json,
                        context_version, policy_version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?);
                    """,
                    (
                        session_id,
                        payload.principal_id,
                        sanitized_intent,
                        payload.workflow_stage,
                        allowed_json,
                        reviewable_json,
                        forbidden_json,
                        trusted_json,
                        review_ent_json,
                        forbid_ent_json,
                        current_policy.policy_version,
                        now,
                        now,
                    ),
                )
                context_version = 1
                event_reason = "CONTEXT_BOUND"
                cleared_count = 0
                closed_approval_ids: list[str] = []
            else:
                if owner_row is None or str(owner_row["principal_id"]) != payload.principal_id:
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role="host",
                        tool_name="context",
                        policy_version=current_policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="SESSION_OWNER_MISMATCH",
                    )
                    return 403, audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": session_id,
                            "http_status": 403,
                            "decision": "DENY",
                            "error_code": "SESSION_OWNER_MISMATCH",
                            "reason": "SESSION_OWNER_MISMATCH",
                            "detail": "existing session cannot be rebound to a different principal",
                        }
                    )
                if sess_row is not None and str(sess_row["role"]) != principal_role:
                    audit.log_event(
                        request_id=request_id,
                        session_id=session_id,
                        role="host",
                        tool_name="context",
                        policy_version=current_policy.policy_version,
                        http_status=403,
                        decision="DENY",
                        reason="SESSION_ROLE_MISMATCH",
                    )
                    return 403, audit.sanitize(
                        {
                            "request_id": request_id,
                            "session_id": session_id,
                            "http_status": 403,
                            "decision": "DENY",
                            "error_code": "SESSION_ROLE_MISMATCH",
                            "reason": "SESSION_ROLE_MISMATCH",
                            "detail": "session role does not match principal role",
                        }
                    )

                existing_ctx = get_session_context_row(conn, session_id)
                if existing_ctx is None:
                    context_version = 1
                    conn.execute(
                        """
                        INSERT INTO session_contexts (
                            session_id, principal_id, task_intent, workflow_stage,
                            allowed_actions_json, reviewable_actions_json, forbidden_actions_json,
                            trusted_entities_json, reviewable_entities_json, forbidden_entities_json,
                            context_version, policy_version, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?);
                        """,
                        (
                            session_id,
                            payload.principal_id,
                            sanitized_intent,
                            payload.workflow_stage,
                            allowed_json,
                            reviewable_json,
                            forbidden_json,
                            trusted_json,
                            review_ent_json,
                            forbid_ent_json,
                            current_policy.policy_version,
                            now,
                            now,
                        ),
                    )
                else:
                    context_version = existing_ctx.context_version + 1
                    conn.execute(
                        """
                        UPDATE session_contexts
                        SET task_intent = ?,
                            workflow_stage = ?,
                            allowed_actions_json = ?,
                            reviewable_actions_json = ?,
                            forbidden_actions_json = ?,
                            trusted_entities_json = ?,
                            reviewable_entities_json = ?,
                            forbidden_entities_json = ?,
                            context_version = ?,
                            policy_version = ?,
                            updated_at = ?
                        WHERE session_id = ?;
                        """,
                        (
                            sanitized_intent,
                            payload.workflow_stage,
                            allowed_json,
                            reviewable_json,
                            forbidden_json,
                            trusted_json,
                            review_ent_json,
                            forbid_ent_json,
                            context_version,
                            current_policy.policy_version,
                            now,
                            session_id,
                        ),
                    )

                cleared_cursor = conn.execute(
                    "DELETE FROM active_tool_sets WHERE session_id = ?;",
                    (session_id,),
                )
                cleared_count = int(cleared_cursor.rowcount)

                pending_rows = conn.execute(
                    """
                    SELECT approval_id, idempotency_key
                    FROM approvals
                    WHERE session_id = ? AND status = 'PENDING_APPROVAL' AND execution_state IS NULL;
                    """,
                    (session_id,),
                ).fetchall()
                closed_approval_ids = [str(r["approval_id"]) for r in pending_rows]
                if pending_rows:
                    conn.execute(
                        """
                        UPDATE approvals
                        SET status = 'REJECTED',
                            reason = ?,
                            decision_comment = 'closed due to context update',
                            decided_at = ?
                        WHERE session_id = ? AND status = 'PENDING_APPROVAL' AND execution_state IS NULL;
                        """,
                        (CONTEXT_CHANGED_REASON, now, session_id),
                    )
                    for r in pending_rows:
                        conn.execute(
                            """
                            UPDATE idempotency_records
                            SET state = 'REJECTED'
                            WHERE session_id = ? AND idempotency_key = ?;
                            """,
                            (session_id, str(r["idempotency_key"])),
                        )
                event_reason = "CONTEXT_UPDATED"

            audit.log_event(
                request_id=request_id,
                session_id=session_id,
                role="host",
                tool_name="context",
                policy_version=current_policy.policy_version,
                http_status=200,
                decision="ALLOW",
                reason=event_reason,
                details={
                    "context_version": context_version,
                    "workflow_stage": payload.workflow_stage,
                    "task_summary": sanitized_intent,
                    "allowed_actions": list(dict.fromkeys(payload.allowed_actions)),
                    "reviewable_actions": list(dict.fromkeys(payload.reviewable_actions)),
                    "forbidden_actions": list(dict.fromkeys(payload.forbidden_actions)),
                    "active_tools_cleared": cleared_count,
                    "closed_approval_ids": closed_approval_ids,
                },
            )

        return 200, audit.sanitize(
            {
                "request_id": request_id,
                "session_id": session_id,
                "context_version": context_version,
                "policy_version": current_policy.policy_version,
                "workflow_stage": payload.workflow_stage,
                "task_summary": sanitized_intent,
                "allowed_actions": list(dict.fromkeys(payload.allowed_actions)),
                "reviewable_actions": list(dict.fromkeys(payload.reviewable_actions)),
                "forbidden_actions": list(dict.fromkeys(payload.forbidden_actions)),
                "active_tools_cleared": cleared_count,
                "closed_approval_ids": closed_approval_ids,
                "http_status": 200,
                "decision": "ALLOW",
                "reason": event_reason,
            }
        )

    def get_context_summary(
        self,
        session_id: str,
        *,
        principal: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        audit, policy_version = self._audit_or_fallback()
        conn = get_connection(self.config.db_path, read_only=True)
        try:
            if principal is not None:
                owner = conn.execute(
                    "SELECT principal_id FROM session_owners WHERE session_id = ?;",
                    (session_id,),
                ).fetchone()
                if owner is None or str(owner["principal_id"]) != principal["principal_id"]:
                    return 403, audit.sanitize({"error_code": "OBJECT_ACCESS_DENIED"})

            ctx = get_session_context_row(conn, session_id)
            if ctx is None:
                return 409, audit.sanitize(
                    {
                        "error_code": "CONTEXT_REQUIRED",
                        "reason": "CONTEXT_REQUIRED",
                        "detail": f"session {session_id!r} has no bound context",
                    }
                )

            sess_row = conn.execute(
                "SELECT role, budget_limit, budget_used FROM sessions WHERE session_id = ?;",
                (session_id,),
            ).fetchone()
            if sess_row is None:
                return 404, audit.sanitize({"error_code": "SESSION_NOT_FOUND"})

            session_role = str(sess_row["role"])
            budget_limit = int(sess_row["budget_limit"])
            try:
                live_policy = load_current_policy(self.config)
                policy_version = live_policy.policy_version
                live_role = live_policy.get_role_policy(session_role)
                if live_role is not None:
                    budget_limit = live_role.budget_limit
            except PolicyValidationError:
                pass

            session_remaining = max(0, budget_limit - int(sess_row["budget_used"]))
            principal_remaining: int | None = None
            if principal is not None:
                p_row = conn.execute(
                    "SELECT budget_used FROM principal_budgets WHERE principal_id = ?;",
                    (principal["principal_id"],),
                ).fetchone()
                p_used = int(p_row["budget_used"]) if p_row is not None else 0
                principal_remaining = max(0, int(principal["budget_limit"]) - p_used)
                remaining_budget = min(session_remaining, principal_remaining)
            else:
                remaining_budget = session_remaining

            active_count = conn.execute(
                """
                SELECT COUNT(*)
                FROM active_tool_sets
                WHERE session_id = ? AND context_version = ? AND policy_version = ?;
                """,
                (session_id, ctx.context_version, policy_version),
            ).fetchone()[0]
        finally:
            conn.close()

        body: dict[str, Any] = {
            "session_id": ctx.session_id,
            "context_version": ctx.context_version,
            "policy_version": policy_version,
            "workflow_stage": ctx.workflow_stage,
            "task_summary": ctx.task_intent,
            "allowed_actions": list(ctx.allowed_actions),
            "reviewable_actions": list(ctx.reviewable_actions),
            "forbidden_actions": list(ctx.forbidden_actions),
            "remaining_budget": remaining_budget,
            "session_budget_remaining": session_remaining,
            "active_tool_count": int(active_count),
        }
        if principal_remaining is not None:
            body["principal_budget_remaining"] = principal_remaining
        return 200, audit.sanitize(body)
