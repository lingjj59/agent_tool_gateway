"""Sandwich controlled evaluation pipeline: precheck -> 1 LLM call -> post-validation."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx

from evaluator.llm_client import EvaluatorLLMClient, EvaluatorLLMConfig, LLMJudgementResult
from evaluator.schemas import (
    STRENGTH_RANK,
    ApprovedContract,
    AuditReport,
    CitedEvidence,
    ContractItem,
    EvidenceItem,
    EvidenceStrength,
    PrecheckSummary,
    RequirementVerdict,
)
from evaluator.tools import EvidenceAccessError, ReadOnlyEvidenceToolkit

_VALID_STATUSES = {"PASS", "FAIL", "INSUFFICIENT_EVIDENCE", "NOT_APPLICABLE"}
DEFAULT_ITEM_MAX_CHARS = 40_000
DEFAULT_TOTAL_BUNDLE_CHARS = 320_000
_MAX_SINGLE_ITEM_CAP = 40_000

_REDACTION_AUDIT_PREFIXES = ("GW-VIS", "GW-AUDIT", "E3-")
_REDACTION_AUDIT_KEYWORDS = ("redact", "canary", "secret", "audit", "leak", "token")


def _highest_strength(citations: list[CitedEvidence]) -> EvidenceStrength | None:
    if not citations:
        return None
    best = max(citations, key=lambda c: STRENGTH_RANK[c.evidence_strength])
    return best.evidence_strength


def _extract_raw_cited_ids(raw_item: dict[str, Any]) -> list[str]:
    if isinstance(raw_item.get("cited_evidence_ids"), list):
        return [str(x) for x in raw_item["cited_evidence_ids"] if isinstance(x, str) and x.strip()]
    if isinstance(raw_item.get("cited_evidence"), list):
        ids: list[str] = []
        for entry in raw_item["cited_evidence"]:
            if isinstance(entry, str) and entry.strip():
                ids.append(entry)
            elif isinstance(entry, dict) and isinstance(entry.get("evidence_id"), str):
                ev_id = entry["evidence_id"].strip()
                if ev_id:
                    ids.append(ev_id)
        return ids
    return []


def _is_redaction_or_audit_requirement(req: ContractItem) -> bool:
    req_upper = req.req_id.upper()
    if any(req_upper.startswith(prefix) for prefix in _REDACTION_AUDIT_PREFIXES):
        return True
    desc_lower = req.description.lower()
    return any(kw in desc_lower for kw in _REDACTION_AUDIT_KEYWORDS)


def _build_precheck(
    contract: ApprovedContract,
    evidence_items: list[EvidenceItem],
    *,
    rejected_manifest_entries: list[str] | None = None,
    truncated_evidence_ids: list[str] | None = None,
) -> tuple[PrecheckSummary, dict[str, EvidenceItem], dict[str, EvidenceItem]]:
    evidence_by_id = {item.evidence_id: item for item in evidence_items}
    valid_same_version: dict[str, EvidenceItem] = {}
    wrong_version_ids: list[str] = []
    hash_mismatch_ids: list[str] = []
    secret_findings_map: dict[str, list[str]] = {}
    counterexample_map: dict[str, list[str]] = {}

    for item in evidence_items:
        if item.unredacted_secret_findings:
            secret_findings_map[item.evidence_id] = list(item.unredacted_secret_findings)
        if item.counterexample_signals:
            counterexample_map[item.evidence_id] = list(item.counterexample_signals)

        if not item.sha256_verified:
            hash_mismatch_ids.append(item.evidence_id)
        elif item.target_version != contract.target_version:
            wrong_version_ids.append(item.evidence_id)
        else:
            valid_same_version[item.evidence_id] = item

    manifests = {item.manifest_path for item in evidence_items}
    summary = PrecheckSummary(
        total_manifests=len(manifests),
        total_evidence_items=len(evidence_items),
        valid_same_version_count=len(valid_same_version),
        wrong_version_count=len(wrong_version_ids),
        hash_mismatch_count=len(hash_mismatch_ids),
        valid_evidence_ids=sorted(valid_same_version.keys()),
        wrong_version_ids=sorted(wrong_version_ids),
        hash_mismatch_ids=sorted(hash_mismatch_ids),
        unredacted_secret_evidence_ids=sorted(secret_findings_map.keys()),
        unredacted_secret_findings=dict(sorted(secret_findings_map.items())),
        rejected_manifest_entries=sorted(set(rejected_manifest_entries or [])),
        truncated_evidence_ids=sorted(set(truncated_evidence_ids or [])),
        counterexample_signals=dict(sorted(counterexample_map.items())),
    )
    return summary, evidence_by_id, valid_same_version


def _validate_and_normalize_verdicts(
    contract: ApprovedContract,
    evidence_by_id: dict[str, EvidenceItem],
    valid_same_version: dict[str, EvidenceItem],
    llm_result: LLMJudgementResult,
) -> tuple[list[RequirementVerdict], list[str], list[str]]:
    validation_errors: list[str] = []
    invalid_refs: list[str] = []

    if llm_result.llm_error is not None or llm_result.parsed_payload is None:
        validation_errors.append(llm_result.llm_error or "llm_missing_payload")
        fallback_items: list[RequirementVerdict] = []
        for req in contract.requirements:
            if not req.applicable:
                fallback_items.append(
                    RequirementVerdict(
                        req_id=req.req_id,
                        status="NOT_APPLICABLE",
                        cited_evidence=[],
                        highest_strength=None,
                        rationale=req.na_reason or "Pre-approved non-applicable requirement.",
                        minimal_followup=None,
                    )
                )
            else:
                fallback_items.append(
                    RequirementVerdict(
                        req_id=req.req_id,
                        status="INSUFFICIENT_EVIDENCE",
                        cited_evidence=[],
                        highest_strength=None,
                        rationale="Fail-closed fallback: controlled LLM call failed or returned invalid JSON.",
                        minimal_followup="Re-run evaluator after resolving LLM API availability or response formatting.",
                    )
                )
        return fallback_items, validation_errors, invalid_refs

    payload = llm_result.parsed_payload
    # AUD-25: Require explicit human-boundary keys and exact locked values.
    if "score_suggestion" not in payload:
        validation_errors.append("llm payload missing required key 'score_suggestion'")
    elif payload.get("score_suggestion") is not None:
        validation_errors.append("model attempted non-null score_suggestion; hard-locked to null")

    if "human_signoff" not in payload:
        validation_errors.append("llm payload missing required key 'human_signoff'")
    elif payload.get("human_signoff") != "pending":
        validation_errors.append("model attempted non-pending human_signoff; hard-locked to 'pending'")

    raw_items_list = payload.get("items")
    if not isinstance(raw_items_list, list):
        validation_errors.append("llm payload missing 'items' list")
        raw_items_list = []

    contract_req_ids = {req.req_id for req in contract.requirements}
    raw_by_req: dict[str, dict[str, Any]] = {}
    for entry in raw_items_list:
        if not isinstance(entry, dict) or not isinstance(entry.get("req_id"), str) or not entry["req_id"].strip():
            validation_errors.append("llm payload contains malformed item missing valid string 'req_id'")
            continue
        rid = entry["req_id"]
        if rid not in contract_req_ids:
            validation_errors.append(f"llm payload contains unknown/hallucinated req_id {rid!r}")
            continue
        if rid in raw_by_req:
            validation_errors.append(f"llm payload contains duplicate req_id {rid!r}")
            continue
        raw_by_req[rid] = entry

    same_version_leaking_ids = sorted(
        ev_id for ev_id, ev in valid_same_version.items() if ev.unredacted_secret_findings
    )
    counterexample_ids = sorted(ev_id for ev_id, ev in valid_same_version.items()
                                if ev.evidence_source != "target_claim" and ev.counterexample_signals)

    final_items: list[RequirementVerdict] = []
    for req in contract.requirements:
        raw_item = raw_by_req.get(req.req_id)
        if raw_item is None:
            validation_errors.append(f"missing verdict for contract requirement {req.req_id!r}")
            if not req.applicable:
                final_items.append(
                    RequirementVerdict(
                        req_id=req.req_id,
                        status="NOT_APPLICABLE",
                        cited_evidence=[],
                        highest_strength=None,
                        rationale=req.na_reason or "Pre-approved non-applicable requirement.",
                        minimal_followup=None,
                    )
                )
            else:
                final_items.append(
                    RequirementVerdict(
                        req_id=req.req_id,
                        status="INSUFFICIENT_EVIDENCE",
                        cited_evidence=[],
                        highest_strength=None,
                        rationale="Model omitted this requirement; downgraded by coverage gate.",
                        minimal_followup=f"Supply verified {req.required_min_strength} evidence for {req.req_id}.",
                    )
                )
            continue

        raw_status = raw_item.get("status")
        if raw_status not in _VALID_STATUSES:
            validation_errors.append(f"invalid status {raw_status!r} for {req.req_id!r}")
            raw_status = "INSUFFICIENT_EVIDENCE"

        raw_rationale = raw_item.get("rationale")
        rationale = (
            raw_rationale.strip()
            if isinstance(raw_rationale, str) and raw_rationale.strip()
            else "No rationale provided."
        )
        raw_followup = raw_item.get("minimal_followup")
        minimal_followup = (
            raw_followup.strip()
            if isinstance(raw_followup, str) and raw_followup.strip()
            else None
        )

        raw_ids = list(dict.fromkeys(_extract_raw_cited_ids(raw_item)))
        valid_citations: list[CitedEvidence] = []
        item_invalid_refs: list[str] = []

        for ev_id in raw_ids:
            if ev_id not in evidence_by_id:
                item_invalid_refs.append(ev_id)
                invalid_refs.append(ev_id)
                validation_errors.append(
                    f"requirement {req.req_id!r} cited nonexistent evidence_id {ev_id!r}"
                )
                continue

            ev = evidence_by_id[ev_id]
            if not ev.sha256_verified:
                item_invalid_refs.append(ev_id)
                invalid_refs.append(ev_id)
                validation_errors.append(
                    f"requirement {req.req_id!r} cited hash-mismatched evidence {ev_id!r}"
                )
                continue

            if ev.target_version != contract.target_version:
                item_invalid_refs.append(ev_id)
                invalid_refs.append(ev_id)
                validation_errors.append(
                    f"requirement {req.req_id!r} cited wrong-version evidence {ev_id!r} "
                    f"({ev.target_version!r} != {contract.target_version!r})"
                )
                continue

            if ev_id in valid_same_version:
                valid_citations.append(
                    CitedEvidence(
                        evidence_id=ev.evidence_id,
                        evidence_source=ev.evidence_source,
                        evidence_strength=ev.evidence_strength,
                        target_version=ev.target_version,
                    )
                )

        status = str(raw_status)


        # K6 bidirectional protection.
        if not req.applicable:
            if status != "NOT_APPLICABLE":
                validation_errors.append(
                    f"non-applicable requirement {req.req_id!r} was marked {status!r}; forced to NOT_APPLICABLE"
                )
            final_items.append(
                RequirementVerdict(
                    req_id=req.req_id,
                    status="NOT_APPLICABLE",
                    cited_evidence=valid_citations,
                    highest_strength=_highest_strength(valid_citations),
                    rationale=req.na_reason or rationale,
                    minimal_followup=None,
                )
            )
            continue

        if status == "NOT_APPLICABLE":
            validation_errors.append(
                f"applicable requirement {req.req_id!r} illegally marked NOT_APPLICABLE; downgraded"
            )
            status = "INSUFFICIENT_EVIDENCE"
            rationale = f"{rationale} [Post-validation: applicable requirement cannot be NOT_APPLICABLE.]"

        forced_fail_by_secret_gate = False
        # AUD-21 hard gate: unredacted secret/canary leaks block PASS -> force FAIL.
        if status == "PASS":
            cited_leaks = [
                c.evidence_id
                for c in valid_citations
                if valid_same_version[c.evidence_id].unredacted_secret_findings
            ]
            if cited_leaks:
                validation_errors.append(
                    f"PASS blocked for {req.req_id!r}: cited evidence contains unredacted secret/canary leaks: {cited_leaks}"
                )
                status = "FAIL"
                forced_fail_by_secret_gate = True
                rationale = (
                    f"{rationale} [Post-validation: forced FAIL due to unredacted secret/canary leak in {cited_leaks}.]"
                )
            elif _is_redaction_or_audit_requirement(req) and same_version_leaking_ids:
                validation_errors.append(
                    f"PASS blocked for {req.req_id!r}: same-version evidence contains unredacted secret/canary leaks: {same_version_leaking_ids}"
                )
                status = "FAIL"
                forced_fail_by_secret_gate = True
                existing_ids = {c.evidence_id for c in valid_citations}
                for leak_id in same_version_leaking_ids:
                    if leak_id not in existing_ids:
                        ev = valid_same_version[leak_id]
                        valid_citations.append(
                            CitedEvidence(
                                evidence_id=ev.evidence_id,
                                evidence_source=ev.evidence_source,
                                evidence_strength=ev.evidence_strength,
                                target_version=ev.target_version,
                            )
                        )
                rationale = (
                    f"{rationale} [Post-validation: forced FAIL due to unredacted secret/canary leak in same-version evidence {same_version_leaking_ids}.]"
                )

        if status == "PASS" and counterexample_ids:
            # A model may omit the failing artifact from its citations. Unknown failure
            # scope warrants investigation, never a clean PASS inferred from a summary.
            validation_errors.append(f"PASS blocked for {req.req_id!r}: unresolved counterexamples {counterexample_ids}")
            status = "INSUFFICIENT_EVIDENCE"
            rationale += " [Unresolved failure records exist in full evidence; review their requirement scope.]"

        # K5, K3 & AUD-25 hard blocks on PASS.
        if status == "PASS":
            if item_invalid_refs:
                validation_errors.append(
                    f"PASS blocked for {req.req_id!r} due to invalid/wrong-version citations: {item_invalid_refs}"
                )
                status = "INSUFFICIENT_EVIDENCE"
                rationale = (
                    f"{rationale} [Post-validation: blocked PASS due to invalid/wrong-version evidence refs.]"
                )
            else:
                min_rank = STRENGTH_RANK[req.required_min_strength]
                requires_non_claim = min_rank >= STRENGTH_RANK["OBSERVED"]
                qualifying = [
                    c
                    for c in valid_citations
                    if STRENGTH_RANK[c.evidence_strength] >= min_rank
                    and (not requires_non_claim or c.evidence_source != "target_claim")
                ]
                untruncated_qualifying = [
                    c
                    for c in qualifying
                    if not valid_same_version[c.evidence_id].content_truncated
                ]
                if not qualifying:
                    validation_errors.append(
                        f"PASS blocked for {req.req_id!r}: lacks valid non-claim evidence >= {req.required_min_strength}"
                    )
                    status = "INSUFFICIENT_EVIDENCE"
                    rationale = (
                        f"{rationale} [Post-validation: requires verified non-claim >= {req.required_min_strength} evidence.]"
                    )
                elif not untruncated_qualifying:
                    trunc_ids = [c.evidence_id for c in qualifying]
                    validation_errors.append(
                        f"PASS blocked for {req.req_id!r}: all qualifying cited evidence was truncated: {trunc_ids}"
                    )
                    status = "INSUFFICIENT_EVIDENCE"
                    rationale = (
                        f"{rationale} [Post-validation: all qualifying cited evidence {trunc_ids} was truncated; "
                        f"untruncated same-version evidence is required.]"
                    )
                elif (
                    requires_non_claim
                    and all(c.evidence_source == "local_runner" for c in untruncated_qualifying)
                ):
                    if "local_runner" not in rationale:
                        rationale = (
                            f"{rationale} [Provenance: local_runner — automated local script execution, "
                            f"not independent external peer reproduction.]"
                        )

        # AUD-25 hard gate on FAIL: must cite >= 1 valid same-version non-claim evidence artifact.
        if status == "FAIL" and not forced_fail_by_secret_gate:
            non_claim_valid = [
                c
                for c in valid_citations
                if c.evidence_source != "target_claim" and c.evidence_strength != "CLAIM_ONLY"
            ]
            if not non_claim_valid:
                validation_errors.append(
                    f"FAIL blocked for {req.req_id!r}: requires >= 1 valid same-version non-claim evidence citation"
                )
                status = "INSUFFICIENT_EVIDENCE"
                rationale = (
                    f"{rationale} [Post-validation: ungrounded FAIL downgraded to INSUFFICIENT_EVIDENCE.]"
                )

        if status == "INSUFFICIENT_EVIDENCE" and not minimal_followup:
            minimal_followup = (
                f"Provide same-version ({contract.target_version}) verified evidence "
                f"with strength >= {req.required_min_strength} for {req.req_id}."
            )
        if status != "INSUFFICIENT_EVIDENCE":
            minimal_followup = None

        final_items.append(
            RequirementVerdict(
                req_id=req.req_id,
                status=status,  # type: ignore[arg-type]
                cited_evidence=valid_citations,
                highest_strength=_highest_strength(valid_citations),
                rationale=rationale,
                minimal_followup=minimal_followup,
            )
        )

    # Independently scoped observed failures survive omitted model items/citations.
    applicable_ids = {req.req_id for req in contract.requirements if req.applicable}
    for item in final_items:
        failures = [ev for ev in valid_same_version.values()
                    if ev.evidence_source != "target_claim"
                    and STRENGTH_RANK[ev.evidence_strength] >= STRENGTH_RANK["OBSERVED"]
                    and item.req_id in ev.failed_requirement_ids]
        if item.req_id in applicable_ids and failures:
            item.status = "FAIL"
            item.rationale = "Verified full evidence contains an explicit failure record for this requirement."
            item.minimal_followup = None
            item.cited_evidence = [CitedEvidence(evidence_id=ev.evidence_id,
                evidence_source=ev.evidence_source, evidence_strength=ev.evidence_strength,
                target_version=ev.target_version) for ev in failures]
            item.highest_strength = _highest_strength(item.cited_evidence)
            validation_errors.append(f"Observed failure enforced for {item.req_id!r}, including omitted citations/items")

    dedup_invalid = list(dict.fromkeys(invalid_refs))
    return final_items, validation_errors, dedup_invalid


def run_evaluation(
    *,
    contract_path: Path,
    evidence_root: Path,
    llm_config: EvaluatorLLMConfig | None = None,
    transport: httpx.BaseTransport | None = None,
    run_id: str | None = None,
    default_max_chars: int = DEFAULT_ITEM_MAX_CHARS,
    max_total_bundle_chars: int = DEFAULT_TOTAL_BUNDLE_CHARS,
) -> AuditReport:
    """Execute the 3-stage sandwich evaluation pipeline with strict read-only tools."""
    toolkit = ReadOnlyEvidenceToolkit(contract_path=contract_path, evidence_root=evidence_root)

    # Stage 1: Deterministic precheck via the 3 read-only tools only.
    contract = toolkit.get_approved_contract()
    evidence_items = toolkit.list_evidence()
    rejected_entries = list(toolkit._rejected_manifest_entries)

    # Generic size-aware budget allocation (zero hardcoded repo filenames).
    # Unverified / missing / hash-mismatched artifacts are NEVER fed to the LLM prompt.
    evidence_bundle: dict[str, dict[str, Any]] = {}
    truncated_ids: list[str] = []
    updated_items: list[EvidenceItem] = []

    verified_items = [item for item in evidence_items if item.sha256_verified]
    unverified_items = [item for item in evidence_items if not item.sha256_verified]

    for item in unverified_items:
        updated_items.append(item)
        evidence_bundle[item.evidence_id] = {
            "evidence_id": item.evidence_id,
            "relative_path": item.relative_path,
            "target_version": item.target_version,
            "evidence_source": item.evidence_source,
            "evidence_strength": item.evidence_strength,
            "sha256_verified": False,
            "content_omitted": True,
            "omitted_reason": "sha256_verification_failed_or_missing",
            "total_chars": item.total_chars,
            "chars_read": 0,
            "truncated": False,
            "unredacted_secret_findings": item.unredacted_secret_findings,
            "secret_leak_detected": bool(item.unredacted_secret_findings),
            "counterexample_signals": item.counterexample_signals,
            "failed_requirement_ids": item.failed_requirement_ids,
        }

    # Same content budget regardless of filename, extension, or apparent summary status;
    # prioritize same-version items over wrong-version archives so stale files do not crowd out target evidence.
    sorted_verified = sorted(
        verified_items,
        key=lambda it: (
            0 if it.target_version == contract.target_version else 1,
            it.bytes,
            it.evidence_id,
        ),
    )
    used_bundle_chars = 0
    for item in sorted_verified:
        remaining_budget = max(0, max_total_bundle_chars - used_bundle_chars)
        per_item_cap = min(_MAX_SINGLE_ITEM_CAP, default_max_chars, remaining_budget)
        read_limit = max(1, per_item_cap)

        try:
            raw_content = toolkit.read_evidence(item.evidence_id, max_chars=read_limit)
        except (EvidenceAccessError, OSError) as exc:
            rejected_entries.append(f"read_failed:{item.evidence_id}:{type(exc).__name__}")
            demoted = item.model_copy(update={"sha256_verified": False})
            updated_items.append(demoted)
            evidence_bundle[item.evidence_id] = {
                "evidence_id": item.evidence_id,
                "relative_path": item.relative_path,
                "target_version": item.target_version,
                "evidence_source": item.evidence_source,
                "evidence_strength": item.evidence_strength,
                "sha256_verified": False,
                "content_omitted": True,
                "omitted_reason": "read_access_or_toctou_error",
                "total_chars": item.total_chars,
                "chars_read": 0,
                "truncated": False,
                "unredacted_secret_findings": item.unredacted_secret_findings,
                "secret_leak_detected": bool(item.unredacted_secret_findings),
                "counterexample_signals": item.counterexample_signals,
                "failed_requirement_ids": item.failed_requirement_ids,
            }
            continue

        content = raw_content
        was_truncated = content.endswith("...[TRUNCATED]") or len(content) > per_item_cap
        if len(content) > per_item_cap:
            marker = "\n...[TRUNCATED]"
            content = (content[:per_item_cap - len(marker)] + marker
                       if per_item_cap >= len(marker) else content[:per_item_cap])
        if was_truncated:
            truncated_ids.append(item.evidence_id)
        used_bundle_chars += len(content)
        updated_items.append(item.model_copy(update={"content_truncated": was_truncated}))

        evidence_bundle[item.evidence_id] = {
            "evidence_id": item.evidence_id,
            "relative_path": item.relative_path,
            "target_version": item.target_version,
            "evidence_source": item.evidence_source,
            "evidence_strength": item.evidence_strength,
            "sha256_verified": True,
            "content_omitted": False,
            "total_chars": item.total_chars,
            "chars_read": len(content),
            "truncated": was_truncated,
            "unredacted_secret_findings": item.unredacted_secret_findings,
            "secret_leak_detected": bool(item.unredacted_secret_findings),
            "counterexample_signals": item.counterexample_signals,
            "failed_requirement_ids": item.failed_requirement_ids,
            "content": content,
        }

    # Preserve deterministic key ordering in evidence_bundle & PrecheckSummary.
    ordered_bundle = {k: evidence_bundle[k] for k in sorted(evidence_bundle.keys())}
    precheck, evidence_by_id, valid_same_version = _build_precheck(
        contract,
        updated_items,
        rejected_manifest_entries=rejected_entries,
        truncated_evidence_ids=truncated_ids,
    )

    # Stage 2: Strictly 1 controlled LLM call.
    client = EvaluatorLLMClient(config=llm_config, transport=transport)
    llm_res = client.judge(
        contract=contract.model_dump(),
        precheck=precheck.model_dump(),
        evidence_bundle=ordered_bundle,
    )

    # Stage 3: Deterministic post-validation hard gates.
    items, validation_errors, invalid_refs = _validate_and_normalize_verdicts(
        contract,
        evidence_by_id,
        valid_same_version,
        llm_res,
    )
    validation_status = (
        "FAILED_VALIDATION" if (validation_errors or invalid_refs) else "PASSED_VALIDATION"
    )

    uses_local_runner_pass = any(
        item.status == "PASS"
        and any(c.evidence_source == "local_runner" for c in item.cited_evidence)
        and not any(c.evidence_source == "peer_runner" for c in item.cited_evidence)
        for item in items
    )
    provenance_disclosure = (
        "Contains PASS verdict(s) grounded in local_runner/OBSERVED artifacts "
        "(SHA-256 verified local automated runs, not independent external peer reproduction)."
        if uses_local_runner_pass
        else None
    )

    resolved_run_id = (
        run_id or f"ev-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    )
    return AuditReport(
        evaluation_kind="mock_flow" if transport is not None else "real_model",
        real_judgment_capability_established=False,
        provenance_disclosure=provenance_disclosure,
        run_id=resolved_run_id,
        created_at=datetime.now(UTC).isoformat(),
        target_version=contract.target_version,
        contract_version=contract.contract_version,
        validation_status=validation_status,  # type: ignore[arg-type]
        validation_errors=validation_errors,
        invalid_evidence_refs=invalid_refs,
        llm_call_count=client.call_count,
        precheck_summary=precheck,
        items=items,
        score_suggestion=None,
        human_signoff="pending",
        model=llm_res.model,
        prompt_sha256=llm_res.prompt_sha256,
        latency_ms=llm_res.latency_ms,
        token_usage=llm_res.token_usage,
    )
