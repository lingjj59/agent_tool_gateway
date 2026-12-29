"""Strict Pydantic schemas for the lightweight controlled evaluator."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

EvidenceSource = Literal["peer_runner", "local_runner", "target_claim", "static_artifact"]
EvidenceStrength = Literal["CLAIM_ONLY", "STATIC", "OBSERVED", "REPRODUCED"]
VerdictStatus = Literal["PASS", "FAIL", "INSUFFICIENT_EVIDENCE", "NOT_APPLICABLE"]
ValidationStatus = Literal["PASSED_VALIDATION", "FAILED_VALIDATION"]

STRENGTH_RANK: dict[str, int] = {
    "CLAIM_ONLY": 0,
    "STATIC": 1,
    "OBSERVED": 2,
    "REPRODUCED": 3,
}


class ContractItem(BaseModel):
    """Single approved requirement item inside an evaluation contract."""

    model_config = ConfigDict(extra="forbid")

    req_id: str = Field(min_length=1)
    level: str = Field(min_length=1)
    description: str = Field(min_length=1)
    applicable: bool = True
    na_reason: str | None = None
    required_min_strength: EvidenceStrength = "OBSERVED"


class ApprovedContract(BaseModel):
    """Approved evaluation contract pinning target version and requirements."""

    model_config = ConfigDict(extra="forbid")

    contract_version: str = Field(min_length=1)
    target_version: str = Field(min_length=1)
    requirements: list[ContractItem] = Field(min_length=1)


class EvidenceItem(BaseModel):
    """Single evidence entry discovered and hash-verified by `list_evidence()`."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    relative_path: str = Field(min_length=1)
    target_version: str = Field(min_length=1)
    evidence_source: EvidenceSource
    evidence_strength: EvidenceStrength
    bytes: int = Field(ge=0)
    sha256: str = Field(min_length=1)
    sha256_verified: bool
    manifest_path: str = Field(min_length=1)
    total_chars: int = Field(default=0, ge=0)
    unredacted_secret_findings: list[str] = Field(default_factory=list)
    counterexample_signals: list[str] = Field(default_factory=list)
    content_truncated: bool = False
    failed_requirement_ids: list[str] = Field(default_factory=list)


class CitedEvidence(BaseModel):
    """Evidence citation attached to a requirement verdict with source/strength separated."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    evidence_source: EvidenceSource
    evidence_strength: EvidenceStrength
    target_version: str = Field(min_length=1)


class RequirementVerdict(BaseModel):
    """Evaluated verdict for a single requirement ID."""

    model_config = ConfigDict(extra="forbid")

    req_id: str = Field(min_length=1)
    status: VerdictStatus
    cited_evidence: list[CitedEvidence] = Field(default_factory=list)
    highest_strength: EvidenceStrength | None = None
    rationale: str = Field(min_length=1)
    minimal_followup: str | None = None


class PrecheckSummary(BaseModel):
    """Deterministic precheck summary of manifests, versions, SHA-256, leaks, and truncation."""

    model_config = ConfigDict(extra="forbid")

    total_manifests: int = Field(ge=0)
    total_evidence_items: int = Field(ge=0)
    valid_same_version_count: int = Field(ge=0)
    wrong_version_count: int = Field(ge=0)
    hash_mismatch_count: int = Field(ge=0)
    valid_evidence_ids: list[str] = Field(default_factory=list)
    wrong_version_ids: list[str] = Field(default_factory=list)
    hash_mismatch_ids: list[str] = Field(default_factory=list)
    unredacted_secret_evidence_ids: list[str] = Field(default_factory=list)
    unredacted_secret_findings: dict[str, list[str]] = Field(default_factory=dict)
    rejected_manifest_entries: list[str] = Field(default_factory=list)
    truncated_evidence_ids: list[str] = Field(default_factory=list)
    counterexample_signals: dict[str, list[str]] = Field(default_factory=dict)


class TokenUsage(BaseModel):
    """Token consumption recorded from the single controlled LLM call."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class AuditReport(BaseModel):
    """Top-level structured evaluation output with locked human-boundary fields."""

    model_config = ConfigDict(extra="forbid")

    evaluation_kind: Literal["mock_flow", "real_model"] = "mock_flow"
    real_judgment_capability_established: bool = False
    provenance_disclosure: str | None = None

    run_id: str = Field(min_length=1)
    created_at: str = Field(min_length=1)
    target_version: str = Field(min_length=1)
    contract_version: str = Field(min_length=1)
    validation_status: ValidationStatus
    validation_errors: list[str] = Field(default_factory=list)
    invalid_evidence_refs: list[str] = Field(default_factory=list)
    llm_call_count: int = Field(ge=0, le=1)
    precheck_summary: PrecheckSummary
    items: list[RequirementVerdict] = Field(min_length=1)
    score_suggestion: None = None
    human_signoff: Literal["pending"] = "pending"
    model: str = Field(min_length=1)
    prompt_sha256: str = Field(min_length=1)
    latency_ms: float = Field(ge=0.0)
    token_usage: TokenUsage
