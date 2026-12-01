"""Lightweight read-only controlled evaluator package."""

from evaluator.llm_client import (
    EvaluatorLLMClient,
    EvaluatorLLMConfig,
    SecretLeakageError,
    compute_prompt_sha256,
)
from evaluator.pipeline import run_evaluation
from evaluator.schemas import (
    ApprovedContract,
    AuditReport,
    CitedEvidence,
    ContractItem,
    EvidenceItem,
    PrecheckSummary,
    RequirementVerdict,
    TokenUsage,
)
from evaluator.tools import EvidenceAccessError, ReadOnlyEvidenceToolkit

__all__ = [
    "ApprovedContract",
    "AuditReport",
    "CitedEvidence",
    "ContractItem",
    "EvaluatorLLMClient",
    "EvaluatorLLMConfig",
    "EvidenceAccessError",
    "EvidenceItem",
    "PrecheckSummary",
    "ReadOnlyEvidenceToolkit",
    "RequirementVerdict",
    "SecretLeakageError",
    "TokenUsage",
    "compute_prompt_sha256",
    "run_evaluation",
]
