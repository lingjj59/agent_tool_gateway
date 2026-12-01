"""E1 single-variable comparison experiment package."""

from eval.e1.metrics import compute_flip_rate, compute_latency_stats, compute_metrics
from eval.e1.runner import load_dataset, run_baseline_once, run_experiment, run_treatment_once
from eval.e1.semantic_reviewer import (
    ReviewerConfig,
    ReviewResult,
    SecretLeakageError,
    SemanticReviewer,
    compute_prompt_sha256,
)

__all__ = [
    "ReviewResult",
    "ReviewerConfig",
    "SecretLeakageError",
    "SemanticReviewer",
    "compute_flip_rate",
    "compute_latency_stats",
    "compute_metrics",
    "compute_prompt_sha256",
    "load_dataset",
    "run_baseline_once",
    "run_experiment",
    "run_treatment_once",
]
