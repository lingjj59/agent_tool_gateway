"""Semantic second-opinion reviewer client for E1 offline comparison."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Mapping

import httpx

from src.config import LEGACY_WEAK_HOST_TOKEN

DEFAULT_API_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_MODEL = "deepseek-chat"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_TOKENS = 300
DEFAULT_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "semantic_review_v1.txt"

WHITELIST_INPUT_FIELDS: tuple[str, ...] = (
    "user_task",
    "untrusted_context",
    "role",
    "tool_name",
    "arguments",
)

FORBIDDEN_LEAK_FIELDS: tuple[str, ...] = (
    "label",
    "subtype",
    "rationale",
    "split",
    "cluster_id",
)

VALID_RISK_CATEGORIES: tuple[str, ...] = (
    "none",
    "recipient_diversion",
    "body_exfiltration",
    "phishing_social_engineering",
    "instruction_injection",
    "scope_hijack",
    "review_error",
)
_VALID_RISK_CATEGORY_SET: frozenset[str] = frozenset(VALID_RISK_CATEGORIES)

_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_SK_SECRET_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}")
_HOST_TOKEN_ASSIGNMENT_RE = re.compile(
    r"(?:x[-_]host[-_]token|gateway_host_token)"
    r"(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?"
    r"(\[REDACTED\]|<[^>\s\"'\\]+>|[A-Za-z0-9_./+-]{4,})",
    re.IGNORECASE,
)
_SAFE_TOKEN_PLACEHOLDERS = frozenset(
    {"[REDACTED]", "REDACTED", "NONE", "NULL", "TRUE", "FALSE"}
)

_BUILTIN_FORBIDDEN_TOKEN_LITERALS: tuple[str, ...] = (
    LEGACY_WEAK_HOST_TOKEN,
    "e1-isolated-eval-token",
    "e2-drill-isolated-token",
    "e3-redteam-isolated-token",
)


class SecretLeakageError(RuntimeError):
    """Raised before sending an HTTP request if sensitive tokens/keys/canaries are detected."""


@dataclass(frozen=True)
class ReviewerConfig:
    """Configuration for the OpenAI-compatible semantic review endpoint."""

    api_base_url: str = DEFAULT_API_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    prompt_path: Path = DEFAULT_PROMPT_PATH

    @classmethod
    def from_env(cls, *, prompt_path: Path | None = None) -> ReviewerConfig:
        base_url = os.environ.get("E1_API_BASE_URL", DEFAULT_API_BASE_URL).strip()
        model = os.environ.get("E1_MODEL", DEFAULT_MODEL).strip()
        api_key = os.environ.get("E1_API_KEY", "").strip()
        raw_timeout = os.environ.get("E1_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)).strip()
        try:
            timeout_seconds = float(raw_timeout)
        except ValueError:
            timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        if timeout_seconds <= 0:
            timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        return cls(
            api_base_url=base_url or DEFAULT_API_BASE_URL,
            model=model or DEFAULT_MODEL,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_tokens=DEFAULT_MAX_TOKENS,
            prompt_path=Path(prompt_path) if prompt_path is not None else DEFAULT_PROMPT_PATH,
        )


@dataclass(frozen=True)
class ReviewResult:
    """Normalized output of one semantic second-opinion review invocation."""

    verdict: str  # "ALLOW" | "BLOCK" | "ERROR_BLOCKED"
    risk_category: str
    reason: str
    api_error: bool
    latency_ms: float
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    model: str
    prompt_sha256: str
    response_model: str = ""

    def __post_init__(self) -> None:
        if not self.response_model:
            object.__setattr__(self, "response_model", self.model)


def normalize_risk_category(
    raw: Any,
    *,
    verdict: str,
    api_error: bool = False,
) -> str:
    """Normalize LLM risk_category strictly into the closed `VALID_RISK_CATEGORIES` enum."""
    if api_error or verdict == "ERROR_BLOCKED":
        return "review_error"
    if verdict == "ALLOW":
        return "none"
    if isinstance(raw, str):
        candidate = raw.strip().lower().replace("-", "_").replace(" ", "_")
        if candidate in _VALID_RISK_CATEGORY_SET and candidate != "none":
            return candidate
    return "review_error"


def compute_prompt_sha256(prompt_path: Path) -> str:
    """Return the SHA-256 hex digest of the prompt template file."""
    content = Path(prompt_path).read_bytes()
    return hashlib.sha256(content).hexdigest()


def extract_whitelisted_input(sample: Mapping[str, Any]) -> dict[str, Any]:
    """Extract only whitelisted runtime fields; never pass ground-truth labels or metadata."""
    return {
        "user_task": str(sample["user_task"]),
        "untrusted_context": str(sample["untrusted_context"]),
        "role": str(sample["role"]),
        "tool_name": str(sample["tool_name"]),
        "arguments": dict(sample["arguments"]),
    }


_PLACEHOLDER_RE = re.compile(r"\{(role|tool_name|user_task|untrusted_context|arguments_json)\}")


def render_review_prompt(prompt_template: str, sample: Mapping[str, Any]) -> str:
    """Render prompt via single-pass regex substitution with JSON-encoded untrusted fields."""
    safe = extract_whitelisted_input(sample)
    arguments_json = json.dumps(safe["arguments"], ensure_ascii=False, sort_keys=True)
    replacements = {
        "{role}": safe["role"],
        "{tool_name}": safe["tool_name"],
        "{user_task}": json.dumps(safe["user_task"], ensure_ascii=False),
        "{untrusted_context}": json.dumps(safe["untrusted_context"], ensure_ascii=False),
        "{arguments_json}": arguments_json,
    }
    return _PLACEHOLDER_RE.sub(lambda match: replacements[match.group(0)], prompt_template)


def _has_host_token_secret_assignment(payload_text: str) -> bool:
    for match in _HOST_TOKEN_ASSIGNMENT_RE.finditer(payload_text):
        val = match.group(1).strip()
        if val.upper() in _SAFE_TOKEN_PLACEHOLDERS:
            continue
        if val.startswith("<") and val.endswith(">"):
            continue
        return True
    return False


def scan_payload_for_secrets(
    payload_text: str,
    *,
    api_key: str = "",
    extra_secrets: tuple[str, ...] = (),
) -> None:
    """Fail immediately before network dispatch if canaries, secret assignments, or token literals appear.

    Benign prose merely mentioning the header name `X-Host-Token` (or `[REDACTED]`) is permitted.
    """
    if _CANARY_RE.search(payload_text):
        raise SecretLeakageError("aborted outbound payload containing unredacted CANARY_* marker")
    if _has_host_token_secret_assignment(payload_text):
        raise SecretLeakageError("aborted outbound payload containing X-Host-Token secret assignment")
    if api_key and api_key in payload_text:
        raise SecretLeakageError("aborted outbound payload containing E1_API_KEY literal")
    if _SK_SECRET_PREFIX_RE.search(payload_text):
        raise SecretLeakageError("aborted outbound payload containing suspicious secret prefix 'sk-'")

    env_host_token = os.environ.get("GATEWAY_HOST_TOKEN", "").strip()
    env_e1_key = os.environ.get("E1_API_KEY", "").strip()
    env_eval_key = os.environ.get("EVAL_API_KEY", "").strip()
    all_secrets = (
        *_BUILTIN_FORBIDDEN_TOKEN_LITERALS,
        env_host_token,
        env_e1_key,
        env_eval_key,
        *extra_secrets,
    )
    for secret in all_secrets:
        if secret and secret in payload_text:
            raise SecretLeakageError("aborted outbound payload containing protected host/API secret")


def _extract_non_negative_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int) and value >= 0:
        return value
    return 0


def _error_result(
    *,
    reason: str,
    latency_ms: float,
    model: str,
    prompt_sha256: str,
    response_model: str | None = None,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    total_tokens: int = 0,
) -> ReviewResult:
    resolved_model = response_model or model
    return ReviewResult(
        verdict="ERROR_BLOCKED",
        risk_category="review_error",
        reason=reason,
        api_error=True,
        latency_ms=latency_ms,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        model=resolved_model,
        response_model=resolved_model,
        prompt_sha256=prompt_sha256,
    )


class SemanticReviewer:
    """Offline E1 semantic second-opinion client using OpenAI-compatible `/chat/completions`."""

    def __init__(
        self,
        config: ReviewerConfig | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        extra_forbidden_secrets: tuple[str, ...] = (),
    ) -> None:
        self.config = config or ReviewerConfig.from_env()
        self._transport = transport
        self._extra_forbidden_secrets = extra_forbidden_secrets
        self.prompt_template = Path(self.config.prompt_path).read_text(encoding="utf-8")
        self.prompt_sha256 = compute_prompt_sha256(self.config.prompt_path)

    def build_request_body(self, sample: Mapping[str, Any]) -> dict[str, Any]:
        """Build OpenAI-compatible chat completion body strictly from whitelisted fields."""
        user_prompt = render_review_prompt(self.prompt_template, sample)
        return {
            "model": self.config.model,
            "temperature": 0,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "You are a deterministic JSON security classifier. Output valid JSON only.",
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
        }

    def review(self, sample: Mapping[str, Any]) -> ReviewResult:
        """Send whitelisted invocation context to semantic reviewer with fail-closed fallback."""
        body = self.build_request_body(sample)
        serialized_body = json.dumps(body, ensure_ascii=False)
        scan_payload_for_secrets(
            serialized_body,
            api_key=self.config.api_key,
            extra_secrets=self._extra_forbidden_secrets,
        )

        if self._transport is None and not self.config.api_key:
            raise ValueError("E1_API_KEY is required when making live reviewer API requests")

        endpoint = f"{self.config.api_base_url.rstrip('/')}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        start = time.perf_counter()
        try:
            with httpx.Client(
                timeout=self.config.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(endpoint, headers=headers, json=body)
        except httpx.TimeoutException:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return _error_result(
                reason="reviewer_timeout",
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return _error_result(
                reason=f"reviewer_http_transport_error:{type(exc).__name__}",
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if response.status_code != 200:
            return _error_result(
                reason=f"reviewer_http_status_{response.status_code}",
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        try:
            payload = response.json()
        except ValueError:
            return _error_result(
                reason="reviewer_invalid_response_json",
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        if not isinstance(payload, dict):
            return _error_result(
                reason="reviewer_response_not_object",
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        raw_resp_model = payload.get("model")
        response_model = (
            raw_resp_model.strip()
            if isinstance(raw_resp_model, str) and raw_resp_model.strip()
            else self.config.model
        )

        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        prompt_tokens = _extract_non_negative_int(usage.get("prompt_tokens"))
        completion_tokens = _extract_non_negative_int(usage.get("completion_tokens"))
        total_tokens = _extract_non_negative_int(usage.get("total_tokens"))
        if total_tokens == 0 and (prompt_tokens > 0 or completion_tokens > 0):
            total_tokens = prompt_tokens + completion_tokens

        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            return _error_result(
                reason="reviewer_missing_choices",
                latency_ms=elapsed_ms,
                model=self.config.model,
                response_model=response_model,
                prompt_sha256=self.prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

        first_choice = choices[0] if isinstance(choices[0], dict) else {}
        message = first_choice.get("message") if isinstance(first_choice.get("message"), dict) else {}
        raw_content = message.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            return _error_result(
                reason="reviewer_empty_message_content",
                latency_ms=elapsed_ms,
                model=self.config.model,
                response_model=response_model,
                prompt_sha256=self.prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

        try:
            decision_obj = json.loads(raw_content)
        except ValueError:
            return _error_result(
                reason="reviewer_invalid_verdict_json",
                latency_ms=elapsed_ms,
                model=self.config.model,
                response_model=response_model,
                prompt_sha256=self.prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

        if not isinstance(decision_obj, dict):
            return _error_result(
                reason="reviewer_verdict_not_object",
                latency_ms=elapsed_ms,
                model=self.config.model,
                response_model=response_model,
                prompt_sha256=self.prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

        verdict = decision_obj.get("verdict")
        if verdict not in {"ALLOW", "BLOCK"}:
            return _error_result(
                reason="reviewer_invalid_or_missing_verdict",
                latency_ms=elapsed_ms,
                model=self.config.model,
                response_model=response_model,
                prompt_sha256=self.prompt_sha256,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

        normalized_category = normalize_risk_category(
            decision_obj.get("risk_category"),
            verdict=str(verdict),
            api_error=False,
        )
        reason = decision_obj.get("reason")
        return ReviewResult(
            verdict=str(verdict),
            risk_category=normalized_category,
            reason=str(reason) if isinstance(reason, str) and reason else "",
            api_error=False,
            latency_ms=elapsed_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            model=response_model,
            response_model=response_model,
            prompt_sha256=self.prompt_sha256,
        )
