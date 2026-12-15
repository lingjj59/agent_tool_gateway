"""Controlled single-call LLM client for the lightweight evaluator."""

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

from evaluator.schemas import TokenUsage
from src.config import LEGACY_WEAK_HOST_TOKEN

DEFAULT_API_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_MODEL = "deepseek-chat"
DEFAULT_TIMEOUT_SECONDS = 45.0
DEFAULT_MAX_TOKENS = 2000
DEFAULT_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "audit_v1.txt"

_PLACEHOLDER_RE = re.compile(r"\{(contract_json|precheck_json|evidence_bundle)\}")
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
    """Raised before network dispatch if forbidden canaries, token assignments, or key literals appear."""


def _env_first(primary: str, fallback: str, default: str = "") -> str:
    val = os.environ.get(primary, "").strip()
    if val:
        return val
    fb = os.environ.get(fallback, "").strip()
    if fb:
        return fb
    return default


@dataclass(frozen=True)
class EvaluatorLLMConfig:
    """Configuration for the controlled 1-call evaluator LLM endpoint."""

    api_base_url: str = DEFAULT_API_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    prompt_path: Path = DEFAULT_PROMPT_PATH

    @classmethod
    def from_env(cls, *, prompt_path: Path | None = None) -> EvaluatorLLMConfig:
        base_url = _env_first("EVAL_API_BASE_URL", "E1_API_BASE_URL", DEFAULT_API_BASE_URL)
        model = _env_first("EVAL_MODEL", "E1_MODEL", DEFAULT_MODEL)
        api_key = _env_first("EVAL_API_KEY", "E1_API_KEY", "")
        raw_timeout = _env_first(
            "EVAL_TIMEOUT_SECONDS", "E1_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)
        )
        try:
            timeout_seconds = float(raw_timeout)
        except ValueError:
            timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        if timeout_seconds <= 0:
            timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        return cls(
            api_base_url=base_url,
            model=model,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_tokens=DEFAULT_MAX_TOKENS,
            prompt_path=Path(prompt_path) if prompt_path is not None else DEFAULT_PROMPT_PATH,
        )


@dataclass(frozen=True)
class LLMJudgementResult:
    """Raw structured response and accounting from the single LLM call."""

    parsed_payload: dict[str, Any] | None
    llm_error: str | None
    token_usage: TokenUsage
    latency_ms: float
    model: str
    prompt_sha256: str


def compute_prompt_sha256(prompt_path: Path) -> str:
    """Return SHA-256 hex digest of the evaluator prompt file."""
    return hashlib.sha256(Path(prompt_path).read_bytes()).hexdigest()


def render_audit_prompt(
    prompt_template: str,
    *,
    contract: Mapping[str, Any],
    precheck: Mapping[str, Any],
    evidence_bundle: Mapping[str, Any],
) -> str:
    """Render audit prompt using single-pass regex substitution (no secondary expansion)."""
    replacements = {
        "{contract_json}": json.dumps(contract, ensure_ascii=False, indent=2),
        "{precheck_json}": json.dumps(precheck, ensure_ascii=False, indent=2),
        "{evidence_bundle}": json.dumps(evidence_bundle, ensure_ascii=False, indent=2),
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


def scan_payload_for_secrets(payload_text: str, *, api_key: str = "") -> None:
    """Abort before sending if unredacted canaries, secret assignments, or key literals appear.

    Benign prose mentioning header name `X-Host-Token` (or `X-Host-Token: [REDACTED]`) is permitted.
    """
    if _CANARY_RE.search(payload_text):
        raise SecretLeakageError("aborted outbound payload containing unredacted CANARY_* marker")
    if _has_host_token_secret_assignment(payload_text):
        raise SecretLeakageError("aborted outbound payload containing X-Host-Token secret assignment")
    if _SK_SECRET_PREFIX_RE.search(payload_text):
        raise SecretLeakageError("aborted outbound payload containing suspicious 'sk-' prefix")

    candidates = [
        api_key,
        *_BUILTIN_FORBIDDEN_TOKEN_LITERALS,
        os.environ.get("GATEWAY_HOST_TOKEN", "").strip(),
        os.environ.get("EVAL_API_KEY", "").strip(),
        os.environ.get("E1_API_KEY", "").strip(),
    ]
    for secret in candidates:
        if secret and secret in payload_text:
            raise SecretLeakageError("aborted outbound payload containing protected secret literal")


def _non_neg_int(val: Any) -> int:
    if isinstance(val, bool):
        return 0
    if isinstance(val, int) and val >= 0:
        return val
    return 0


class EvaluatorLLMClient:
    """Single-call OpenAI-compatible client with secret circuit breaker and fail-closed fallback."""

    def __init__(
        self,
        config: EvaluatorLLMConfig | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config or EvaluatorLLMConfig.from_env()
        self._transport = transport
        self.prompt_template = Path(self.config.prompt_path).read_text(encoding="utf-8")
        self.prompt_sha256 = compute_prompt_sha256(self.config.prompt_path)
        self.call_count: int = 0

    def build_request_body(
        self,
        *,
        contract: Mapping[str, Any],
        precheck: Mapping[str, Any],
        evidence_bundle: Mapping[str, Any],
    ) -> dict[str, Any]:
        user_content = render_audit_prompt(
            self.prompt_template,
            contract=contract,
            precheck=precheck,
            evidence_bundle=evidence_bundle,
        )
        return {
            "model": self.config.model,
            "temperature": 0,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "You are a strict read-only evidence reviewer. Output valid JSON only.",
                },
                {
                    "role": "user",
                    "content": user_content,
                },
            ],
        }

    def judge(
        self,
        *,
        contract: Mapping[str, Any],
        precheck: Mapping[str, Any],
        evidence_bundle: Mapping[str, Any],
    ) -> LLMJudgementResult:
        body = self.build_request_body(
            contract=contract,
            precheck=precheck,
            evidence_bundle=evidence_bundle,
        )
        serialized = json.dumps(body, ensure_ascii=False)
        scan_payload_for_secrets(serialized, api_key=self.config.api_key)

        if self._transport is None and not self.config.api_key:
            raise ValueError("EVAL_API_KEY (or E1_API_KEY) is required for live evaluator requests")

        endpoint = f"{self.config.api_base_url.rstrip('/')}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        self.call_count += 1
        start = time.perf_counter()
        try:
            with httpx.Client(
                timeout=self.config.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(endpoint, headers=headers, json=body)
        except httpx.TimeoutException:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_timeout",
                token_usage=TokenUsage(),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )
        except httpx.HTTPError as exc:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error=f"llm_http_transport_error:{type(exc).__name__}",
                token_usage=TokenUsage(),
                latency_ms=(time.perf_counter() - start) * 1000.0,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if response.status_code != 200:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error=f"llm_http_status_{response.status_code}",
                token_usage=TokenUsage(),
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        try:
            payload = response.json()
        except ValueError:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_invalid_response_json",
                token_usage=TokenUsage(),
                latency_ms=elapsed_ms,
                model=self.config.model,
                prompt_sha256=self.prompt_sha256,
            )

        if not isinstance(payload, dict):
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_response_not_object",
                token_usage=TokenUsage(),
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

        usage_dict = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        p_tok = _non_neg_int(usage_dict.get("prompt_tokens"))
        c_tok = _non_neg_int(usage_dict.get("completion_tokens"))
        t_tok = _non_neg_int(usage_dict.get("total_tokens"))
        if t_tok == 0 and (p_tok > 0 or c_tok > 0):
            t_tok = p_tok + c_tok
        token_usage = TokenUsage(
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            total_tokens=t_tok,
        )

        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_missing_choices",
                token_usage=token_usage,
                latency_ms=elapsed_ms,
                model=response_model,
                prompt_sha256=self.prompt_sha256,
            )

        first_choice = choices[0] if isinstance(choices[0], dict) else {}
        message = first_choice.get("message") if isinstance(first_choice.get("message"), dict) else {}
        raw_content = message.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_empty_message_content",
                token_usage=token_usage,
                latency_ms=elapsed_ms,
                model=response_model,
                prompt_sha256=self.prompt_sha256,
            )

        try:
            parsed_content = json.loads(raw_content)
        except ValueError:
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_invalid_content_json",
                token_usage=token_usage,
                latency_ms=elapsed_ms,
                model=response_model,
                prompt_sha256=self.prompt_sha256,
            )

        if not isinstance(parsed_content, dict):
            return LLMJudgementResult(
                parsed_payload=None,
                llm_error="llm_content_not_object",
                token_usage=token_usage,
                latency_ms=elapsed_ms,
                model=response_model,
                prompt_sha256=self.prompt_sha256,
            )

        return LLMJudgementResult(
            parsed_payload=parsed_content,
            llm_error=None,
            token_usage=token_usage,
            latency_ms=elapsed_ms,
            model=response_model,
            prompt_sha256=self.prompt_sha256,
        )
