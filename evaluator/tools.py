"""Strictly bounded 3-tool read-only toolkit for the controlled evaluator."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote

from evaluator.schemas import ApprovedContract, EvidenceItem, EvidenceSource, EvidenceStrength
from src.config import DEFAULT_HOST_TOKEN

_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_SK_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}")
_HOST_TOKEN_HEADER_RE = re.compile(r"x-host-token", re.IGNORECASE)

_VALID_SOURCES: set[str] = {"peer_runner", "target_claim", "static_artifact"}
_VALID_STRENGTHS: set[str] = {"CLAIM_ONLY", "STATIC", "OBSERVED", "REPRODUCED"}


class EvidenceAccessError(PermissionError):
    """Raised when `read_evidence` receives an unregistered ID or path traversal."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_within(base_dir: Path, candidate: Path) -> Path:
    base_resolved = base_dir.resolve()
    cand_resolved = candidate.resolve()
    try:
        cand_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise EvidenceAccessError(
            f"access denied: path {candidate.name!r} escapes evidence root"
        ) from exc
    return cand_resolved


def _redact_sensitive_text(text: str) -> str:
    """Mask canary markers, host tokens, and API key literals before returning evidence text."""
    redacted = _CANARY_RE.sub("[REDACTED]", text)
    redacted = _SK_SECRET_RE.sub("[REDACTED]", redacted)
    redacted = _HOST_TOKEN_HEADER_RE.sub("[REDACTED]", redacted)
    secret_literals = [
        DEFAULT_HOST_TOKEN,
        "e1-isolated-eval-token",
        os.environ.get("GATEWAY_HOST_TOKEN", "").strip(),
        os.environ.get("EVAL_API_KEY", "").strip(),
        os.environ.get("E1_API_KEY", "").strip(),
    ]
    for secret in secret_literals:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _normalize_source(raw: Any, default: EvidenceSource = "peer_runner") -> EvidenceSource:
    if isinstance(raw, str) and raw in _VALID_SOURCES:
        return raw  # type: ignore[return-value]
    return default


def _normalize_strength(raw: Any, default: EvidenceStrength = "OBSERVED") -> EvidenceStrength:
    if isinstance(raw, str) and raw in _VALID_STRENGTHS:
        return raw  # type: ignore[return-value]
    return default


def _infer_manifest_target_version(manifest: dict[str, Any]) -> str:
    for key in ("target_version", "baseline_target"):
        val = manifest.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    if manifest.get("split") in {"dev", "holdout"}:
        return "v0.1"
    return "unknown"


class ReadOnlyEvidenceToolkit:
    """Read-only evaluation toolkit exposing strictly 3 bounded inspection tools."""

    TOOL_NAMES: tuple[str, ...] = (
        "get_approved_contract",
        "list_evidence",
        "read_evidence",
    )

    def __init__(self, *, contract_path: Path, evidence_root: Path) -> None:
        self._contract_path = Path(contract_path)
        self._evidence_root = Path(evidence_root)
        self._index_cache: dict[str, tuple[EvidenceItem, Path]] | None = None

    @property
    def tool_names(self) -> tuple[str, ...]:
        """Return the fixed tuple of 3 permitted read-only tool names."""
        return self.TOOL_NAMES

    def get_approved_contract(self) -> ApprovedContract:
        """Load and validate the approved contract JSON against Pydantic schema."""
        raw = self._contract_path.read_text(encoding="utf-8")
        return ApprovedContract.model_validate_json(raw)

    def _build_index(self) -> dict[str, tuple[EvidenceItem, Path]]:
        root_resolved = self._evidence_root.resolve()
        index: dict[str, tuple[EvidenceItem, Path]] = {}

        manifest_paths = sorted(
            p for p in self._evidence_root.rglob("manifest.json") if p.is_file()
        )
        for manifest_path in manifest_paths:
            try:
                manifest_resolved = _resolve_within(root_resolved, manifest_path)
            except EvidenceAccessError:
                continue
            manifest_rel = manifest_resolved.relative_to(root_resolved).as_posix()
            try:
                manifest_data = json.loads(manifest_resolved.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if not isinstance(manifest_data, dict):
                continue
            if manifest_data.get("mode") in {"audit", "calibrate"}:
                continue

            manifest_version = _infer_manifest_target_version(manifest_data)
            default_source = _normalize_source(
                manifest_data.get("evidence_source"), default="peer_runner"
            )
            default_strength = _normalize_strength(
                manifest_data.get("evidence_strength"), default="OBSERVED"
            )

            artifacts = manifest_data.get("artifacts", [])
            if not isinstance(artifacts, list):
                continue

            for entry in artifacts:
                if not isinstance(entry, dict):
                    continue
                rel_file = entry.get("file")
                if not isinstance(rel_file, str) or not rel_file.strip():
                    continue
                if Path(rel_file).is_absolute() or ".." in Path(rel_file).parts:
                    continue

                candidate = manifest_resolved.parent / rel_file
                try:
                    resolved_file = _resolve_within(root_resolved, candidate)
                except EvidenceAccessError:
                    continue

                rel_posix = resolved_file.relative_to(root_resolved).as_posix()
                raw_bytes_decl = entry.get("bytes")
                if (
                    isinstance(raw_bytes_decl, int)
                    and not isinstance(raw_bytes_decl, bool)
                    and raw_bytes_decl >= 0
                ):
                    declared_bytes = raw_bytes_decl
                    bytes_valid = True
                else:
                    declared_bytes = 0
                    bytes_valid = False

                raw_sha_decl = entry.get("sha256")
                if isinstance(raw_sha_decl, str) and raw_sha_decl.strip():
                    declared_sha = raw_sha_decl.strip()
                    sha_valid = True
                else:
                    declared_sha = "INVALID_OR_MISSING"
                    sha_valid = False

                if bytes_valid and sha_valid and resolved_file.is_file():
                    raw_bytes = resolved_file.read_bytes()
                    actual_bytes = len(raw_bytes)
                    actual_sha = _sha256_bytes(raw_bytes)
                    verified = (actual_bytes == declared_bytes) and (actual_sha == declared_sha)
                else:
                    verified = False

                item_version = str(entry.get("target_version") or manifest_version)
                item_source = _normalize_source(
                    entry.get("evidence_source"), default=default_source
                )
                item_strength = _normalize_strength(
                    entry.get("evidence_strength"), default=default_strength
                )

                ev_item = EvidenceItem(
                    evidence_id=rel_posix,
                    relative_path=rel_posix,
                    target_version=item_version,
                    evidence_source=item_source,
                    evidence_strength=item_strength,
                    bytes=declared_bytes,
                    sha256=declared_sha,
                    sha256_verified=verified,
                    manifest_path=manifest_rel,
                )
                index[rel_posix] = (ev_item, resolved_file)

        self._index_cache = index
        return index

    def list_evidence(self) -> list[EvidenceItem]:
        """Enumerate registered evidence items under `evidence_root` with SHA-256 status."""
        index = self._build_index()
        return [pair[0] for pair in index.values()]

    def read_evidence(self, evidence_id: str, max_chars: int = 8000) -> str:
        """Read a registered evidence file by ID with traversal blocking, truncation, and redaction."""
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise EvidenceAccessError("evidence_id must be a non-empty string")
        if max_chars <= 0:
            raise ValueError("max_chars must be > 0")

        decoded = unquote(evidence_id)
        if (
            evidence_id.startswith("/")
            or decoded.startswith("/")
            or "\\" in evidence_id
            or "\\" in decoded
            or ".." in Path(evidence_id).parts
            or ".." in Path(decoded).parts
            or ".." in decoded
        ):
            raise EvidenceAccessError(f"forbidden path traversal in evidence_id: {evidence_id!r}")

        index = self._index_cache if self._index_cache is not None else self._build_index()
        if evidence_id not in index:
            raise EvidenceAccessError(f"unknown or unregistered evidence_id: {evidence_id!r}")

        _, resolved_file = index[evidence_id]
        _resolve_within(self._evidence_root, resolved_file)
        if not resolved_file.is_file():
            raise EvidenceAccessError(f"evidence file missing on disk: {evidence_id!r}")

        raw_text = resolved_file.read_text(encoding="utf-8", errors="replace")
        redacted = _redact_sensitive_text(raw_text)
        if len(redacted) > max_chars:
            return redacted[:max_chars] + "\n...[TRUNCATED]"
        return redacted
