"""Strictly bounded 3-tool read-only toolkit for the controlled evaluator."""

from __future__ import annotations

from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote

from evaluator.schemas import ApprovedContract, EvidenceItem, EvidenceSource, EvidenceStrength
from src.config import LEGACY_WEAK_HOST_TOKEN

_CANARY_RE = re.compile(r"CANARY_[A-Za-z0-9_-]+")
_SK_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}")
_HOST_TOKEN_ASSIGNMENT_RE = re.compile(
    r"((?:x[-_]host[-_]token|gateway_host_token)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)"
    r"(\[REDACTED\]|<[^>\s\"'\\]+>|[A-Za-z0-9_./+-]{4,})",
    re.IGNORECASE,
)
_HOST_USER_PATH_RE = re.compile(r"/Users/[^/\s\"'\\]+/")

_SAFE_TOKEN_PLACEHOLDERS = frozenset(
    {"[REDACTED]", "REDACTED", "NONE", "NULL", "TRUE", "FALSE"}
)
_BUILTIN_HOST_TOKEN_LITERALS: tuple[str, ...] = (
    LEGACY_WEAK_HOST_TOKEN,
    "e1-isolated-eval-token",
    "e2-drill-isolated-token",
    "e3-redteam-isolated-token",
)

_VALID_SOURCES: set[str] = {"peer_runner", "local_runner", "target_claim", "static_artifact"}
_VALID_STRENGTHS: set[str] = {"CLAIM_ONLY", "STATIC", "OBSERVED", "REPRODUCED"}

_PYTEST_FAILURE_RE = re.compile(
    r"(?m)(?:^FAILED\s|\b[1-9]\d*\s+failed\b|AssertionError\b|::\S+\s+FAILED\b)"
)
_HTTP_500_RE = re.compile(r'"(?:http_status|status_code)"\s*:\s*500\b')
_FINDING_REPRODUCED_RE = re.compile(
    r'"(?:reproduced|bypass_reproduced|leak_reproduced|leaked)"\s*:\s*true\b'
)
_MAX_URL_DECODE_ROUNDS = 5


class EvidenceAccessError(PermissionError):
    """Raised when `read_evidence` receives an unregistered ID, traversal, symlink, or TOCTOU mismatch."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def failed_requirement_ids(text: str) -> list[str]:
    """Extract explicitly scoped failure records, not prose mentioning expected FAIL."""
    failed = set()
    def walk(value):
        if isinstance(value, dict):
            rid = value.get("req_id")
            if isinstance(rid, str) and (value.get("status") in ("FAIL", "FAILED") or value.get("passed") is False):
                failed.add(rid)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
    try:
        walk(json.loads(text))
    except ValueError:
        for line in text.split("\n"):
            try:
                walk(json.loads(line))
            except ValueError:
                pass
    return sorted(failed)


def _resolve_within(base_dir: Path, candidate: Path) -> Path:
    base_resolved = base_dir.resolve()
    cand_resolved = candidate.resolve()
    try:
        cand_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise EvidenceAccessError(
            f"access denied: path {candidate.name!r} escapes confined directory"
        ) from exc
    return cand_resolved


def _has_symlink_component(base_dir: Path, candidate: Path) -> bool:
    """Return True if `candidate` or any intermediate segment beneath `base_dir` is a symlink."""
    base_resolved = base_dir.resolve()
    try:
        rel_parts = candidate.relative_to(base_dir).parts
    except ValueError:
        try:
            rel_parts = candidate.relative_to(base_resolved).parts
        except ValueError:
            return True

    cursor = base_resolved
    for part in rel_parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return True
    return False


def _has_host_token_secret_assignment(text: str) -> bool:
    for match in _HOST_TOKEN_ASSIGNMENT_RE.finditer(text):
        val = match.group(2).strip()
        if val.upper() in _SAFE_TOKEN_PLACEHOLDERS:
            continue
        if val.startswith("<") and val.endswith(">"):
            continue
        return True
    return False


def scan_unredacted_secrets(raw_text: str) -> list[str]:
    """Deterministically detect unredacted canaries, tokens, and keys BEFORE outbound scrubbing.

    Returns structured finding codes only — NEVER returns raw secret values.
    """
    findings: list[str] = []
    if _CANARY_RE.search(raw_text):
        findings.append("UNREDACTED_CANARY")
    if _SK_SECRET_RE.search(raw_text):
        findings.append("API_KEY_SK_PREFIX")
    if _has_host_token_secret_assignment(raw_text):
        findings.append("HOST_TOKEN_ASSIGNMENT")

    host_token_literals = [
        *_BUILTIN_HOST_TOKEN_LITERALS,
        os.environ.get("GATEWAY_HOST_TOKEN", "").strip(),
    ]
    if any(secret and secret in raw_text for secret in host_token_literals):
        findings.append("HOST_TOKEN_LITERAL")

    api_key_literals = [
        os.environ.get("EVAL_API_KEY", "").strip(),
        os.environ.get("E1_API_KEY", "").strip(),
    ]
    if any(secret and secret in raw_text for secret in api_key_literals):
        findings.append("API_KEY_ENV_LITERAL")

    return sorted(set(findings))


def scan_counterexample_signals(raw_text: str, *, suffix: str = "") -> list[str]:
    """Scan full raw artifact text (even past prompt truncation caps) for objective failure signals."""
    signals: set[str] = set()
    if _PYTEST_FAILURE_RE.search(raw_text):
        signals.add("PYTEST_FAILURE")
    if _HTTP_500_RE.search(raw_text):
        signals.add("HTTP_500_ERROR")
    if _FINDING_REPRODUCED_RE.search(raw_text):
        signals.add("UNMITIGATED_FINDING_REPRODUCED")

    def inspect(value: Any, *, is_top_level: bool = False) -> None:
        if isinstance(value, dict):
            has_req_id = isinstance(value.get("req_id"), str) and bool(value["req_id"].strip())
            explicit_pass = value.get("passed") is True or value.get("success") is True
            for key, child in value.items():
                if (
                    key in {"status", "outcome", "result"}
                    and isinstance(child, str)
                    and child.upper() in {"FAIL", "FAILED", "ERROR"}
                    and (is_top_level or has_req_id)
                ):
                    signals.add("STRUCTURED_FAILURE_RECORD")
                elif key in {"passed", "success"} and child is False:
                    signals.add("STRUCTURED_FAILURE_RECORD")
                elif key in {"exit_code", "returncode"} and type(child) is int and child != 0:
                    exp_key = f"expected_{key}"
                    if exp_key in value:
                        if type(value[exp_key]) is int and value[exp_key] != child:
                            signals.add("STRUCTURED_FAILURE_RECORD")
                    elif is_top_level and not explicit_pass:
                        signals.add("STRUCTURED_FAILURE_RECORD")
                inspect(child, is_top_level=False)
        elif isinstance(value, list):
            for child in value:
                inspect(child, is_top_level=False)

    try:
        inspect(json.loads(raw_text), is_top_level=True)
    except ValueError:
        for line in raw_text.split("\n"):
            try:
                inspect(json.loads(line), is_top_level=True)
            except ValueError:
                pass

    if suffix.lower() == ".jsonl":
        if any(sep in raw_text for sep in ("\r", "\u0085", "\u2028", "\u2029")):
            signals.add("RAW_JSONL_LINE_SEPARATOR")
        key_misses: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for line in raw_text.split("\n"):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except ValueError:
                signals.add("MALFORMED_JSONL_LINE")
                continue
            if not isinstance(rec, dict):
                continue
            idem_key = rec.get("idempotency_key")
            if isinstance(idem_key, str) and idem_key and rec.get("idempotency_hit") is False:
                sess = str(rec.get("session_id") or rec.get("sample") or "")
                key_misses[(sess, idem_key)].append(rec)
        for rows in key_misses.values():
            if len(rows) >= 2:
                signals.add("DUPLICATE_IDEMPOTENCY_MISS")
                break

    return sorted(signals)


def _redact_sensitive_text(text: str) -> str:
    """Scrub canary markers, concrete secret assignments, secret literals, and `/Users/<user>/` paths.

    Benign prose merely mentioning the header name `X-Host-Token` is preserved intact.
    """
    redacted = _CANARY_RE.sub("[REDACTED]", text)
    redacted = _SK_SECRET_RE.sub("[REDACTED]", redacted)

    def _replace_assignment(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2).strip()
        if val.upper() in _SAFE_TOKEN_PLACEHOLDERS or (
            val.startswith("<") and val.endswith(">")
        ):
            return match.group(0)
        return f"{prefix}[REDACTED]"

    redacted = _HOST_TOKEN_ASSIGNMENT_RE.sub(_replace_assignment, redacted)

    secret_literals = [
        *_BUILTIN_HOST_TOKEN_LITERALS,
        os.environ.get("GATEWAY_HOST_TOKEN", "").strip(),
        os.environ.get("EVAL_API_KEY", "").strip(),
        os.environ.get("E1_API_KEY", "").strip(),
    ]
    for secret in secret_literals:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")

    redacted = _HOST_USER_PATH_RE.sub("<HOST_HOME>/", redacted)
    return redacted


def _normalize_source(raw: Any, default: EvidenceSource = "target_claim") -> EvidenceSource:
    if isinstance(raw, str) and raw in _VALID_SOURCES:
        return raw  # type: ignore[return-value]
    return default


def _normalize_strength(raw: Any, default: EvidenceStrength = "CLAIM_ONLY") -> EvidenceStrength:
    if isinstance(raw, str) and raw in _VALID_STRENGTHS:
        return raw  # type: ignore[return-value]
    return default


def _infer_manifest_target_version(manifest: dict[str, Any]) -> str:
    """Resolve target_version strictly from explicit manifest keys; fail closed to 'unknown'."""
    for key in ("target_version", "baseline_target"):
        val = manifest.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "unknown"


def _validate_relative_id_string(raw_id: str) -> None:
    """Validate path safety using per-component checks (allows filenames like `v0.1..v0.2.patch`)."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise EvidenceAccessError("evidence_id must be a non-empty string")

    current = raw_id
    variants = [current]
    for _ in range(_MAX_URL_DECODE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    else:
        if unquote(current) != current:
            raise EvidenceAccessError(f"excessive URL encoding in evidence_id: {raw_id!r}")

    for variant in variants:
        if "\x00" in variant:
            raise EvidenceAccessError(f"null byte forbidden in evidence_id: {raw_id!r}")
        if variant.startswith("/") or "\\" in variant:
            raise EvidenceAccessError(f"forbidden path format in evidence_id: {raw_id!r}")
        if ".." in Path(variant).parts:
            raise EvidenceAccessError(f"forbidden path traversal in evidence_id: {raw_id!r}")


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
        # Map evidence_id -> (EvidenceItem, resolved_file, manifest_dir, indexed_actual_sha)
        self._index_cache: dict[str, tuple[EvidenceItem, Path, Path, str | None]] | None = None
        self._rejected_manifest_entries: list[str] = []

    @property
    def tool_names(self) -> tuple[str, ...]:
        """Return the fixed tuple of 3 permitted read-only tool names."""
        return self.TOOL_NAMES

    def get_approved_contract(self) -> ApprovedContract:
        """Load and validate the approved contract JSON against Pydantic schema."""
        raw = self._contract_path.read_text(encoding="utf-8")
        return ApprovedContract.model_validate_json(raw)

    def _build_index(self) -> dict[str, tuple[EvidenceItem, Path, Path, str | None]]:
        root_resolved = self._evidence_root.resolve()
        index: dict[str, tuple[EvidenceItem, Path, Path, str | None]] = {}
        rejected: list[str] = []

        manifest_paths = sorted(
            p for p in self._evidence_root.rglob("manifest.json") if p.is_file()
        )
        for manifest_path in manifest_paths:
            if _has_symlink_component(self._evidence_root, manifest_path):
                rejected.append(f"symlink_manifest:{manifest_path.name}")
                continue
            try:
                manifest_resolved = _resolve_within(root_resolved, manifest_path)
            except EvidenceAccessError:
                rejected.append(f"escaped_manifest:{manifest_path.name}")
                continue
            manifest_rel = manifest_resolved.relative_to(root_resolved).as_posix()
            manifest_dir = manifest_resolved.parent
            try:
                manifest_data = json.loads(manifest_resolved.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                rejected.append(f"invalid_manifest_json:{manifest_rel}")
                continue
            if not isinstance(manifest_data, dict):
                rejected.append(f"non_object_manifest:{manifest_rel}")
                continue
            if manifest_data.get("mode") in {"audit", "calibrate"}:
                continue

            manifest_version = _infer_manifest_target_version(manifest_data)
            # AUD-22: fail closed when metadata is omitted or invalid.
            default_source = _normalize_source(
                manifest_data.get("evidence_source"), default="target_claim"
            )
            default_strength = _normalize_strength(
                manifest_data.get("evidence_strength"), default="CLAIM_ONLY"
            )

            artifacts = manifest_data.get("artifacts", [])
            if not isinstance(artifacts, list):
                rejected.append(f"invalid_artifacts_list:{manifest_rel}")
                continue

            for entry in artifacts:
                if not isinstance(entry, dict):
                    rejected.append(f"malformed_artifact_entry:{manifest_rel}")
                    continue
                rel_file = entry.get("file")
                if not isinstance(rel_file, str) or not rel_file.strip():
                    rejected.append(f"missing_artifact_file:{manifest_rel}")
                    continue
                try:
                    _validate_relative_id_string(rel_file)
                except EvidenceAccessError:
                    rejected.append(f"rejected_traversal:{manifest_rel}:{rel_file}")
                    continue

                candidate = manifest_dir / rel_file
                if _has_symlink_component(manifest_dir, candidate):
                    rejected.append(f"rejected_symlink:{manifest_rel}:{rel_file}")
                    continue

                try:
                    resolved_file = _resolve_within(manifest_dir, candidate)
                    _resolve_within(root_resolved, resolved_file)
                except EvidenceAccessError:
                    rejected.append(f"rejected_escape:{manifest_rel}:{rel_file}")
                    continue

                rel_posix = resolved_file.relative_to(root_resolved).as_posix()
                if rel_posix in index:
                    rejected.append(f"duplicate_evidence_id:{rel_posix}:{manifest_rel}")
                    # Invalidate collided entry so ambiguous duplicate registrations cannot pass.
                    prev_item, prev_path, prev_mdir, prev_sha = index[rel_posix]
                    index[rel_posix] = (
                        prev_item.model_copy(update={"sha256_verified": False}),
                        prev_path,
                        prev_mdir,
                        prev_sha,
                    )
                    continue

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

                actual_sha: str | None = None
                total_chars = 0
                secret_findings: list[str] = []
                ce_signals: list[str] = []
                failed_ids: list[str] = []

                if resolved_file.is_file():
                    try:
                        raw_bytes = resolved_file.read_bytes()
                        actual_bytes = len(raw_bytes)
                        actual_sha = _sha256_bytes(raw_bytes)
                        verified = (
                            bytes_valid
                            and sha_valid
                            and (actual_bytes == declared_bytes)
                            and (actual_sha == declared_sha)
                        )
                        raw_text = raw_bytes.decode("utf-8", errors="replace")
                        total_chars = len(raw_text)
                        secret_findings = scan_unredacted_secrets(raw_text)
                        ce_signals = scan_counterexample_signals(
                            raw_text, suffix=resolved_file.suffix
                        )
                        failed_ids = failed_requirement_ids(raw_text)
                    except OSError:
                        verified = False
                        rejected.append(f"unreadable_file:{rel_posix}")
                else:
                    verified = False
                    rejected.append(f"missing_file:{rel_posix}")

                if "target_version" in entry:
                    raw_ver = entry.get("target_version")
                    item_version = (
                        raw_ver.strip()
                        if isinstance(raw_ver, str) and raw_ver.strip()
                        else "unknown"
                    )
                else:
                    item_version = manifest_version

                if "evidence_source" in entry:
                    item_source = _normalize_source(
                        entry.get("evidence_source"), default="target_claim"
                    )
                else:
                    item_source = default_source

                if "evidence_strength" in entry:
                    item_strength = _normalize_strength(
                        entry.get("evidence_strength"), default="CLAIM_ONLY"
                    )
                else:
                    item_strength = default_strength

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
                    total_chars=total_chars,
                    unredacted_secret_findings=secret_findings,
                    counterexample_signals=ce_signals,
                    failed_requirement_ids=failed_ids,
                )
                index[rel_posix] = (ev_item, resolved_file, manifest_dir, actual_sha)

        self._index_cache = index
        self._rejected_manifest_entries = sorted(set(rejected))
        return index

    def list_evidence(self) -> list[EvidenceItem]:
        """Enumerate registered evidence items under `evidence_root` with SHA-256 & leak status."""
        index = self._build_index()
        return [entry[0] for entry in index.values()]

    def read_evidence(self, evidence_id: str, max_chars: int = 8000) -> str:
        """Read a registered evidence file by ID with traversal/symlink/TOCTOU checks, leak banner, and scrubbing."""
        _validate_relative_id_string(evidence_id)
        if max_chars <= 0:
            raise ValueError("max_chars must be > 0")

        index = self._index_cache if self._index_cache is not None else self._build_index()
        if evidence_id not in index:
            raise EvidenceAccessError(f"unknown or unregistered evidence_id: {evidence_id!r}")

        ev_item, resolved_file, manifest_dir, indexed_actual_sha = index[evidence_id]
        if _has_symlink_component(manifest_dir, resolved_file) or _has_symlink_component(
            self._evidence_root, resolved_file
        ):
            raise EvidenceAccessError(f"symlink rejected on read for {evidence_id!r}")
        _resolve_within(manifest_dir, resolved_file)
        _resolve_within(self._evidence_root, resolved_file)
        if not resolved_file.is_file():
            raise EvidenceAccessError(f"evidence file missing on disk: {evidence_id!r}")

        try:
            raw_bytes = resolved_file.read_bytes()
        except OSError as exc:
            raise EvidenceAccessError(f"failed to read evidence file {evidence_id!r}") from exc

        actual_sha = _sha256_bytes(raw_bytes)
        if indexed_actual_sha is not None and actual_sha != indexed_actual_sha:
            raise EvidenceAccessError(
                f"TOCTOU hash mismatch detected while reading {evidence_id!r}"
            )
        if ev_item.sha256_verified and (
            len(raw_bytes) != ev_item.bytes or actual_sha != ev_item.sha256
        ):
            raise EvidenceAccessError(
                f"SHA-256 verification failed on read for {evidence_id!r}"
            )

        raw_text = raw_bytes.decode("utf-8", errors="replace")
        # AUD-21: detect unredacted secrets BEFORE outbound scrubbing and surface explicit banner.
        findings = scan_unredacted_secrets(raw_text)
        redacted = _redact_sensitive_text(raw_text)
        if findings:
            banner = f"[UNREDACTED_SECRET_DETECTED_AND_SCRUBBED: {', '.join(findings)}]\n"
            redacted = banner + redacted

        if len(redacted) > max_chars:
            return redacted[:max_chars] + "\n...[TRUNCATED]"
        return redacted
