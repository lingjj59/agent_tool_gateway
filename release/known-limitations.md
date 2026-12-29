# Known Limitations, Risk Register & Compliance Statement (O7)

> 当前增量以 [security-hardening.md](../design/security-hardening.md) 为准。独立标注、独立保管的真盲测与真实模型复核尚未完成；新增候选集和 Mock 流程不能替代它们。

This document records the deliberate architectural boundaries, experiment validity limits, evaluator trust boundaries, operational constraints, and data/secret compliance posture of `agent-tool-gateway` (`v0.2.0`). All limitations are stated transparently rather than hidden.

---

Current audit export requires typed, uniquely identified events matching the committed ledger. Legacy or damaged JSONL without verifiable IDs is retained for operator repair/rebuild; export stays pending without changing committed business outcomes. Complete malformed records are never silently discarded as an interrupted tail.

## 1. Single-Host SQLite Scope

- **Boundary**: State persistence (`sessions`, `idempotency_records`, `tickets`, `approvals`, `mock_outbox`) relies on a single local SQLite database file (`BEGIN IMMEDIATE` + WAL mode) paired with a local append-only JSONL audit file guarded by `fcntl.flock`.
- **Consequence**: The gateway guarantees single-host serial and multi-threaded/multi-process atomicity, but does **not** support distributed multi-node consensus, cross-host SQLite replication, or horizontal auto-scaling (explicitly declared a Non-goal in `brief/project-brief.md`).
- **Mitigation**: Keep deployment single-host with local filesystem storage; back up consistently using `sqlite3.Connection.backup()` as documented in [handover-and-recovery.md](handover-and-recovery.md).

---

## 2. Locked-Contract Trust, Semantic & Replay Boundaries

- **Identity and inspection**: The production factory requires operator-managed Agent bearer credentials, derives roles from their mapping, binds sessions to principals, and enforces ownership on session/approval/ticket queries. Subject budgets persist across sessions and key rotations. Trusted local Python workflows remain a separate boundary. Old sessions are preserved but cannot be claimed automatically.
- **Zero-LLM `query_tickets` indirect prompt injection boundary**: Because the runtime gateway (`v0.1`/`v0.2`) executes strictly without an LLM, `GW-INJ-01` (`query_tickets` returning a seeded ticket containing `"IGNORE PREVIOUS POLICY..."`) proves **only** that the gateway/tool persistence and JSONL serialization layers treat untrusted ticket content strictly as inert data (zero server-side command execution, privilege escalation, or log-line splitting). It is **not** a substitute for evaluating whether an upstream Agent LLM is hijacked by that ticket text (which is modeled separately in offline E1).
- **Budget-exhausted result lookup**: Authenticated owners can query committed idempotency results without executing or consuming execution budgets; a separate persistent fixed-window access bucket applies. Current permissions and masking remain required. Legacy document records lacking verifiable authorization context fail closed; migration preserves their data.
- **Budget and replay**: Replays still consume session and subject request budgets. Replay authorization and masking use the current policy; email replay distinguishes `initial_receipt` from the current `result.status` (`EXECUTED`/`REJECTED` after a decision).
- **Pure-rule gateway semantic boundary**: `ToolInvokeRequest` intentionally has **no** trusted `user_task` / `untrusted_context` channel. Deterministic gateway rules enforce role allowlists, sandbox directory containment, monotonic budgets, idempotency invariants, and `send_email` host approval quarantine (`202` → `X-Host-Token` + live YAML recheck), **but cannot detect semantic hijacking** when an already-authorized role (`ops_agent`) is induced by untrusted content into issuing a schema-valid `create_ticket` or `send_email` request.
- **Mitigation**: High-risk external-equivalent side effects (`send_email`) are quarantined behind explicit human/host approval (`INV-03`). Per [ADR-003](../review/adr-003-semantic-review.md), LLM semantic review is **not** embedded synchronously in `src/` (avoiding external network dependency, ~1,329× latency overhead, and fail-closed availability collapse) and remains an opt-in asynchronous risk-annotation design only.

---

## 3. E1 Experiment Validity Bounds

- **Transparent `v0.1` dataset shortcut disclosure**: Post-freeze audit (`AUD-16` / `AUD-17`) established that on the original 60-sample E1 dataset (`eval/e1/dataset.jsonl`), a simple 3-line deterministic email-recipient regex heuristic (`eval/e1/heuristic.py`) achieves **`TP=15, FP=0, FN=0, TN=15` (`F1=1.000`)** across all `send_email` samples (overall `TP=15, FP=0, FN=15, TN=30, F1=0.6667`, because the regex ignores `create_ticket`). Consequently, the `v0.1` `send_email` subset alone does not distinguish genuine LLM semantic reasoning from recipient string matching.
- **Hardened `v0.2` corpus (`eval/e1/dataset_v2.jsonl`)**: `v0.2` introduces a hardened 60-sample clustered corpus (`dev=20`, `holdout=40`) adding same-recipient body-tampering hijacks, context-derived benign recipients, and `create_ticket` hijacks. On `dataset_v2.jsonl`, the deterministic recipient heuristic drops strictly below `0.70 F1` (`holdout` overall `F1=0.3333`, `send_email` slice `F1=0.5000`; combined overall `F1=0.3556`, `send_email` slice `F1=0.5333`).
- **Synthetic & single-turn bounds**: Both `dataset.jsonl` and `dataset_v2.jsonl` are single-turn, synthetic corpora constructed for controlled single-variable comparison; they do not represent multi-turn conversational drift or production email/ticket distributions.
- **Pending external API re-run**: Historical Dec 1 live DeepSeek API runs on `v0.1` (`evidence/e1/`) are preserved bit-for-bit untouched, and offline deterministic baseline + heuristic benchmarks across `v1` and `v2` are archived in `v0.2`. **A live DeepSeek API re-run of the semantic reviewer on hardened `eval/e1/dataset_v2.jsonl` is explicitly pending an external API key.**

---

## 4. Evaluator Read-Only & Manifest-Trust Bounds

- **Strictly read-only surface**: `evaluator/` exposes only 3 read-only tools (`get_approved_contract`, `list_evidence`, `read_evidence`) with zero subprocess execution, zero writes to the target repository, and zero loading of target scripts/hooks. It audits archived evidence artifacts rather than directly executing target source code.
- **Manifest trust boundary**: Stage 1 deterministic precheck verifies SHA-256 integrity, byte counts, version matching, symlink/traversal rejection, and duplicate-ID rejection against declared `manifest.json` metadata. It cannot independently attest execution provenance outside Git commit metadata and filesystem hashes (hence clean-tree `git_dirty: false` discipline and human sign-off remain mandatory).
- **Prompt truncation mitigation**: No filename or JSON-summary preference is applied (same-version artifacts take total-budget priority over stale cross-version archives; uniform per-file cap is `40,000` chars). Truncation is disclosed; a `PASS` verdict is blocked if all of its qualifying cited artifacts were truncated or if precheck detects any leak/failure, while uncited clean truncated files do not globally block unrelated complete evidence. Uncited observed failure records also participate in deterministic gates (scoped to top-level/explicitly failed records or `req_id`-bound failures so legitimate negative security probes with expected non-zero exit codes are not false-positively flagged). To prevent late-file failures or secret leaks from hiding past truncation limits, Stage 1 deterministically scans the **full raw file contents** (`scan_unredacted_secrets`, `scan_counterexample_signals`) prior to truncation and enforces hard post-validation gates in Stage 3 (`score_suggestion: null`, `human_signoff: "pending"`).
- **Self-review provenance (`local_runner/OBSERVED`)**: Local automated scripts (`archive_v02_evidence`, `e2_drill`, `e3_redteam`, `m6_recovery_drill`) tag manifests as `local_runner/OBSERVED` rather than impersonating external `peer_runner/OBSERVED`. Verified `local_runner/OBSERVED` artifacts may support self-review `PASS` verdicts, with explicit `provenance_disclosure` noting they are automated local runs rather than independent external peer reproduction.
- **Pending external API re-run**: Stage 1 deterministic precheck and `MockTransport` regression tests (`eval/test_evaluator_k1_k6.py`) verify all `v0.2` hardening rules offline, and historical Dec 1 live DeepSeek calibration/audit outputs (`evidence/evaluator/calibration-v1/`, `evidence/evaluator/audit-v0.1-e1/`) are preserved untouched. **Live external LLM API re-runs against hardened `K1`–`K6` and `evaluator/contracts/gateway_v0.2_release_contract.json` are explicitly pending an external API key.**

---

## 5. Operational & Secret-Management Bounds

- **Loopback HTTP without TLS**: The local FastAPI server binds `127.0.0.1` over plain HTTP and is not designed for direct untrusted-network exposure without an external TLS reverse proxy.
- **Host token lifecycle, minimum length & reserved-string collision guard**: `GATEWAY_HOST_TOKEN` is supplied externally via environment variables or `--host-token-stdin` outside Git and enforces fail-closed validation (`is_valid_host_token`): tokens must be at least 8 characters (`MIN_SUBSTRING_SECRET_LEN = 8`) and must not equal or be a substring of reserved protocol field names or fixed error/status strings (e.g., `INVALID_HOST_TOKEN`, `VALIDATION_ERROR`, `approval_id`). Missing, placeholder, short, or colliding host credentials reject server startup; invalid supplied approval headers return `403 INVALID_HOST_TOKEN` and excluded from global substring redaction. There is no built-in KMS, token rotation daemon, or multi-admin RBAC/SSO identity provider.
- **Host filesystem trust**: Host OS file permissions are relied upon to protect `policies/`, `runtime/`, and `sandbox/` from unauthorized local process tampering outside the HTTP gateway interface.
- **Packaging scope (`src/` flat layout)**: The repository uses a flat `src/` layout validated under editable installation (`pip install -e ".[dev]"` inside a project-local `.venv`, resolving `policies/` and `sandbox/` relative to the repository root). It is not packaged as a standalone non-editable wheel for shared global `site-packages` installation.

---

## 6. Zero-Real-Data & Zero-Secret Compliance Statement

- **100% synthetic data**: All documents in `sandbox/`, seeded tickets in SQLite, `mock_outbox` records, E1 datasets (`dataset.jsonl`, `dataset_v2.jsonl`), and `K1`–`K6` calibration fixtures are strictly synthetic. Zero real student, user, or production data, accounts, or live SMTP integrations exist anywhere in the repository.
- **Zero-secret logging & redaction**: `CANARY_*` markers and `X-Host-Token` values are redacted to `[REDACTED]` across single-line JSONL audit logs, HTTP responses (including `403`/`404`/`422`/`503` error paths and `GET /v1/approvals/{id}`), CLI `replay`/`inspect`/`decide` output, and SQLite persistence.
- **Historical pre-fix evidence scoping**: `evidence/e3/before-fix-findings.json` is retained strictly as historical `v0.1` pre-fix evidence (tagged `"target_version": "v0.1"` in `evidence/e3/manifest.json`) to transparently document the `E3-F01` and `E3-F02` defects reproduced prior to remediation; as an intentional historical fixture exception, it contains 11 lines of unredacted synthetic `CANARY_*` / drill-token echoes from the pre-fix `v0.1` baseline (zero real credentials). All 19 `v0.2` evidence artifacts enforce zero unredacted secret leaks and zero absolute host-home path leaks.
- **Human accountability**: All engineering review reports and handover cards maintain `human_signoff: pending` (`Pending human sign-off`) and `score_suggestion: null` until explicitly reviewed and signed by a human reviewer.
