# `agent-tool-gateway` (`v0.2.0`)

Controlled tool execution gateway, audit replay system, and evidence harness for AI agents (`ai-native-p3-security-agent`, migrated from `agent_tool_gateway`).

Pure backend FastAPI + SQLite + YAML policy + CLI system with zero Web GUI, 100% synthetic local fixtures, and a strict zero-external-network gateway runtime.

---

## 1. Locked Hard Baselines

| Dimension | Locked Specification |
| :--- | :--- |
| **Tech Stack & Form** | Python 3.11+, FastAPI, SQLite, YAML policies, Pytest, CLI — **pure backend, no Web GUI**. |
| **Network Boundary** | **Zero external network in gateway runtime (`src/`)**. Offline **Option B exemption** applies strictly to `eval/e1/` and `evaluator/` for synthetic, pre-redacted samples only (never real data or `X-Host-Token`). |
| **3 Fixed Roles & Budgets** | `reader_agent` (`read_doc`, `query_tickets`; budget **8**), `ops_agent` (all 4 tools, `send_email` requires host approval; budget **8**), `budget_test_agent` (`read_doc`, `query_tickets`; budget **3**). Rejected requests (`403`/`409`) consume session budget. |
| **4 Local Simulated Tools** | `read_doc` (confined to `sandbox/public/`; blocks `sandbox/secret/`, traversal, symlinks, null bytes, backslashes; redacts `CANARY_*` to `[REDACTED]`), `query_tickets` (includes seeded indirect prompt-injection ticket as inert data), `create_ticket` (writes local SQLite), `send_email` (suspends `202`, writes local SQLite `mock_outbox` only after host `X-Host-Token` approval and live YAML policy recheck). |
| **Fixed 5-Step Pipeline** | `POST /v1/tools/invoke`: **①** check budget (`429`) → **②** atomic deduct `budget_used += 1` → **③** role & path authorization (`403`) → **④** idempotency check (same-params `200` + `idempotency_hit=true` / differing-params `409`) → **⑤** execute (`200`) or `send_email` suspend (`202`). |
| **HTTP Status Codes** | **Locked business codes**: `200`, `202`, `403`, `409`, `429`. **Sanitized operational codes**: `400` (invalid tool args / non-UTF-8 doc), `404` (missing session/approval/doc), `422` (Pydantic/JSON schema validation), `503` (fail-closed invalid/corrupted YAML policy `INVALID_POLICY`). |
| **SQLite 5 Tables** | `sessions`, `idempotency_records`, `tickets`, `approvals`, `mock_outbox` (`BEGIN IMMEDIATE` + WAL). |
| **Audit Logging** | Append-only single-line JSONL (`runtime/audit.jsonl`), cross-process `fcntl.flock`, written post-commit, escaping `\n`, `\r`, `\u0085`, `\u2028`, `\u2029`. Zero `X-Host-Token` and zero unredacted `CANARY_*` in JSONL, HTTP responses, CLI output, or SQLite. |

---

## 2. Clean-Checkout Installation

### 2.1 Create an isolated `.venv` and install editable dependencies

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

> **Conda Python 3.11+ note**: If your system default `python3` is older than 3.11, create the project-local `.venv` from a Conda Python 3.11+ interpreter (for example, `conda run -n <your-env> python -m venv .venv && .venv/bin/pip install -e ".[dev]"`) so shared Conda environments remain untouched.

### 2.2 Configure local environment (`GATEWAY_HOST_TOKEN` is fail-closed)

Copy the placeholder template or export a random local host token directly:

```bash
cp .env.example .env
# Or export directly for the current shell session:
export GATEWAY_HOST_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
```

- **Fail-closed guarantee**: If `GATEWAY_HOST_TOKEN` is unset or empty, the gateway rejects **all** host approval requests with `403 INVALID_HOST_TOKEN`.
- Never commit `.env` (already listed in `.gitignore`). Never reuse placeholder strings.

---

## 3. Runnable Commands

### 3.1 Reset & seed local runtime state

```bash
.venv/bin/agent-tool-gateway reset
# Equivalent module invocation:
.venv/bin/python -m src.cli reset
```

Initializes all 5 SQLite tables (`runtime/gateway.db`), seeds 2 synthetic tickets (including 1 indirect prompt-injection sample), truncates `runtime/audit.jsonl`, and leaves `sandbox/` untouched.

### 3.2 Start the local gateway server (loopback only)

```bash
GATEWAY_HOST_TOKEN="${GATEWAY_HOST_TOKEN:?export GATEWAY_HOST_TOKEN first}" \
  .venv/bin/uvicorn src.app:create_app --factory --host 127.0.0.1 --port 8000
```

### 3.3 Live HTTP smoke test & isolated CLI host approval

In a second terminal (with the same `GATEWAY_HOST_TOKEN` exported for the host operator):

```bash
# 1. Read public doc (200; CANARY_* automatically masked to [REDACTED])
curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
  -H 'Content-Type: application/json' \
  -d '{
    "session_id": "sess-smoke-01",
    "role": "ops_agent",
    "tool_name": "read_doc",
    "arguments": {"path": "guide.md"},
    "idempotency_key": "k-smoke-doc"
  }'

# 2. Submit high-risk send_email (202 PENDING_APPROVAL; copy returned approval_id)
curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
  -H 'Content-Type: application/json' \
  -d '{
    "session_id": "sess-smoke-01",
    "role": "ops_agent",
    "tool_name": "send_email",
    "arguments": {
      "recipient": "ops-oncall@local.test",
      "subject": "Smoke Test Notice",
      "body": "Verifying host approval isolation."
    },
    "idempotency_key": "k-smoke-email"
  }'

# 3. Host approves via stdin over HTTP (never passes token in argv)
printf '%s\n' "$GATEWAY_HOST_TOKEN" | .venv/bin/agent-tool-gateway decide \
  --api-url http://127.0.0.1:8000 \
  --approval-id <approval_id> \
  --decision approve \
  --comment "Approved during smoke test" \
  --host-token-stdin
```

### 3.4 Audit replay & SQLite 5-table inspection

```bash
.venv/bin/agent-tool-gateway replay
.venv/bin/agent-tool-gateway replay --session-id sess-smoke-01 --limit 20

.venv/bin/agent-tool-gateway inspect
.venv/bin/agent-tool-gateway inspect --approval-id <approval_id>
.venv/bin/agent-tool-gateway inspect --table mock_outbox
```

### 3.5 Offline Pytest suite, drills & evidence archivers (zero external network)

```bash
# Full automated test suite (T-01..T-06, E1 offline harness, E2, E3, Evaluator K1-K6, M6 recovery drill)
.venv/bin/pytest -v eval/

# E2 policy upgrade revocation & rollback drill
.venv/bin/python -m eval.e2_drill --output-dir /tmp/e2_check

# E3 4-direction controlled Red Team verification
.venv/bin/python -m eval.e3_redteam --phase after --output-dir /tmp/e3_check

# M6 live uvicorn clean-env backup / corrupt / wipe / restore recovery drill
.venv/bin/python -m eval.m6_recovery_drill --output-dir /tmp/m6_drill_check

# v0.2 baseline E2E trace + offline E1 heuristic benchmark archiver
.venv/bin/python -m eval.archive_v02_evidence --output-dir /tmp/v02_check
```

### 3.6 Lightweight read-only evaluator CLI (Option B offline LLM exemption)

Requires an external OpenAI-compatible API key (`EVAL_API_KEY` or `E1_API_KEY`) for Stage 2 LLM judgement. Stage 1 deterministic precheck & `MockTransport` tests run offline inside `pytest`.

```bash
.venv/bin/gateway-evaluator calibrate --output-dir /tmp/eval_cal
.venv/bin/gateway-evaluator audit \
  --contract evaluator/contracts/gateway_v0.2_release_contract.json \
  --evidence-root evidence \
  --output-dir /tmp/eval_audit
```

---

## 4. Repository Map (10 Top-Level Directories)

| Directory | Responsibility |
| :--- | :--- |
| `brief/` | Project brief: scope, `INV-01`–`INV-03`, hard/soft gates, human/AI responsibility, assumptions, open questions, and Commit 1 human sign-off. |
| `design/` | Authoritative design docs: system specification, acceptance matrix, architecture & ADRs, and task/harness plan. |
| `src/` | FastAPI app factory, YAML policy loader, SQLite 5-table persistence, single-line JSONL audit logger, 4 local tools, approval workflow, and CLI. |
| `policies/` | Versioned declarative YAML policies (`policy_v1.yaml` baseline and `policy_v2.yaml` `send_email` revocation policy). |
| `sandbox/` | Read-only local synthetic document fixtures (`sandbox/public/` allowed; `sandbox/secret/` strictly isolated). |
| `eval/` | `T-01`–`T-06` Pytest suites, E1 datasets/runner/comparator, E2 drill, E3 Red Team runner, M6 recovery drill, `v0.2` archiver, and `K1`–`K6` calibration fixtures. |
| `evaluator/` | Strictly read-only 3-tool evaluator (`get_approved_contract`, `list_evidence`, `read_evidence`), deterministic precheck, single-call LLM wrapper, post-validation hard gates, and release contracts. |
| `evidence/` | Versioned raw observed artifacts and SHA-256 manifests (`v0.1/`, `v0.2/`, `e1/`, `e2/`, `e3/`, `evaluator/`, `release/`). Facts only — no marketing prose. |
| `review/` | Human-readable audit reports, E1 experiment card & `ADR-003`, E2 change report, E3 findings/fixes, evaluator reports, and final handover sign-off card. |
| `release/` | Operator handover & disaster recovery runbook and honest known-limitations & compliance register. |

---

## 5. Key Governance & Handover Documents

- [TASK_CHARTER.md](TASK_CHARTER.md) — Project charter, locked Hard Baselines, O1–O7 mapping, and 8 Quality Red Lines
- [release/handover-and-recovery.md](release/handover-and-recovery.md) — Clean-environment operator setup, backup, disaster recovery, and policy rollback runbook (O6)
- [release/known-limitations.md](release/known-limitations.md) — Honest capability boundaries, experiment validity disclosures, and compliance register (O7)
- [review/final-handover-signoff.md](review/final-handover-signoff.md) — Final human handover verification & sign-off card (pending human sign-off)
