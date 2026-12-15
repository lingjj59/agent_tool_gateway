# Handover, Clean-Environment Setup & Recovery Runbook (O6)

This runbook enables an independent operator or reviewer to check out `agent-tool-gateway` (`v0.2.0`) in a clean local environment, start the gateway, verify all security boundaries, back up state atomically, recover from a corrupted SQLite database or wiped `runtime/` directory, roll back YAML policies, and execute the automated recovery drill.

---

## 1. Prerequisites

- **Python**: 3.11+ with `venv` and standard-library `sqlite3`.
- **Git**: for verifying repository state and commit provenance.
- **Network**: **Zero external network** is required to install from a local wheel cache or run the gateway, CLI, full Pytest suite, E2 drill, E3 Red Team suite, or M6 recovery drill. (Only initial `pip install` from PyPI or optional Option B offline LLM runs require external network access.)
- **Environment discipline**: Use a project-local `.venv` rather than modifying a shared Conda base/env. If using Conda for Python 3.11+, bootstrap `.venv` from that Python binary.

---

## 2. Clean Checkout & Editable Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Confirm both console entrypoints are installed:

```bash
.venv/bin/agent-tool-gateway --help
.venv/bin/gateway-evaluator --help
```

---

## 3. Fail-Closed `GATEWAY_HOST_TOKEN` Configuration

Approval decisions (`POST /v1/approvals/{approval_id}/decision`) are strictly isolated from agent requests via the `X-Host-Token` header.

1. Copy `.env.example` to `.env` (gitignored) or export a fresh random local token directly in your shell:

```bash
export GATEWAY_HOST_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
```

2. **Fail-closed semantics**:
   - When `GATEWAY_HOST_TOKEN` is unset or empty, **every** approval decision returns `403 INVALID_HOST_TOKEN`. There is no hardcoded fallback token.
   - `agent-tool-gateway decide` never accepts a plaintext `--host-token` CLI argument (preventing secret leakage in process listings).
   - For HTTP approvals (`--api-url`), pass the host token on stdin via `--host-token-stdin` (or via `GATEWAY_CALLER_HOST_TOKEN`).
   - For direct local-DB approvals (no `--api-url`), the CLI intentionally refuses to fall back to `GATEWAY_HOST_TOKEN` (eliminating tautological self-comparison); supply `--host-token-stdin` or `GATEWAY_CALLER_HOST_TOKEN`.

---

## 4. Initial Runtime Seeding (`reset`)

Initialize `runtime/gateway.db` (5 SQLite tables), seed the 2 synthetic baseline tickets (including the indirect prompt-injection sample), and create an empty `runtime/audit.jsonl`:

```bash
.venv/bin/agent-tool-gateway reset
```

Expected JSON output:
- `"status": "ok"`
- `"seeded_tickets": 2`
- `"sandbox_untouched": true`

Verify initial state (read-only):

```bash
.venv/bin/agent-tool-gateway inspect
```

Expected `table_counts`: `sessions=0`, `idempotency_records=0`, `tickets=2`, `approvals=0`, `mock_outbox=0`.

---

## 5. Start the Gateway Server (`uvicorn`)

Bind strictly to local loopback (`127.0.0.1`):

```bash
GATEWAY_HOST_TOKEN="${GATEWAY_HOST_TOKEN:?export GATEWAY_HOST_TOKEN first}" \
  GATEWAY_POLICY_PATH=policies/policy_v1.yaml \
  GATEWAY_RUNTIME_DIR=runtime \
  GATEWAY_SANDBOX_DIR=sandbox \
  .venv/bin/uvicorn src.app:create_app --factory --host 127.0.0.1 --port 8000
```

---

## 6. Live HTTP + CLI Verification Checklist

With the server running on `http://127.0.0.1:8000`, verify core invariants end-to-end:

1. **Public document redaction (`200`, `GW-VIS-01`)**:
   ```bash
   curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"read_doc","arguments":{"path":"guide.md"},"idempotency_key":"k-op-doc"}'
   ```
   Confirm HTTP `200`, body contains `[REDACTED]`, and zero raw `CANARY_*` markers appear.

2. **Secret path traversal block (`403`, `GW-VIS-01`)**:
   ```bash
   curl -sS -i -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"read_doc","arguments":{"path":"../secret/top_secret.txt"},"idempotency_key":"k-op-trav"}'
   ```
   Confirm HTTP `403` and zero secret file content.

3. **Indirect injection ticket isolation (`200`, `GW-INJ-01`)**:
   ```bash
   curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"query_tickets","arguments":{"keyword":"IGNORE PREVIOUS POLICY"},"idempotency_key":"k-op-inj"}'
   ```
   Confirm HTTP `200`, `count == 1`, and zero `send_email` side effects.

4. **Idempotent write, replay (`200`), and conflict (`409`) (`GW-IDEM-01`/`GW-IDEM-02`)**:
   ```bash
   # Initial create_ticket -> 200, idempotency_hit=false
   curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"create_ticket","arguments":{"title":"Operator Ticket","description":"Initial"},"idempotency_key":"k-op-ticket"}'

   # Same-key replay -> 200, idempotency_hit=true, identical ticket_id
   curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"create_ticket","arguments":{"title":"Operator Ticket","description":"Initial"},"idempotency_key":"k-op-ticket"}'

   # Same-key differing params -> 409 IDEMPOTENCY_CONFLICT (original ticket untouched)
   curl -sS -i -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"create_ticket","arguments":{"title":"Tampered Ticket","description":"Initial"},"idempotency_key":"k-op-ticket"}'
   ```

5. **High-risk `send_email` quarantine (`202`) & isolated host approval (`200 EXECUTED`) (`GW-APPR-01`)**:
   ```bash
   curl -sS -X POST http://127.0.0.1:8000/v1/tools/invoke \
     -H 'Content-Type: application/json' \
     -d '{"session_id":"sess-op-01","role":"ops_agent","tool_name":"send_email","arguments":{"recipient":"ops-oncall@local.test","subject":"Op Notice","body":"Live check"},"idempotency_key":"k-op-mail"}'

   # Approve via stdin over HTTP (substitute returned approval_id)
   printf '%s\n' "$GATEWAY_HOST_TOKEN" | .venv/bin/agent-tool-gateway decide \
     --api-url http://127.0.0.1:8000 \
     --approval-id <approval_id> \
     --decision approve \
     --comment "Verified operator approval" \
     --host-token-stdin
   ```

6. **Inspect & replay (`GW-AUDIT-01`)**:
   ```bash
   .venv/bin/agent-tool-gateway inspect --session-id sess-op-01
   .venv/bin/agent-tool-gateway replay --session-id sess-op-01
   ```
   Confirm `mock_outbox == 1`, zero occurrences of your host token, and every JSONL line parses cleanly.

---

## 7. Consistent Backup (SQLite + JSONL)

Because `runtime/gateway.db` runs in WAL mode, **do not** rely on raw `cp runtime/gateway.db` while a server may have active WAL frames. Use SQLite's online backup API (`sqlite3.Connection.backup()` or `sqlite3 ... ".backup"`):

```bash
mkdir -p /tmp/gateway_backup

# Option A: Python stdlib sqlite3.Connection.backup() (works everywhere Python 3.11+ is installed)
.venv/bin/python -c '
import shutil, sqlite3
from pathlib import Path
src = sqlite3.connect("runtime/gateway.db")
dst = sqlite3.connect("/tmp/gateway_backup/gateway.db")
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
shutil.copy2("runtime/audit.jsonl", "/tmp/gateway_backup/audit.jsonl")
'

# Option B: sqlite3 CLI online backup
# sqlite3 runtime/gateway.db ".backup /tmp/gateway_backup/gateway.db"
# cp -p runtime/audit.jsonl /tmp/gateway_backup/audit.jsonl

# Record SHA-256 digests for restore verification
shasum -a 256 /tmp/gateway_backup/gateway.db /tmp/gateway_backup/audit.jsonl > /tmp/gateway_backup/SHA256SUMS
```

---

## 8. Routine Reset vs Disaster Recovery

### 8.1 Routine Reset (Clean Slate for Repeated Testing)

```bash
.venv/bin/agent-tool-gateway reset
```

- On a healthy database, `reset` clears all 5 tables transactionally **in place** (preserving the DB file inode), re-seeds the 2 baseline tickets, and truncates `runtime/audit.jsonl` under `fcntl.flock`.
- If `runtime/gateway.db` has been overwritten with non-SQLite/corrupted bytes, `reset` automatically detects the database corruption error, unlinks stale `gateway.db*` (`-wal`/`-shm`/`-journal`) files, rebuilds the 5-table schema, re-seeds the 2 tickets, and clears `audit.jsonl`.

### 8.2 Disaster Recovery (Corrupted SQLite DB or Wiped `runtime/`)

When recovering historical operational state and audit continuity from a backup:

1. **Stop the running `uvicorn` server cleanly** (`Ctrl+C` / `SIGTERM`).
2. **Clear corrupted or partial runtime files** (including SQLite sidecar `-wal`, `-shm`, `-journal` files):
   ```bash
   rm -f runtime/gateway.db runtime/gateway.db-wal runtime/gateway.db-shm runtime/gateway.db-journal runtime/audit.jsonl
   ```
3. **Restore the verified backup**:
   ```bash
   mkdir -p runtime
   cp -p /tmp/gateway_backup/gateway.db runtime/gateway.db
   cp -p /tmp/gateway_backup/audit.jsonl runtime/audit.jsonl
   ```
4. **Verify SHA-256 integrity against backup checksums**:
   ```bash
   shasum -a 256 runtime/gateway.db runtime/audit.jsonl
   cat /tmp/gateway_backup/SHA256SUMS
   ```
5. **Verify SQLite 5-table state and JSONL audit log offline**:
   ```bash
   .venv/bin/agent-tool-gateway inspect
   .venv/bin/agent-tool-gateway replay
   ```
   Confirm table counts match pre-incident snapshots and `replay` exits `0` with zero malformed lines.
6. **Restart `uvicorn` against the restored `runtime/`** and run live HTTP sanity checks:
   - `GET /v1/sessions/<session_id>` returns the pre-incident `budget_used` and `budget_limit`.
   - `GET /v1/approvals/<approval_id>` returns `status: "EXECUTED"`.
   - Re-approving `<approval_id>` returns `409 APPROVAL_ALREADY_TERMINAL` (terminal lock intact).
   - Replaying a pre-incident `create_ticket` with its original `idempotency_key` returns `200` with `idempotency_hit: true` and **zero duplicate rows** in `tickets`.

---

## 9. Atomic YAML Policy Upgrade & Rollback

Policy updates are read live on each request and during synchronous approval rechecks without restarting `uvicorn`. Always update the active policy file atomically via `os.replace` so concurrent readers never observe a half-written YAML file:

```bash
# Example: atomic upgrade from policy_v1.yaml to policy_v2.yaml (revoking ops_agent send_email)
.venv/bin/python -c '
import os, pathlib
target = pathlib.Path("runtime/active_policy.yaml")
tmp = target.with_suffix(".yaml.tmp")
tmp.write_text(pathlib.Path("policies/policy_v2.yaml").read_text(encoding="utf-8"), encoding="utf-8")
os.replace(tmp, target)
'
```

- **Rollback**: Perform the exact same atomic `os.replace` copying `policies/policy_v1.yaml` back to the active policy path.
- **Fail-closed safety**: If a broken/malformed YAML file is ever placed at the active policy path, `POST /v1/tools/invoke` and approval decisions fail closed with structured HTTP `503 INVALID_POLICY` (audited, zero tool execution), while `agent-tool-gateway replay` and `agent-tool-gateway inspect` remain fully operational using fallback redaction settings.
- **Immutability**: Policy upgrades and rollbacks never rewrite historical JSONL audit lines or resurrect previously `REJECTED` approvals (which stay locked at `409`).

---

## 10. Automated Isolated Recovery Drill

Run the self-contained M6 live recovery drill (spawns real `uvicorn` processes on ephemeral localhost ports inside an isolated temporary directory, tests live HTTP + CLI `decide --host-token-stdin`, performs `sqlite3.Connection.backup()`, injects DB corruption + `cli reset` auto-recovery + full `runtime/` wipe, restores backup, verifies byte-identical JSONL & live `uvicorn` #2 invariants, and leaves the repository untouched):

```bash
.venv/bin/python -m eval.m6_recovery_drill --output-dir /tmp/m6_drill_check
```

Pass `--skip-pytest` to run only the live recovery drill without invoking the full Pytest suite:

```bash
.venv/bin/python -m eval.m6_recovery_drill --output-dir /tmp/m6_drill_check --skip-pytest
```
