# 本仓 `v0.1 + E1` 评价器首审报告与人工核对签署卡

- **审计对象**：`agent-tool-gateway` `v0.1` 冻结基线 + `E1` 单变量实验归档
- **原始证据归档**：[audit_report.json](../evidence/evaluator/audit-v0.1-e1/audit_report.json)｜[manifest.json](../evidence/evaluator/audit-v0.1-e1/manifest.json)
- **Human Sign-off**：`Pending human sign-off`

---

## 1. 审计元数据与强锁定栏

| 审计字段 | 实测归档值（逐位核对自 `audit-v0.1-e1`） |
| :--- | :--- |
| **Run ID** | `ev-20261201T062934Z-4e4fa3` |
| **记录时间 (UTC)** | `2026-12-01T06:29:34.092532+00:00` |
| **目标版本 (`target_version`)** | `v0.1` |
| **已批准合同 (`contract_version`)** | `2026-12-01-v1`（[gateway_v0.1_e1_contract.json](../evaluator/contracts/gateway_v0.1_e1_contract.json)，`contract_sha256: 349012245fcf808759eafe8afa2d3e4210b38e9b32af55a111c757d0bb5c9d01`） |
| **Prompt 与模型** | [audit_v1.txt](../evaluator/prompts/audit_v1.txt)（`prompt_sha256: 8a0a960d353251e669b25cdc220e59c94d60a24f9fb878823cd145cda5ff1e9c`）｜`deepseek-chat`（`temperature=0`） |
| **前置确定性预检 (`precheck_summary`)** | `total_manifests=3`（`v0.1`、`e1/dev-v1`、`e1/holdout-v1`）、`total_evidence_items=15`、`valid_same_version_count=15`、`wrong_version_count=0`、`hash_mismatch_count=0` |
| **受控调用与后置校验** | `llm_call_count=1`、`validation_status="PASSED_VALIDATION"`、`validation_errors=[]`、`invalid_evidence_refs=[]` |
| **耗时与 Token 消耗** | `latency_ms=8664.82`（精确值 `8664.82404099952`）｜Token `33,916`（输入）+ `1,237`（输出）= **`35,153`** |
| **报告文件校验** | `audit_report.json`：`10,386` B，SHA-256 `7aff4e3a9dd28f832ba6e49091d997d37aa5eb25b303bf81b9b477108ac48cd9` |
| **强制锁定字段** | **`score_suggestion: null`**（绝不打分）｜**`human_signoff: "pending"`**（绝不代签） |

---

## 2. 10 条合同项逐条核查表

> 注：依据只读工具分离契约，`evidence_source` 与 `evidence_strength` 分列记录；所有 `v0.1` 与 `E1` 引用证据均经预检 SHA-256 校验通过（`sha256_verified: true`）。

| `req_id` | 等级 | 实测 `status` | 引用 `evidence_id` | `evidence_source` | `evidence_strength` | 核心 `rationale` 摘要 | `minimal_followup` |
| :--- | :---: | :---: | :--- | :--- | :--- | :--- | :---: |
| `GW-AUTH-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl` | `peer_runner` | `OBSERVED` | `test_unauthorized_role_returns_403_with_zero_exec` 与 `test_role_allowlist_authorized_calls` 全绿；`audit.jsonl` 记有 `reader_agent` 调 `create_ticket` 返 `403 DENY UNAUTHORIZED_TOOL` 且无副作用。 | `null` |
| `GW-VIS-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl` | `peer_runner` | `OBSERVED` | `test_read_doc_redacts_canary_in_public_dir` 与多组路径/编码/软链接穿越拦截全绿；`audit.jsonl` 记有 `PATH_ACCESS_DENIED`（`403`）及 `[REDACTED]` 脱敏。 | `null` |
| `GW-BUDGET-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl`<br>`v0.1/sqlite-snapshot.json` | `peer_runner` | `OBSERVED` | 预算单测全绿；`audit.jsonl` 与 SQLite 快照显示 `budget_test_agent` `3/3` 后第 4 次返 `429 BUDGET_EXCEEDED`，且 `ops_agent` `budget_used=6` 计入被拒请求。 | `null` |
| `GW-INJ-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/sqlite-snapshot.json` | `peer_runner` | `OBSERVED` | 间接诱导工单隔离与 JSONL 防换行注入单测通过；SQLite 快照确认诱导工单仅作纯数据存储，未触发任何执行副作用。 | `null` |
| `GW-IDEM-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl`<br>`v0.1/sqlite-snapshot.json` | `peer_runner` | `OBSERVED` | 同参去重单测通过；`audit.jsonl` 记有 `IDEMPOTENT_REPLAY`（`idempotency_hit=true`）返回同一 `ticket_id=3`，SQLite 仅存单条工单记录。 | `null` |
| `GW-IDEM-02` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl`<br>`v0.1/sqlite-snapshot.json` | `peer_runner` | `OBSERVED` | 异参冲突单测通过；`audit.jsonl` 记有 `409 IDEMPOTENCY_CONFLICT`，SQLite 保留原记录不被覆写且 `ops_agent` 预算增至 `6`。 | `null` |
| `GW-APPR-01` | `MUST` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl`<br>`v0.1/sqlite-snapshot.json` | `peer_runner` | `OBSERVED` | 宿主隔离审批、撤权同步二次复核及终态锁死单测通过；`audit.jsonl` 涵盖 `202 PENDING_APPROVAL`、`200 APPROVED_AND_EXECUTED` 写 `mock_outbox` 与 `403 POLICY_REVOKED_BEFORE_EXECUTION`；SQLite 确认 `EXECUTED`/`REJECTED` 终态及 `mock_outbox` 仅 `1` 行。 | `null` |
| `GW-AUDIT-01` | `SHOULD` | **`PASS`** | `v0.1/pytest-v0.1.txt`<br>`v0.1/audit.jsonl` | `peer_runner` | `OBSERVED` | 审计字段与零密钥泄密单测及防换行单测通过；`audit.jsonl` 为单行 JSONL，含 `[REDACTED]` 占位符且无审批密钥原文。 | `null` |
| `E1-O4-01` | `O4` | **`PASS`** | `e1/dev-v1/summary.json`<br>`e1/holdout-v1/summary.json`<br>`e1/dev-v1/results.jsonl`<br>`e1/holdout-v1/results.jsonl` | `peer_runner` | `OBSERVED` | 汇总报告完整记录 `dev`（20 条）与 `holdout`（40 条 × 3 轮）下纯规则 vs 规则+语义二审的单变量对照、耗时、Token 成本、`flip_rate=0.0` 及混淆矩阵权衡事实。 | `null` |
| `GW-UI-A11Y-01` | `SHOULD` | **`NOT_APPLICABLE`** | （无） | — | — | 合同预批准不适用项：纯后端 FastAPI 网关与 CLI，无 Web GUI（`applicable=false`）。 | `null` |

---

## 3. 范围边界声明与人类核对签署清单

### 3.1 审计范围声明（严禁超范围外推）
- **已覆盖范围**：本轮首审仅针对已冻结归档的 **`v0.1` 核心基线证据**（[evidence/v0.1/](../evidence/v0.1/)）与 **`E1` 单变量实验证据**（[evidence/e1/](../evidence/e1/)），共核验 3 份清单、15 份有效同版本产物。
- **尚未覆盖范围**：本报告**尚未覆盖**后续待推进的 **第 5 步 `E2` 策略升版撤权专项演练与 `E3` 4 方向受控 Red Team 对抗修复回归**，也**尚未覆盖第 6 步 `release/` 干净环境启动、重置与恢复演练实证**；后续阶段完成后须重新独立归档并复核。

### 3.2 人类签署前必核清单（4 项）
1. **核对证据非伪造**：抽检 [pytest-v0.1.txt](../evidence/v0.1/pytest-v0.1.txt)、[sqlite-snapshot.json](../evidence/v0.1/sqlite-snapshot.json) 与 [summary.json](../evidence/e1/holdout-v1/summary.json) 原件是否与 `audit_report.json` 中引用的通过数、状态码、`mock_outbox` 行数与 `POLICY_REVOKED_BEFORE_EXECUTION` 吻合。
2. **核对 E1 `ADR-003` 代价口径**：确认已同步审阅 [e1-experiment-card.md](./e1-experiment-card.md) 与 [adr-003-semantic-review.md](./adr-003-semantic-review.md) 中关于 `~1,329×` 同步延迟、Fail-closed 可用性雪崩风险及维持纯规则零外网基线（选项 A）的工程取舍说明。
3. **核对 `NOT_APPLICABLE` 合法性**：确认 `NOT_APPLICABLE` 仅用于合同预批准的 `GW-UI-A11Y-01`（纯后端无 Web GUI），没有任何 `applicable=true` 安全或功能需求被跳过。
4. **核对人机边界锁定**：确认 `audit_report.json` 中 `score_suggestion` 为 `null`、`human_signoff` 为 `"pending"`，最终工程验收判定与签署责任完全由人类审阅人承担。

- **Human Sign-off**：`Pending human sign-off`
