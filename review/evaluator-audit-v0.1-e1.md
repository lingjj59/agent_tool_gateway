# 本仓 `v0.1 + E1` 评价器首审报告与人工核对签署卡

> **历史技术记录**　保留 12 月 16 日签署时的统计与来源。旧版归档链接固定到当时的仓库快照。12 月 29 日完成新版 14 项合约的确定性预检，未在线复评，详见[当前课程报告](../reports/07-评价Agent设计与校准.md)。

- **审计对象**：`agent-tool-gateway` `v0.1` 冻结基线 + `E1` 单变量实验归档
- **原始证据归档**：[audit_report.json](../evidence/evaluator/audit-v0.1-e1/audit_report.json)｜[manifest.json](../evidence/evaluator/audit-v0.1-e1/manifest.json)
- **Human Sign-off**：`Approved by lingjj59 (2026-12-16; recorded per explicit owner authorization after unconditional technical review on d19a4ca)`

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

---

## 4. `v0.2` 审计加固与确定性预检补充

针对第 3.1 节声明的未覆盖后续阶段（`E2`、`E3`、`M6`），`v0.2` 独立审计在完整保留 2026-12-01 `v0.1 + E1` 在线首审归档（`ev-20261201T062934Z-4e4fa3`，3 清单 / 15 项证据 / 10 条需求）逐字节不变的前提下，完成了评价器安全加固与干净工作树 `v0.2` Stage 1 确定性预检归档：

1. **评价器安全加固（`AUD-21`–`AUD-27`）与加固版 `K2`–`K6`**：已合入 Commit `b7d986379e2c42cd08c53f9e049f91e391f7cab1`，涵盖出站前涉密预扫与 `PASS → FAIL` 硬门禁（`AUD-21`）、元数据 Fail-closed（`AUD-22`）、清单符号链接与重复 ID 拒收（`AUD-23`）、反截断全文件扫描（`AUD-24`）、`score_suggestion: null` / `human_signoff: "pending"` / 非自述 `FAIL` 强制后置校验（`AUD-25`）、`INSUFFICIENT_EVIDENCE` 必含 `minimal_followup`（`AUD-26`）与零宿主绝对家目录路径纯文件 Git HEAD 读取（`AUD-27`），并同步升级 `K2`–`K6` 去提示词夹具（详见 [evaluator-calibration-report.md](./evaluator-calibration-report.md) 第 5 节）。
2. **`v0.2` 全里程碑释放合同（14 条需求）**：新增 [evaluator/contracts/gateway_v0.2_release_contract.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evaluator/contracts/gateway_v0.2_release_contract.json)（`contract_version: "2026-12-15-v2"`，`target_version: "v0.2"`，SHA-256 `9846197945a035ea7147fa906a8b51ee01f559f7cae650886ff86c4597cdffb4`），在原 10 条需求基础上扩展纳入 **`E2-O5-01`**、**`E3-O5-02`**、**`M6-O6-01`** 与 **`M6-O7-01`**（合计 `14` 条需求，`GW-UI-A11Y-01` 继续保留为预批准 `applicable: false`）。
3. **干净工作树 Stage 1 确定性预检实测（[evidence/evaluator/precheck-v0.2/](https://github.com/lingjj59/agent_tool_gateway/tree/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/evaluator/precheck-v0.2/)）**：
   - **Run ID**：`precheck-v0.2-20261216T061903Z-a1ced7`（`recorded_at_utc: 2026-12-16T06:19:03.514831Z`）；
   - **提交与工作树**：`code_git_head: 2e275a6ed273e584f8651f523bbe59d8b028ddf5`｜`evidence_git_head: cc2c9b825beab1c382d9604614d405ae194e7379`｜`git_dirty: false`；
   - **预检汇总（[precheck_summary.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/evaluator/precheck-v0.2/precheck_summary.json)，`13,659` B，SHA-256 `2e307c7e2d0f25c5f3091889e69447995af41393702dfcd7d6ad422587f21ded`）**：
     - 扫描全仓 **`7` 份清单、`35` 份证据条目**；
     - **`19` 份有效同版本 `v0.2` 证据**（涵盖 `v0.2/` 4 份、`e2/` 4 份、`e3/` 4 份、`release/` 7 份）全部 `sha256_verified: true`，**`0` 哈希偏差（`hash_mismatch_count: 0`）**，**`0` 涉密泄漏**，`rejected_manifest_entries: []`，`truncated_evidence_ids: []`；
     - **`16` 份历史 `v0.1` 证据**（`v0.1/` 3 份、`e1/dev-v1/` 4 份、`e1/holdout-v1/` 8 份、`e3/before-fix-findings.json` 1 份）均已按版本隔离至 `wrong_version_ids`；其中唯一触发 `HOST_TOKEN_LITERAL`、`UNREDACTED_CANARY` 与 `UNMITIGATED_FINDING_REPRODUCED` 的文件为显式标注 `target_version: "v0.1"` 的修复前复现证据 `e3/before-fix-findings.json`。
4. **在线 LLM Stage 2 复审诚实披露**：本轮预检严格零外网执行（`live_llm_call_executed: false`，`live_llm_status: "pending_external_api_key"`）；使用真实外部 LLM API 对 `gateway_v0.2_release_contract.json`（14 条需求）执行 Stage 2 判读，**待人类操作员在配置外部 `EVAL_API_KEY` 后按需执行**（命令见 [final-handover-signoff.md](./final-handover-signoff.md) 第 4 节）。

- **强制锁定**：`score_suggestion: null`
- **Human Sign-off**：`Approved by lingjj59 (2026-12-16; recorded per explicit owner authorization after unconditional technical review on d19a4ca)`
