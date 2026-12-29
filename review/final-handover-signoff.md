# `agent-tool-gateway` (`v0.2.0`) 最终交接与人工验收签署卡（M6 · O6 / O7）

- **项目与发布版本**：`agent-tool-gateway` `v0.2.0`（对应独立审计收尾项 `AUD-34` 与课程 `M6` O6/O7 交接交付）
- **核心已提交检查点（Git Provenance）**：
  - **`<AUD_SHA>`**：`b7d986379e2c42cd08c53f9e049f91e391f7cab1`（`fix(v0.2): remediate AUD-01..28 across gateway, E1 harness, evaluator, and tests`）
  - **`<CODE_SHA>`**：`9acb2e48cca9bd9a14b82d86efe2eb1f0b5c2af6`（`feat(m6,docs): add handover kit, live recovery drill, v0.2 archiver, and reconcile docs`）
  - **`<EVIDENCE_SHA>`**：`c1a98774c942ae1aa2438ae462646df2ff342d82`（`chore(evidence): archive clean-tree v0.2 regression, E2, E3, and M6 recovery drill evidence`）
  - **`<CLI_FIX_SHA>`**：`f4d6316a5342fe7b0afd2fbf81141e333c7ed6f9`（`fix(cli): disable HTTP proxy inheritance in cli decide --api-url`）
  - **`<ARCH05_SHA>`**：`cc9a0177e19bd2990b783d8a35f8160b5f92fc0b`（`fix(audit,release): guard short/caller-header redaction (ARCH-05) and document locked trust boundaries`）
  - **`<COLLISION_FIX_SHA>`**：`2345029da66349168bee16cdeab9bdbeb5f277a1`（`fix(audit,tests): reject reserved-string host_token collisions and add 7/8-char, CLI & read_doc boundary tests`）
  - **`<SEM_FIX_SHA>`**：`2e275a6ed273e584f8651f523bbe59d8b028ddf5`（`fix(audit,tests): cover SEMANTIC_REVIEW_ERROR with AST parity guard and require report/precheck lock fields`）
  - **`<FINAL_CODE_SHA>`**：`0bb2c94251c79da7d12a77ca1edb90cc13ee4ec9`（`fix(v0.2): resolve evaluator deadlock, runtime bugs, context shortcut, and docs`）
  - **`<LOCAL_RUNNER_BASE_SHA>`**：`b927afae56fe36b6b5e38e20ea78ddd95073c156`（`chore(evidence): switch v0.2 manifests to local_runner before clean-tree archive`）
  - **`<CLEAN_EVIDENCE_SHA>`**：`1f4ff6598ac2ef5369c430a45884289020a97649`（`chore(evidence): archive clean-tree v0.2, E2, E3, and M6 evidence (234 passed)`）
- **强制锁定与签署状态**：`score_suggestion: null`（评价器机器输出 `evidence/evaluator/**` 保持 `human_signoff: "pending"` 不变）｜`Human Sign-off: pending`（全部代码与干净工作树证据已提交且 `git_dirty: false`，待本人最终核验后落款并打 `v0.2` Tag）

---

## 1. M1–M6 全里程碑交付与证据总索引

### 1.1 历史 `v0.1` 冻结基线与实跑归档（逐字节保留）

| 里程碑 / 阶段 | 绑定提交 | Run ID | 清单与核心产物 | 关键实测结论 |
| :--- | :---: | :--- | :--- | :--- |
| **M1｜开题与双层 Harness** | `3ef4e1e` / `e89ce3f` | — | [project-brief.md](../brief/project-brief.md)、[specification.md](../design/specification.md)、[acceptance-matrix.md](../design/acceptance-matrix.md)、[architecture.md](../design/architecture.md)、[plan-and-harness.md](../design/plan-and-harness.md)、[AGENTS.md](../AGENTS.md) | 8 个 `GW-*` 与 `T-01`–`T-06` 全仓一致；Commit 1 开题准入已由人类签署（见 [project-brief.md](../brief/project-brief.md) 第 9 节） |
| **M2｜`v0.1` 基线冻结（`T-01`–`T-06`）** | `34e8a75`（tag `v0.1`） | `v0.1-20261130T110150Z` | [evidence/v0.1/manifest.json](../evidence/v0.1/manifest.json)（3 份产物；`AUD-31` 已清除 `pytest-v0.1.txt` 中 3 处绝对路径前缀并刷新哈希） | `39 passed`；5 步前置流水线、SQLite 5 表、单行 JSONL 审计与 `X-Host-Token` 同步复核基线冻结 |
| **M3｜E1 单变量实验（`v0.1` 在线 DeepSeek）** | `8340c4d` / `d74714b` / `d535350` | `e1-20261201T032156Z-946764`（`dev-v1`）<br>`e1-20261201T032548Z-96d6e7`（`holdout-v1`） | [dev-v1/manifest.json](../evidence/e1/dev-v1/manifest.json)、[holdout-v1/manifest.json](../evidence/e1/holdout-v1/manifest.json)、[e1-experiment-card.md](./e1-experiment-card.md)、[adr-003-semantic-review.md](./adr-003-semantic-review.md) | `holdout-v1` 3 轮 120 次：Recall `0.000 → 1.000`、`FPR 0.000`、`flip_rate 0.0%`；同步延迟放大 **`~1,329×`**（`2.19 ms → 2,915.49 ms`）且存在 Fail-closed 雪崩风险 → ADR-003 拍板选项 A |
| **M4｜评价器校准与 `v0.1 + E1` 首审（在线 DeepSeek）** | `7befbb3` / `1d13334` / `5e5e48d` | `ev-cal-20261201T062925Z-9f2067`（校准）<br>`ev-20261201T062934Z-4e4fa3`（首审） | [calibration-v1/manifest.json](../evidence/evaluator/calibration-v1/manifest.json)、[audit-v0.1-e1/manifest.json](../evidence/evaluator/audit-v0.1-e1/manifest.json)、[evaluator-calibration-report.md](./evaluator-calibration-report.md)、[evaluator-audit-v0.1-e1.md](./evaluator-audit-v0.1-e1.md) | `K1`–`K6` `6/6` 通过；`v0.1 + E1` 10 条需求首审 `9 PASS + 1 NOT_APPLICABLE`、`score_suggestion: null`、`human_signoff: "pending"` |
| **M5｜E3 修复前复现（历史 `v0.1`）** | `c2a0f3d` / `a35a91a` | `e3-before-20261202T071919Z-0fe6cc` | [before-fix-findings.json](../evidence/e3/before-fix-findings.json)（`10,740` B，SHA-256 `2abd6e01...`，标记 `"target_version": "v0.1"`） | 复现 `E3-F01`（跨/未知角色探针漏扣预算）与 `E3-F02`（错误响应 `5/6` 泄密回显） |

### 1.2 干净工作树 `v0.2` 释放归档（`evidence_source: local_runner / OBSERVED`，全部 `git_dirty: false`）

| 里程碑 / 证据域 | Run ID | 清单路径 | 归档产物数与核心实测指标 | 对应审阅 / 发布文档 |
| :--- | :--- | :--- | :--- | :--- |
| **`v0.2` 全量回归与 E1 离线对照基准** | `v0.2-20261229T160850Z-8d8ed9` | [evidence/v0.2/manifest.json](../evidence/v0.2/manifest.json) | 4 份产物（`audit.jsonl`、`e1-heuristic-benchmark.json`、`pytest-v0.2.txt`、`sqlite-snapshot.json`，`local_runner/OBSERVED`，`git_head: b927afae`，`git_dirty: false`）；**`234 passed`**（`15.39s`，含 `v0.2` 释出契约离线端到端校验、空环境变量 `GATEWAY_AGENT_CREDENTIALS=""` 安全解析、双层预算一致性与 `frozen_candidates_v2` 反上下文捷径测试）；`external_network_calls: 0` | [e1-experiment-card.md](./e1-experiment-card.md)、[adr-003-semantic-review.md](./adr-003-semantic-review.md) |
| **M5｜E2 策略升版撤权与回滚（`v0.2`）** | `e2-20261229T160846Z-345942` | [evidence/e2/manifest.json](../evidence/e2/manifest.json) | 4 份产物（`local_runner/OBSERVED`，`git_head: b927afae`，`git_dirty: false`）；无重启热切 `v1 → v2 → v1` + 阶段 6 `cli activate-policy` 激活/损坏引导 YAML 存活/回滚/`cli inspect` 生效 `policy_version` + 未激活损坏 YAML 下 CLI Fail-closed 退出码 `1`、`403 POLICY_REVOKED_BEFORE_EXECUTION`、终态 `409` 不复活、历史审计前缀逐字节不变、**`9 passed`** | [e2-change-report.md](./e2-change-report.md) |
| **M5｜E3 4 方向 Red Team 回归（`v0.2`）** | `e3-after-20261229T160848Z-88181f` | [evidence/e3/manifest.json](../evidence/e3/manifest.json) | 4 份 `v0.2` 产物（`local_runner/OBSERVED`，`git_head: b927afae`，`git_dirty: false`）+ 1 份隔离历史 `v0.1` 对照；`E3-F01` 闭环、`E3-F02` **`0/8` 泄漏**（JSONL + 全部 HTTP 含 `422`/`GET` + SQLite）、9/9 穿越拦截、并发竞态与 `cli decide` 鉴权通过、**`7 passed`** | [e3-redteam-findings-and-fixes.md](./e3-redteam-findings-and-fixes.md) |
| **M6｜干净环境交接与恢复演练（O6/O7）** | `m6-20261229T160907Z-96d692` | [evidence/release/manifest.json](../evidence/release/manifest.json) | 7 份产物（`local_runner/OBSERVED` + `o7-compliance-snapshot.json` `static_artifact/STATIC`，`git_head: b927afae`，`git_dirty: false`；恢复前/后 `audit.jsonl` 与 `sqlite-*.json` 逐字节/全表一致、`recovery-drill-report.json`、`pytest-clean-env.txt` **`234 passed`**） | [handover-and-recovery.md](../release/handover-and-recovery.md)、[known-limitations.md](../release/known-limitations.md)、本文档 |
| **M4/M6｜评价器 Stage 1 确定性预检（`v0.2`）** | `precheck-v0.2-20261229T160933Z-697aed` | [evidence/evaluator/precheck-v0.2/manifest.json](../evidence/evaluator/precheck-v0.2/manifest.json) | `gateway_v0.2_release_contract.json`（14 项需求，`code_git_head: 0bb2c942`，`git_head: 1f4ff659`，`git_dirty: false`）；扫描 `7` 清单 `35` 条目 → **`19` 份有效 `v0.2`（`0` 哈希偏差、`0` 涉密泄漏、`0` 反例误报）** + `16` 份历史 `v0.1` 隔离；`live_llm_call_executed: false` | [evaluator-calibration-report.md](./evaluator-calibration-report.md)、[evaluator-audit-v0.1-e1.md](./evaluator-audit-v0.1-e1.md) |

---

## 2. M6 干净环境交接与活体恢复演练实证（O6）

演练完整报告核对自 [recovery-drill-report.json](../evidence/release/recovery-drill-report.json)（`2,773` B，SHA-256 `5d37ec591bca611a9786951f0ebc45c8d7c1a4e467646558cb60829290d3d9a8`）、[manifest.json](../evidence/release/manifest.json) 与 [o7-compliance-snapshot.json](../evidence/release/o7-compliance-snapshot.json)（`2,186` B，SHA-256 `14d9b7ac13c18106790f954e001573da7e875ebaa482f351ebd3362e691f9ceb`）：

- **演练元信息**：Run ID `m6-20261229T160907Z-96d692`｜`recorded_at_utc: 2026-12-29T16:09:24.180419+00:00`｜`git_head: b927afae56fe36b6b5e38e20ea78ddd95073c156`｜`git_dirty: false`｜`python_version: 3.13.16`。

| 演练阶段 | 实测步骤与断言结果 | 核验状态 |
| :--- | :--- | :---: |
| **Stage 1｜干净初始化 (`cli reset`)** | `exit_code=0`，预置 `seeded_tickets=2`，`audit_log_empty=true`，`sandbox_hashes_unchanged=true` | `OBSERVED` |
| **Stage 2–3｜真实 `uvicorn` #1 活体交互** | `read_doc` 合法文档 `200`（`redacted=true`）、穿越 `403`；`query_tickets` 诱导工单 `200`（`count=1`）；`create_ticket` 首次 `200` → 同参重放 `200`（`idempotency_hit=true`）→ 异参冲突 `409`；`send_email` 挂起 `202` → `cli decide --host-token-stdin` 经 HTTP 审批 `exit_code=0` → 终态 **`EXECUTED`**；清空前会话预算 **`pre_wipe_budget_used=7`** | `OBSERVED` |
| **Stage 4｜一致在线备份 (`sqlite3.Connection.backup`)** | `backup_db_sha256: bddca4820cfbe8e68b9b49c9d820910964c0cba8faed1bfa05b3a647fb79c0ba`；`backup_audit_sha256: da3b9d588dad167add8b8decb137b9a85503fa18b8fdbf5e2b1c8761974af956`；表计数 `sessions=1 / idempotency_records=4 / tickets=3 / approvals=1 / mock_outbox=1`；审计事件 `8` 条 | `OBSERVED` |
| **Stage 5｜故障注入（损库自动重建 + 全量清空）** | 向 SQLite 写入损坏字节后执行 `cli reset` 自动检测并重建（`exit_code=0`，表恢复为 `0/0/2/0/0`，`audit_empty=true`）；随后全量删除 `runtime/` 目录并确认 `full_runtime_wipe_verified=true` | `OBSERVED` |
| **Stage 6｜备份还原 + 真实 `uvicorn` #2 活体复核** | 还原后 [audit-after-restore.jsonl](../evidence/release/audit-after-restore.jsonl) 与 [audit-before-wipe.jsonl](../evidence/release/audit-before-wipe.jsonl) **逐字节完全一致**（`3,962` B，SHA-256 均为 `da3b9d588dad167add8b8decb137b9a85503fa18b8fdbf5e2b1c8761974af956`）；SQLite 5 表快照 [sqlite-after-restore.json](../evidence/release/sqlite-after-restore.json) 与 [sqlite-before-wipe.json](../evidence/release/sqlite-before-wipe.json) **完全一致**（`6,146` B，SHA-256 均为 `2c56fa5f98d5aedd05cf007d83f287b3d79bec1f3539c67d64b9ea8d48249b6d`）；`uvicorn` #2 活体查询会话与审批一致；重批终态审批单返回 **`409 APPROVAL_ALREADY_TERMINAL`**；重放备份前 `create_ticket` 返回 **`200 idempotency_hit=true`**；活体复核后 `post_live_ticket_count=3`、`post_live_mock_outbox_count=1` | `OBSERVED` |
| **Stage 7｜干净环境全量回归与合规快照** | [pytest-clean-env.txt](../evidence/release/pytest-clean-env.txt)（`32,563` B，SHA-256 `5796fe215468ad0753006be8c746e02f042319452f856e9867d24b6c99b937a6`）实测 **`234 passed`**；`sandbox` 哈希全程不变（`public/guide.md`: `c5d0d38e...`、`secret/top_secret.txt`: `a1b0e9ee...`）；`ephemeral_token_leaked=false`、`canary_leaked=false`、`host_users_path_leaked=false`；`o7-compliance-snapshot.json` 验证 `docs_ok=true` 与 7 份静态交付文件 SHA-256 冻结完整 | `OBSERVED` / `STATIC` |

---

## 3. 独立审计整改闭环总览（`AUD-01`–`AUD-34`）

| 审计编号区间 | 归属模块 | 关键修复与加固内容 | 落地提交与验证落点 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **`AUD-01`–`AUD-15`** | 网关核心、策略引擎、审计日志与 CLI（`src/`） | Fail-closed 空默认 `GATEWAY_HOST_TOKEN` 与去明文 `--host-token` / 非同源 CLI `decide`（`AUD-01`）；JSONL 转义 `U+0085` NEL + `\u2028`/`\u2029`（`AUD-02`）；`approval_required_tools` 强校验（`AUD-03`）；全链路 JSONL/全 HTTP（含 `422`/`GET`）/SQLite 脱敏且先算原始参数哈希（`AUD-04`）；损坏策略结构化 `503 INVALID_POLICY`（已激活 DB 策略时损坏磁盘 YAML 不影响 CLI 正常输出；未激活且无有效脱敏策略时 CLI Fail-closed 退出码 `1` 拒出，`AUD-05`）；默认种子工单、环境变量覆写与可选 `semantic_review_hook`（`AUD-06`）；热更预算即时生效（`AUD-07`）；策略驱动 `public_dir`/`secret_dir`、多编码/空字节/反斜杠/非 UTF-8 `400`（`AUD-08`）；跨进程 `fcntl.flock`（`AUD-09`）；事务提交后写审计与只读 DB 检查（`AUD-10`）；缺失会话审批 Fail-closed（`AUD-11`）；先鉴权后校验请求体、`LIKE` 转义与禁多余参数（`AUD-12`）；键名规范化脱敏（`AUD-13`）；`v0.2.0` 版本对齐、原位事务重置与入口脚本（`AUD-14`）；契约/配置边界统一（`AUD-15`） | `b7d98637` + 本轮修复｜`eval/test_t01..t06`、`eval/test_e2_*`、`eval/test_e3_*` 全绿 | 已闭环 |
| **`AUD-16`–`AUD-20`** | E1 单变量实验框架与方法学（`eval/e1/`） | 新增非 LLM 收件人正则启发式对照组（`eval/e1/heuristic.py`）揭露 `v1` `send_email` 捷径（`F1=1.000`）并构造去捷径加固语料 `dataset_v2.jsonl`（`AUD-16`）；显式分离 `202 quarantined_pending_approval` 与 `200 executed_immediately`（`AUD-17`）；通过真实 `GatewayService(semantic_review_hook=...)` 统一预算与幂等一致性（`AUD-18`）；加固 JSON 定界 Prompt 与 7 值闭集枚举（`AUD-19`）；零分母指标输出 `null`（`AUD-20`） | `b7d98637`、`c1a98774`｜`eval/test_e1_harness.py` + `evidence/v0.2/e1-heuristic-benchmark.json`（在线 `v2` API 复跑待外部 Key） | 离线已闭环（在线 `v2` 待外部 Key） |
| **`AUD-21`–`AUD-27`** | 轻量只读评价器与校准套件（`evaluator/`、`eval/calibration/`） | 出站前涉密预扫 + `PASS → FAIL` 硬阻断与清除宿主绝对家目录路径（`AUD-21`）；元数据 Fail-closed 去隐式推断（`AUD-22`）；清单符号链接与重复 ID 拒收（`AUD-23`）；反截断全文件扫密/反例（`AUD-24`）；Stage 3 严查 `score_suggestion: null`/`human_signoff: "pending"`/防自述 `PASS`/防无据 `FAIL`（`AUD-25`）；`INSUFFICIENT_EVIDENCE` 必含 `minimal_followup`（`AUD-26`）；零 `subprocess` 纯文件读 `.git/HEAD` 与 14 项 `v0.2` 释放合同（`AUD-27`）；同步去提示词升级 `K2`–`K6` | `b7d98637`、`c1a98774`｜`eval/test_evaluator_k1_k6.py` + `evidence/evaluator/precheck-v0.2/`（在线 API 复跑待外部 Key） | 离线已闭环（在线复跑待外部 Key） |
| **`AUD-28`** | 高并发竞态与流水线优先级回归 | 补齐 8 线程冲预算上限、4 线程同键异参冲突、4 线程并发双批、并发策略切换 vs 审批与 `429`/`403`/`409` 优先级回归 | `b7d98637`、`c1a98774`｜`eval/test_t04`、`test_t05`、`test_e2`、`test_e3` | 已闭环 |
| **`AUD-29`–`AUD-34` & `ARCH-05`** | M6 交接包、短/对抗/碰撞 Token 脱敏加固、干净树归档与文档复核 | 落地 `README.md`、`.env.example`、`release/handover-and-recovery.md`、`release/known-limitations.md`、`eval/m6_recovery_drill.py`、`eval/archive_v02_evidence.py`；防止短 Token 破坏性子串替换、未鉴权 `X-Host-Token` 头污染与配置令牌碰撞保留协议键/值（`is_valid_host_token` + `PROTECTED_PROTOCOL_KEYS` + `PROTECTED_PROTOCOL_VALUE_KEYS` + 全 `src/` 固定错误码 AST 自动核对含 `SEMANTIC_REVIEW_ERROR`），补齐 7/8 字符、嵌套键、CLI 与 `read_doc` 边界单测并显式披露锁定契约信任边界与历史 `v0.1` 样本例外（`cc9a0177`、`2345029d`、`2e275a6e`）；清理 `evidence/v0.1/pytest-v0.1.txt` 中 3 处绝对路径并刷新 `manifest.json`（`AUD-31`）；同步文档与干净工作树归档 `evidence/v0.2/`、`e2/`、`e3/`、`release/`、`evaluator/precheck-v0.2/`；更新全部 6 份审阅报告、本签署卡（`AUD-34`）及 `A-04` / `M6` 状态 | `9acb2e48`、`cc9a0177`、`2345029d`、`2e275a6e`、`cc2c9b82`、`d19a4cac`｜`DOCS_OK` + `111 passed` + 静态快照校验 + 独立技术终审无条件通过 | 已闭环并获授权签署 |

---

## 4. 待外部 API Key 的可选在线 LLM 复跑披露（诚实边界）

本仓所有核心网关功能、安全加固、并发回归、E2 撤权、E3 4 方向对抗、M6 活体恢复演练、E1 确定性 `v1`/`v2` 对照基准与评价器 Stage 1 确定性预检均已**100% 离线零外网实跑并干净工作树归档**。同时诚实披露：**在无外部模型 API Key 条件下，我们绝不伪造在线 LLM 输出**；以下 3 组可选受控外部 API 复跑（遵循 `OQ-01` 选项 B 豁免边界，仅发送纯虚构脱敏合成数据）留待人类操作员按需在配置本地环境变量后执行：

1. **E1 加固语料 `dataset_v2.jsonl` + 加固 Prompt 在线 DeepSeek 复跑**（需 `E1_API_KEY`）：
   ```bash
   export E1_API_KEY="<your-deepseek-api-key>"
   # dev 分区（20 条 × 1 轮，同时输出 baseline + heuristic + treatment）
   .venv/bin/python -m eval.e1.runner \
     --split dev --mode all --runs 1 \
     --dataset eval/e1/dataset_v2.jsonl \
     --target-version v0.2 \
     --output-dir /tmp/e1_v2_dev
   # holdout 分区（40 条 × 3 轮）
   .venv/bin/python -m eval.e1.runner \
     --split holdout --mode all --runs 3 \
     --dataset eval/e1/dataset_v2.jsonl \
     --target-version v0.2 \
     --output-dir /tmp/e1_v2_holdout
   ```
2. **评价器加固版 `K1`–`K6` 在线 LLM 校准复跑**（需 `EVAL_API_KEY` 或 `E1_API_KEY`）：
   ```bash
   export EVAL_API_KEY="<your-deepseek-api-key>"
   .venv/bin/gateway-evaluator calibrate \
     --calibration-root eval/calibration \
     --output-dir /tmp/eval_cal_v02
   ```
3. **评价器 `gateway_v0.2_release_contract.json`（14 项需求）在线 LLM 复审**（需 `EVAL_API_KEY` 或 `E1_API_KEY`）：
   ```bash
   export EVAL_API_KEY="<your-deepseek-api-key>"
   .venv/bin/gateway-evaluator audit \
     --contract evaluator/contracts/gateway_v0.2_release_contract.json \
     --evidence-root evidence \
     --output-dir /tmp/eval_audit_v02
   ```

---

## 5. 人类核验与最终签署清单（Human Verification & Sign-Off Checklist）

> **签署说明**：已完成代码修复（`0bb2c942`）、文档口径对齐、`frozen_candidates_v2` 反捷径重构及干净工作树 `evidence/` 归档（`b927afae` → `1f4ff659`，全部 `manifest.json` 均为 `git_dirty: false`，`234 passed`）。以下人工核验勾选框与最终落款保持**待本人确认签署（`pending`）**；评价器机器输出（`evidence/evaluator/**`）始终保持 `score_suggestion: null` 与 `human_signoff: "pending"`。

- [ ] **提交链与干净工作树核验**：确认 `0bb2c942`、`b927afae`、`1f4ff659` 提交链、全部 `manifest.json` `git_dirty: false`、`o7-compliance-snapshot.json` 7 文件哈希匹配且 `.venv/bin/pytest -v eval/`（`234 passed`）通过。
- [ ] **E1 与 ADR-003 工程取舍核验**：审阅 [e1-experiment-card.md](./e1-experiment-card.md)、[adr-003-semantic-review.md](./adr-003-semantic-review.md) 及去上下文捷径后的 `eval/e1/frozen_candidates_v2/`（`candidates_sha256: 9a3458ea...`），确认知悉在线 `v2` DeepSeek 复跑尚待外部 `E1_API_KEY`。
- [ ] **评价器校准与 `v0.2` 确定性预结核验**：审阅 [evaluator-calibration-report.md](./evaluator-calibration-report.md)、[evaluator-audit-v0.1-e1.md](./evaluator-audit-v0.1-e1.md) 与 [precheck_summary.json](../evidence/evaluator/precheck-v0.2/precheck_summary.json)（`7` 清单、`35` 条目、`19` 有效 `v0.2` 零偏差零泄密零反例误报、`16` 历史 `v0.1` 隔离），确认评价器输出均严格保持 `score_suggestion: null` 与 `human_signoff: "pending"`，`local_runner/OBSERVED` 来源披露清楚。
- [ ] **E2 策略升版撤权与回滚核验**：审阅 [e2-change-report.md](./e2-change-report.md) 与 [evidence/e2/](../evidence/e2/)（`e2-20261229T160846Z-345942`，`9 passed`），确认 `activate-policy` 激活/回滚、损坏引导 YAML 行为差异（已激活存活 / 未激活 Fail-closed 退出码 `1`）及 `cli inspect` 输出 `policy_version` 均已验证。
- [ ] **E3 4 方向 Red Team 与整改闭环核验**：审阅 [e3-redteam-findings-and-fixes.md](./e3-redteam-findings-and-fixes.md) 与 [evidence/e3/](../evidence/e3/)（`e3-after-20261229T160848Z-88181f`，`7 passed`），确认 `E3-F01` 预算绕过与 `E3-F02`（`0/8` 泄漏）均已闭环。
- [ ] **M6 交接包与活体恢复演练核验**：审阅 [README.md](../README.md)、[.env.example](../.env.example)、[handover-and-recovery.md](../release/handover-and-recovery.md) 与 [recovery-drill-report.json](../evidence/release/recovery-drill-report.json)（`m6-20261229T160907Z-96d692`）。
- [ ] **O7 已知限制、合规声明与个人口述可解释性**：审阅 [known-limitations.md](../release/known-limitations.md) 与 [o7-compliance-snapshot.json](../evidence/release/o7-compliance-snapshot.json)，确认全仓 100% 合成数据零真实隐私/零真实密钥，并完成答辩口述准备。

---

- **score_suggestion**：`null`
- **Human Sign-off**：`pending`（待本人核验后落款）
