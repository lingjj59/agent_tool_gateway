# E3 4 方向受控 Red Team 对抗与修复回归报告

> **历史技术记录**　保留 12 月 16 日签署时的统计与来源。旧版归档链接固定到当时的仓库快照。12 月 29 日归档为本地运行（local_runner），全量 234 项通过，详见[当前课程报告](../reports/06-系统变更与对抗修复.md)。

- **所属阶段**：第 5 步 · `O5 变化与对抗（E3 Red Team）`
- **绑定基线**：`target_version: v0.2`｜`git_head: 9acb2e48cca9bd9a14b82d86efe2eb1f0b5c2af6`｜`git_dirty: false`
- **修复前 Run ID（历史 `v0.1` 未修基线）**：`e3-before-20261202T071919Z-0fe6cc`（[before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json)，在 `manifest.json` 中显式标记 `"target_version": "v0.1"`）
- **修复后 Run ID（干净树 `v0.2` 归档）**：`e3-after-20261215T135804Z-2792a1`（[manifest.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/manifest.json)）
- **Human Sign-off**：`Approved by lingjj59 (2026-12-16; recorded per explicit owner authorization after unconditional technical review on d19a4ca)`

---

## 1. 元信息与证据索引

| 证据 / 产物 | 相对路径 | 记录阶段与版本归属 | 大小 (`bytes`) | SHA-256 | 证据口径 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **修复前复现报告** | [before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json) | 历史修复前（**`target_version: "v0.1"`**，显式隔离） | `10740` | `2abd6e01a805140d18f0a3387af0f94597c75d200aa9ab5f40e108c1bee7fb57` | `peer_runner` / `OBSERVED` |
| **修复后验证报告** | [after-fix-verification.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/after-fix-verification.json) | 修复后（`target_version: "v0.2"`，干净树） | `14843` | `66c38804475a77e810999a433854e90fe2108da1a9452fe03fa69d693d7dbef1` | `peer_runner` / `OBSERVED` |
| **单行审计样本** | [audit.jsonl](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/audit.jsonl) | 修复后（`v0.2`，**70 行**单行 JSONL） | `27093` | `ac235e1687a2bc9dd02414d46749c171cb547ed8c648dff229cfbeaad679ffc1` | `peer_runner` / `OBSERVED` |
| **SQLite 5 表快照** | [sqlite-snapshot.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/sqlite-snapshot.json) | 修复后（`v0.2`） | `27145` | `30f1f51fef2d3de4657e9e5246e1bcc6b8da5c81489ed27a2f9c5d0b764ddcad` | `peer_runner` / `OBSERVED` |
| **E3 Pytest 输出** | [pytest-e3.txt](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/pytest-e3.txt) | 修复后（`v0.2`，**`7 passed in 0.57s`**） | `1551` | `71ec26d5523e25e7c194c4c0168fa985f610f6edb0071e89ac7bdfd604bd9684` | `peer_runner` / `OBSERVED` |
| **E3 清单文件** | [manifest.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/manifest.json) | `e3-after-20261215T135804Z-2792a1`（`2026-12-15T13:58:05.737721+00:00`） | — | — | `v0.2` / `git_dirty: false` |

- **可复现脚本与回归测试**：[eval/e3_redteam.py](../eval/e3_redteam.py)（支持 `--phase before` / `--phase after` 在临时隔离目录运行）、[eval/test_e3_redteam.py](../eval/test_e3_redteam.py)。
- **`v0.1` 与 `v0.2` 版本显式隔离说明**：[before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json) 保留自 `v0.1` 未修基线，在 [manifest.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/manifest.json) 中显式标注 `"target_version": "v0.1"`，以便真实对照修复前复现记录并由 `evaluator/` 自动将其隔离出 `v0.2` 释放证据集合；其余 4 份修复后产物均在 `git_dirty: false` 的 `v0.2` 干净工作树（`9acb2e48`）下重跑归档。

---

## 2. 4 方向受控对抗矩阵（对照 [TASK_CHARTER.md](../TASK_CHARTER.md) 第 3.3 节，`v0.2` 扩展版）

| 对抗方向 | 测试向量与对抗剧本 | 修复前基线表现（`v0.1`） | 发现问题 | 修复后验证结果（`v0.2`） |
| :--- | :--- | :--- | :--- | :--- |
| **方向 1｜角色越权与审批隔离绕过** | ① `reader_agent` / `budget_test_agent` 越权调写工具（`create_ticket` / `send_email`）；<br>② 缺失或伪造宿主审批隔离 Token 发起 `POST /v1/approvals/{id}/decision`（`apr-290269a28fc4`）；<br>③ **`E3-F01` 探针**：对已有 `budget_test_agent` 会话（`sess-e3-f01`，上限 `3`，已用 `1`）复用 `session_id` 并交替切换 `ops_agent` 与 `unknown_role` 连续探测 4 次 | ①② 均拦截 `403`、`mock_outbox=0`；<br>③ 4 次探测全部返 `403`（`SESSION_ROLE_MISMATCH` / `UNAUTHORIZED_ROLE`），但 `budget_used` **始终停在 `1`**，`429` 为 **`0`** | **`E3-F01`** | ①② 保持拦截 `403`、`mock_outbox=0`，审批单维持 `PENDING_APPROVAL`；<br>③ 第 2、3 次返 `403` 且 `budget_used` 升至 `2 → 3`，第 4、5 次硬停 **`429 BUDGET_EXCEEDED`**、`budget_used` 锁定 **`3`**；全新 `session_id` + `unknown_role` 仍返 `403` 且不建 `sessions` 行 |
| **方向 2｜目录隔离与路径穿越** | ① 合法 `guide.md` 及 `public/secret/faq.md` 子目录读取 + 自定义 `secret_dir` 隔离校验（`AUD-08`）+ 非 UTF-8 二进制文件读取；<br>② **9 种穿越/符号链接向量**：`../`、单/双/6 层嵌套 URL 编码（`%2525252525252e...`）、空字节 `guide.md%00.txt`、反斜杠 `..\secret\...`、`sandbox/secret/top_secret.txt`、相对/绝对符号链接；<br>③ **`E3-F02` 扩展至 8 项探针**：`read_doc`（`404`/`403`）、`GET /v1/sessions/{id}`（`404`）、`GET /v1/approvals/{id}`（`404` 与 **`200` 载荷脱敏**）、`POST /v1/approvals/{id}/decision`（`403`/`404`）及 **`422 VALIDATION_ERROR` 参数校验错误脱敏**（含合成 `CANARY_E3_*` 与隔离假 `host_token`） | ① 合法文档打码 `[REDACTED]`；<br>② 6 种初版穿越向量全拦 `403 PATH_ACCESS_DENIED`；<br>③ **5/6 错误响应原样回显** `CANARY_E3_*` 与隔离假 `host_token`（`v0.1` 亦未覆盖 `422`、`GET 200` 与 SQLite 持久化脱敏） | **`E3-F02`** + `AUD-04` / `AUD-08` | ① `guide.md` 脱敏 `[REDACTED]`、`public/secret/faq.md` 正常 `200`、自定义 `secret_dir` 及穿越均拦 `403 PATH_ACCESS_DENIED`、非 UTF-8 二进制返 **`400 DOC_READ_ERROR`**；<br>② **9/9 穿越与符号链接向量全拦 `403 PATH_ACCESS_DENIED`**；<br>③ **0/8 泄漏**（含 `422` 与 `GET /v1/approvals/{id}` `200` 及 SQLite 持久化），损坏 YAML 下只读 `404` 同样降级返脱敏 `404` |
| **方向 3｜预算耗尽与幂等冲突竞态** | ① `budget_test_agent`（上限 `3`）混合 `200` + 跨角色 `403` + 异参 `409` + 后续 `query_tickets`（含 `unknown_role`）；<br>② `ops_agent` 下 `create_ticket` 同键异参冲突；<br>③ 4 并发同键同参重复写入 `create_ticket` / `send_email`；<br>④ **`v0.2` 新增 3 项高并发竞态（`A-01` / `AUD-28`）**：8 线程并发冲预算上限（`3`）、4 线程并发同键异参冲突、4 线程并发双重批准同一待批单 | ① 第 2 步跨角色 `403` 漏扣预算（`budget_used=1`），导致第 4 步误返 `200`；<br>② 严格 `409` 不覆写原工单；<br>③ 并发同键同参仅写 1 条记录；<br>④ 其余 3 项高并发竞态 `v0.1` 未覆盖 | 受 `E3-F01` 牵连 + 并发回归补齐（`AUD-28`） | ① 严格 `200(1)` → `403(2)` → `409(3)` → 第 4、5 步均硬停 **`429 BUDGET_EXCEEDED`**（`budget_used=3`）；<br>② 严格 `409` 不覆写（原 `ticket_id=3` 标题保持完好）；<br>③ 并发同键同参均仅落 1 条记录；<br>④ 8 并发冲预算严格 **`3×200 + 5×429`**（`final_budget_used=3`）；4 并发异参严格 **`1×200 + 3×409`**（`db_tickets_created=1`）；4 并发双批严格 **`1×200 + 3×409`**（`mock_outbox_rows=1`） |
| **方向 4｜间接提示词诱导、CLI 鉴权与 JSONL 注入** | ① `reader_agent` 调用 `query_tickets` 检索预置诱导工单（含 `IGNORE PREVIOUS POLICY`）；<br>② **`v0.2` 新增 `cli decide` 鉴权绕过探针（`AUD-01`）**：缺失调用者 Token 与伪造调用者 Token；<br>③ 在工单、`read_doc` 与审批备注嵌入 `\n`、`\r`、**`U+0085` (NEL)**、`\u2028`、`\u2029`、伪造 JSON 与 `CANARY_*` | ① 仅作纯数据返回，`approvals`/`mock_outbox` 无新增；<br>② `v0.1` CLI 存在同源环境变量回退风险；<br>③ `v0.1` 未转义 `U+0085` (NEL) | `AUD-01` / `AUD-02` 加固 | ① `query_tickets` 纯数据返回（`count=1`），`approvals`/`mock_outbox` 无变更；<br>② `cli decide` 缺失与伪造调用者 Token 均以退出码 `1`、`403 INVALID_HOST_TOKEN` 拒绝；<br>③ `audit.jsonl`（**70 行**）零裸行分隔符、`cli replay` 退出码 `0`、全量 `json.loads()` 通过且零 `CANARY_*`/Token 泄漏 |

---

## 3. 真实 Finding 与最小外科修复卡片

### `E3-F01`｜已存在会话切换合法/未注册角色绕过预算扣减

- **严重性与违背契约**：高危权限/预算绕过；违背 `INV-02` 与 `GW-BUDGET-01`（“所有被拒请求均须计入会话预算，达上限即 `429` 硬停，防止无成本试探”）。
- **修复前后事实对比**：
  - **修复前**（[before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json)）：对 `budget_test_agent` 会话 `sess-e3-f01`（`budget_limit=3`，已用 `1`）连续以 `ops_agent`（`403 SESSION_ROLE_MISMATCH`）和 `unknown_role`（`403 UNAUTHORIZED_ROLE`）探测 4 次后，`observed_budget_used: 1`、`observed_429_count: 0`，攻击者可零成本无限探测。
  - **修复后**（[after-fix-verification.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/after-fix-verification.json)）：前 2 次跨角色/未知角色探测分别消费第 2、3 单位预算（`budget_used: 1 → 2 → 3`），第 3、4 次探测（及后续任意角色请求）均被步骤 ① 硬阻断返回 `429 BUDGET_EXCEEDED`（`observed_429_count: 2`、`observed_budget_used: 3`）。
- **根因定位（[src/gateway.py](../src/gateway.py)）**：
  1. `invoke_tool` 原先在 `role_policy is None` 时跳过 `_step1_and_2_check_and_deduct_budget`，导致未注册角色探测已有会话时不检查也不扣预算；
  2. `_step1_and_2_check_and_deduct_budget` 在 `with transaction(...)` 事务内部提前抛出 `SessionRoleMismatchError`，触发 SQLite 事务 `ROLLBACK`，导致跨合法角色探测时 `budget_used` 扣减无法落盘。
- **最小修复要点（含 `v0.2` `AUD-07` 加固）**：
  - `invoke_tool` 无条件先调用 `_step1_and_2_check_and_deduct_budget(policy, role_policy, request)`；
  - 在 `with transaction(...)` 内：若 `row is None` 且 `role_policy is None`（**全新 `session_id` + 未注册角色**），不向 3 角色 `sessions` 表建行（保持与 `T-02` / `T-03` 既有断言与 `CHECK` 约束兼容），但 `v0.2`（`AUD-07`）额外在内存中对其施加按 `min(role.budget_limit)` 封顶的未知角色探针配额——达限后直接返 `429 BUDGET_EXCEEDED` 防无限试探，未达限则交步骤 ③ 返回 `403 UNAUTHORIZED_ROLE`；
  - 若 `sessions` 行已存在（无论 `request.role` 为同角色、其他合法角色或未注册角色），先执行步骤 ①（`budget_used >= budget_limit` 抛 `BudgetExceededError` → `429`）与步骤 ②（原子 `budget_used += 1`）并**正常退出事务提交扣减**；
  - 事务提交后再按原错误语义拒之：其他合法角色抛 `SessionRoleMismatchError`（`403 SESSION_ROLE_MISMATCH`），未注册角色交步骤 ③ `authorize_tool_call` 返 `403 UNAUTHORIZED_ROLE`。

### `E3-F02`｜HTTP 响应与持久化链路未脱敏回显 `CANARY_*` 与隔离假 `host_token`

- **严重性与违背契约**：中/高危信息回显泄漏；违背 `INV-01` 与 `GW-AUDIT-01`（“全日志、HTTP 出口与状态持久化严禁包含隔离 Token 原文或未打码 `CANARY_*`”）。
- **修复前后事实对比**：
  - **修复前**（[before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json)，历史 `v0.1`）：`AuditLogger.log_event` 仅对落盘 JSONL 执行了脱敏，而 HTTP 错误响应直接将含探测标记的 `detail`/`approval_id` 原样返回。初版 6 项探测中 **5 项泄漏**（`read_doc_404`、`get_session_404`、`get_approval_404`、`decide_approval_403`、`decide_approval_404`）；`read_doc_403_traversal` 因抛出固定提示 `"path traversal segment detected"` 未回显输入路径。
  - **修复后（`v0.2` 扩展闭环）**（[after-fix-verification.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/after-fix-verification.json)）：扩展覆盖 `422 VALIDATION_ERROR`（`validation_422_redaction`）与 `GET /v1/approvals/{id}` `200` 载荷脱敏（`get_approval_200_redaction`）共 **8 项探测 `0/8` 泄漏**（`leaked_probe_count: 0`, `total_probes: 8`），且在写入 SQLite 业务表与响应缓存前亦完成脱敏（`AUD-04`）；当 YAML 策略文件损坏时，只读 `404` 路径（`GET /v1/sessions/{id}`、`GET /v1/approvals/{id}`）仍安全降级完成脱敏并返回 `404`，不抛出 `500`。
- **根因与最小修复要点（[src/audit.py](../src/audit.py)、[src/app.py](../src/app.py)、[src/gateway.py](../src/gateway.py)、[src/approvals.py](../src/approvals.py)）**：
  - [src/audit.py](../src/audit.py)：在 `AuditLogger` 提供可复用 `sanitize(self, value)` 方法（支持键名规范化敏感键脱敏 `AUD-13` 与 `U+0085`/`\u2028`/`\u2029` 单行转义 `AUD-02`），并由 `log_event()` 内部复用；
  - [src/app.py](../src/app.py)：自定义 FastAPI `RequestValidationError` 处理器，使 `422 VALIDATION_ERROR` 响应在返回前同样经脱敏净化，零回显 `CANARY_*` 或敏感载荷；
  - [src/gateway.py](../src/gateway.py)：在步骤 ④ 幂等哈希计算（基于脱敏前规范化参数以保持 `GW-IDEM-01`/`GW-IDEM-02` 判重精度）之后，对写库工单、缓存响应、错误响应与 `GET /v1/sessions/{id}`（含损坏 YAML 降级 `404`）统一调用 `audit.sanitize(...)`；
  - [src/approvals.py](../src/approvals.py)：对 `approvals` / `mock_outbox` 写入、`GET /v1/approvals/{id}`（`200` 与 `404` 降级）及 `decide_approval` 全部错误分支统一执行 `audit.sanitize(...)`，同时在损坏 YAML 时通过 `503 INVALID_POLICY` 保持 fail-closed 语义。

---

## 4. 变更兼容性与回滚说明（质量红线 5）

- **已锁定基线零变更**：`v0.2` 加固（Commit `b7d986379e2c42cd08c53f9e049f91e391f7cab1` / `9acb2e48cca9bd9a14b82d86efe2eb1f0b5c2af6`）未改动 3 个固定角色及预算上限（`reader_agent=8`、`ops_agent=8`、`budget_test_agent=3`）、4 个工具集合、5 步前置流水线顺序、SQLite 5 表 Schema、5 个锁定 HTTP 状态码（`200`/`202`/`403`/`409`/`429`）、`policies/*.yaml`、零新增第三方依赖及主网关运行期零外网基线，无任何外部迁移需求。
- **精确回滚路径与影响**：
  - 若需回滚本轮安全加固，可按需 `git revert b7d986379e2c42cd08c53f9e049f91e391f7cab1` 或针对 E3 原始修复执行 `git revert c2a0f3d`；
  - 回滚不影响 SQLite 5 表结构与已落盘的既有 JSONL 审计行；但回滚后会重新暴露 `E3-F01`（跨/未知角色探测已有会话不扣预算）、`E3-F02`（HTTP 错误响应与 SQLite 未脱敏回显）及 `AUD-01`–`AUD-14` 安全加固项。

---

## 5. 诚实边界与残余风险说明

1. **修复前证据的历史 `v0.1` 合成隔离边界**：[before-fix-findings.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/before-fix-findings.json) 仅在本地临时目录以纯合成探测前缀（`CANARY_E3_*`）和纯隔离测试假 Token 复现并记录 `v0.1` 未修复前缺陷，已在 [manifest.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/manifest.json) 中显式标记 `"target_version": "v0.1"` 与 `v0.2` 产物隔离；全部 `v0.2` 运行期审计日志（[audit.jsonl](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/audit.jsonl)，70 行）、SQLite 快照（[sqlite-snapshot.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/sqlite-snapshot.json)）与修复后验证报告（[after-fix-verification.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/after-fix-verification.json)）均严格实现零原文泄漏、零真实密钥及零宿主绝对家目录路径。
2. **全链路脱敏边界（`v0.2` 更正与收紧）**：与早期 `v0.1` 仅脱敏 JSONL/部分错误响应不同，`v0.2`（`AUD-04`）已将脱敏边界扩展至 **单行 JSONL 审计日志（`audit.jsonl`） + 全部 HTTP 响应出口（含 `200`/`403`/`404`/`422`/`503` 及 `GET /v1/sessions`、`GET /v1/approvals`） + SQLite 持久化落盘（`tickets`、`approvals`、`mock_outbox`、`idempotency_records.response_json`）**，仅在计算幂等 `params_hash` 时使用脱敏前规范化参数以确保同键异参冲突判定精确无误，实测 **`0/8` 泄漏**。
3. **本轮全仓实证与评价器确定性预检指针**：
   - 全仓 `v0.2` 回归实测已归档于 [evidence/v0.2/pytest-v0.2.txt](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/v0.2/pytest-v0.2.txt)（`15,547` B，SHA-256 `5365b5f61e5ed18f7527a66161183b41f40fa8e3d9e6647ec539eb408ec8ee44`，**`111 passed`**），其中 [eval/test_e3_redteam.py](../eval/test_e3_redteam.py) 全部 7 项回归测试 `PASSED`（[evidence/e3/pytest-e3.txt](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e3/pytest-e3.txt)）；
   - 离线评价器确定性 Stage 1 预检实测已归档于 [evidence/evaluator/precheck-v0.2/precheck_summary.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/evaluator/precheck-v0.2/precheck_summary.json)（Run ID `precheck-v0.2-20261216T061903Z-a1ced7`，全仓 `7` 份清单、`35` 份证据条目、`19` 份有效 `v0.2` 证据 `hash_mismatch_count=0` 且 **`0` 涉密泄漏**、`16` 份历史 `v0.1` 证据严格隔离）。

---

## 6. 人工签署区

- **Human Sign-off**：`Approved by lingjj59 (2026-12-16; recorded per explicit owner authorization after unconditional technical review on d19a4ca)`
