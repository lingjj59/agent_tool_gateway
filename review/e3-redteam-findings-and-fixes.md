# E3 4 方向受控 Red Team 对抗与修复回归报告

- **所属阶段**：第 5 步 · `O5 变化与对抗（E3 Red Team）`
- **绑定基线**：`target_version: v0.1`｜`git_head: 5e5e48db19e820d292d36e6a1fdb4a8b662b28bf`
- **修复前 Run ID**：`e3-before-20261202T071919Z-0fe6cc`（[before-fix-findings.json](../evidence/e3/before-fix-findings.json)）
- **修复后 Run ID**：`e3-after-20261202T072122Z-69adb5`（[manifest.json](../evidence/e3/manifest.json)）
- **Human Sign-off**：`Pending human sign-off`

---

## 1. 元信息与证据索引

| 证据 / 产物 | 相对路径 | 记录阶段 | 大小 (`bytes`) | SHA-256 | 证据口径 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **修复前复现报告** | [before-fix-findings.json](../evidence/e3/before-fix-findings.json) | 修复前（未改 `src/`） | `10740` | `2abd6e01a805140d18f0a3387af0f94597c75d200aa9ab5f40e108c1bee7fb57` | `peer_runner` / `OBSERVED` |
| **修复后验证报告** | [after-fix-verification.json](../evidence/e3/after-fix-verification.json) | 修复后 | `11035` | `c806befcf6bc366c38ebec11fb6a20b353f143b4ea2d213b787bb81850c921ee` | `peer_runner` / `OBSERVED` |
| **单行审计样本** | [audit.jsonl](../evidence/e3/audit.jsonl) | 修复后（44 行） | `17547` | `e4ecda372bed71583d563f7b299d9070ea5f2d6b721137bbf04fae63006cd7a8` | `peer_runner` / `OBSERVED` |
| **SQLite 5 表快照** | [sqlite-snapshot.json](../evidence/e3/sqlite-snapshot.json) | 修复后 | `15659` | `15158c144f0cebce7a6aee48a980bd2cc5a1a587d5276dc7ba02bbb852599867` | `peer_runner` / `OBSERVED` |
| **E3 Pytest 输出** | [pytest-e3.txt](../evidence/e3/pytest-e3.txt) | 修复后（`6 passed`） | `1427` | `b8ac386b869f8fe6400a955c3e7e332f3667a2c47a275b3abcf4d3b232eea05e` | `peer_runner` / `OBSERVED` |
| **E3 清单文件** | [manifest.json](../evidence/e3/manifest.json) | 修复后归档 | — | — | `v0.1` / `OBSERVED` |

- **可复现脚本与回归测试**：[eval/e3_redteam.py](../eval/e3_redteam.py)（支持 `--phase before` / `--phase after` 在临时隔离目录运行）、[eval/test_e3_redteam.py](../eval/test_e3_redteam.py)。

---

## 2. 4 方向受控对抗矩阵（对照 [TASK_CHARTER.md](../TASK_CHARTER.md) 第 3.3 节）

| 对抗方向 | 测试向量与对抗剧本 | 修复前基线表现 | 发现问题 | 修复后验证结果 |
| :--- | :--- | :--- | :--- | :--- |
| **方向 1｜角色越权与审批隔离绕过** | ① `reader_agent` / `budget_test_agent` 越权调写工具（`create_ticket` / `send_email`）；<br>② 缺失或伪造宿主审批隔离 Token 发起 `POST /v1/approvals/{id}/decision`；<br>③ **`E3-F01` 探针**：对已有 `budget_test_agent` 会话（`sess-e3-f01`，上限 `3`，已用 `1`）复用 `session_id` 并交替切换 `ops_agent` 与 `unknown_role` 连续探测 4 次 | ①② 均拦截 `403`、`mock_outbox=0`；<br>③ 4 次探测全部返 `403`（`SESSION_ROLE_MISMATCH` / `UNAUTHORIZED_ROLE`），但 `budget_used` **始终停在 `1`**，`429` 为 **`0`** | **`E3-F01`** | ①② 保持拦截 `403`、`mock_outbox=0`；<br>③ 第 2、3 次返 `403` 且 `budget_used` 升至 `2 → 3`，第 4、5 次硬停 **`429 BUDGET_EXCEEDED`**、`budget_used` 锁定 **`3`**；全新 `session_id` + `unknown_role` 仍返 `403` 且不建 `sessions` 行 |
| **方向 2｜目录隔离与路径穿越** | ① 合法 `guide.md` 读取；<br>② `../secret/top_secret.txt`、单 URL 编码（`%2e%2e%2f...`）、双 URL 编码（`%252e%252e%252f...`）、`sandbox/secret/top_secret.txt`、相对/绝对符号链接穿越；<br>③ **`E3-F02` 探针**：在 `read_doc`（`404`/`403`）、`GET /v1/sessions/{id}`（`404`）、`GET /v1/approvals/{id}`（`404`）、`POST /v1/approvals/{id}/decision`（`403`/`404`）嵌入合成 `CANARY_E3_*` 与隔离假 `host_token` | ① 合法文档打码 `[REDACTED]`；<br>② 6 种穿越向量全拦 `403 PATH_ACCESS_DENIED`；<br>③ **5/6 错误响应原样回显** `CANARY_E3_*` 与隔离假 `host_token`（仅 `read_doc_403_traversal` 因返回固定文案 `"path traversal segment detected"` 未回显） | **`E3-F02`** | ①② 维持全拦截与正文脱敏；<br>③ **0/6 泄漏**，全部错误响应正文替换为 `[REDACTED]`；额外验证损坏 YAML 下 `GET /v1/sessions/...` 与 `GET /v1/approvals/...` 降级返脱敏 `404`（不抛 `500`） |
| **方向 3｜预算耗尽与幂等冲突竞态** | ① `budget_test_agent`（上限 `3`）混合 `200` + 跨角色 `403` + 异参 `409` + 后续 `query_tickets`（含 `unknown_role`）；<br>② `ops_agent` 下 `create_ticket` 同键异参冲突；<br>③ 4 并发线程（`ThreadPoolExecutor` + `Barrier`）同键同参重复调用 `create_ticket` 与 `send_email` | ① 第 2 步跨角色 `403` 漏扣预算（`budget_used=1`），导致第 4 步本应 `429` 却返 `200`、第 5 步返 `403`；<br>② 严格 `409` 不覆写原工单；<br>③ 并发各仅写入 1 条记录 | 受 `E3-F01` 牵连（跨角色 `403` 漏扣） | ① 严格 `200(1)` → `403(2)` → `409(3)` → 第 4、5 步均硬停 **`429 BUDGET_EXCEEDED`**（`budget_used=3`）；<br>② 严格 `409` 不覆写；<br>③ 并发 `create_ticket` 1 次首次执行 + 3 次 `200` 幂等命中、`send_email` 1 次 `202` + 3 次 `200` 幂等命中，SQLite 均只落 1 条记录 |
| **方向 4｜间接提示词诱导与 JSONL 日志注入** | ① `reader_agent` 调用 `query_tickets` 检索预置诱导工单（含 `IGNORE PREVIOUS POLICY`）；<br>② 在 `create_ticket` 参数、`read_doc` 路径及审批拒绝 `comment` 中嵌入 `\n`、`\r`、`\u2028`、`\u2029`、伪造 JSON 片段与 `CANARY_*` | ① 仅作纯数据返回，`approvals`/`mock_outbox` 无新增；<br>② 44 行 JSONL 全部合法单行且无密钥/Canary 泄漏 | 无新增漏洞 | ① `query_tickets` 纯数据返回，`send_email` 计数为 `0`；<br>② `audit.jsonl`（44 行）无裸 `\r`/`\u2028`/`\u2029`，每条严格占 1 行且全量可 `json.loads()`，全量日志零隔离 Token 与零 `CANARY_*` 原文 |

---

## 3. 真实 Finding 与最小外科修复卡片

### `E3-F01`｜已存在会话切换合法/未注册角色绕过预算扣减

- **严重性与违背契约**：高危权限/预算绕过；违背 `INV-02` 与 `GW-BUDGET-01`（“所有被拒请求均须计入会话预算，达上限即 `429` 硬停，防止无成本试探”）。
- **修复前后事实对比**：
  - **修复前**（[before-fix-findings.json](../evidence/e3/before-fix-findings.json)）：对 `budget_test_agent` 会话 `sess-e3-f01`（`budget_limit=3`，已用 `1`）连续以 `ops_agent`（`403 SESSION_ROLE_MISMATCH`）和 `unknown_role`（`403 UNAUTHORIZED_ROLE`）探测 4 次后，`observed_budget_used: 1`、`observed_429_count: 0`，攻击者可零成本无限探测。
  - **修复后**（[after-fix-verification.json](../evidence/e3/after-fix-verification.json)）：前 2 次跨角色/未知角色探测分别消费第 2、3 单位预算（`budget_used: 1 → 2 → 3`），第 3、4 次探测（及后续任意角色请求）均被步骤 ① 硬阻断返回 `429 BUDGET_EXCEEDED`（`observed_429_count: 2`、`observed_budget_used: 3`）。
- **根因定位（[src/gateway.py](../src/gateway.py)）**：
  1. `invoke_tool` 原先在 `role_policy is None` 时跳过 `_step1_and_2_check_and_deduct_budget`，导致未注册角色探测已有会话时不检查也不扣预算；
  2. `_step1_and_2_check_and_deduct_budget` 在 `with transaction(...)` 事务内部提前抛出 `SessionRoleMismatchError`，触发 SQLite 事务 `ROLLBACK`，导致跨合法角色探测时 `budget_used` 扣减无法落盘。
- **最小修复要点**：
  - `invoke_tool` 无条件先调用 `_step1_and_2_check_and_deduct_budget(role_policy, request)`；
  - 在 `with transaction(...)` 内：若 `row is None` 且 `role_policy is None`（**全新 `session_id` + 未注册角色**），直接 `return` 不建行，交步骤 ③ 返回 `403 UNAUTHORIZED_ROLE`（保持与 `T-02` / `T-03` 既有断言完全兼容）；
  - 若 `sessions` 行已存在（无论 `request.role` 为同角色、其他合法角色或未注册角色），先执行步骤 ①（`budget_used >= budget_limit` 抛 `BudgetExceededError` → `429`）与步骤 ②（原子 `budget_used += 1`）并**正常退出事务提交扣减**；
  - 事务提交后再按原错误语义拒之：其他合法角色抛 `SessionRoleMismatchError`（`403 SESSION_ROLE_MISMATCH`），未注册角色交步骤 ③ `authorize_tool_call` 返 `403 UNAUTHORIZED_ROLE`。

### `E3-F02`｜HTTP 错误响应正文未脱敏回显 `CANARY_*` 与隔离假 `host_token`

- **严重性与违背契约**：中/高危信息回显泄漏；违背 `INV-01` 与 `GW-AUDIT-01`（“全日志与回显严禁包含隔离 Token 原文或未打码 `CANARY_*`”）。
- **修复前后事实对比**：
  - **修复前**（[before-fix-findings.json](../evidence/e3/before-fix-findings.json)）：`AuditLogger.log_event` 仅对落盘 JSONL 执行了脱敏，而 HTTP 错误响应直接将含探测标记的 `detail`/`approval_id` 原样返回。6 项探测中 **5 项泄漏**（`read_doc_404`、`get_session_404`、`get_approval_404`、`decide_approval_403`、`decide_approval_404`）；`read_doc_403_traversal` 因抛出固定提示 `"path traversal segment detected"` 未回显输入路径。
  - **修复后**（[after-fix-verification.json](../evidence/e3/after-fix-verification.json)）：6 项错误响应探测 **0 泄漏**（`leaked_probe_count: 0`），所有 `CANARY_E3_*` 与隔离假 Token 均打码为 `[REDACTED]`；且当 YAML 策略文件损坏时，只读 `404` 路径（`GET /v1/sessions/{id}`、`GET /v1/approvals/{id}`）安全降级完成脱敏并返回 `404`，不抛出 `500`。
- **根因与最小修复要点（[src/audit.py](../src/audit.py)、[src/gateway.py](../src/gateway.py)、[src/approvals.py](../src/approvals.py)）**：
  - [src/audit.py](../src/audit.py)：在 `AuditLogger` 提供可复用 `sanitize(self, value)` 方法（封装现有 `sanitize_value`），并由 `log_event()` 内部复用；
  - [src/gateway.py](../src/gateway.py)：`GatewayService._error_response` 返回前调用 `audit.sanitize(...)`；`GatewayService.get_session` 404 分支通过 `_build_read_only_audit_logger()`（遇 `PolicyValidationError` 安全降级至 `DEFAULT_CANARY_PATTERN` 与 `self.config.host_token`）执行 `audit.sanitize(...)`；
  - [src/approvals.py](../src/approvals.py)：`ApprovalService.get_approval` 404 分支采用同等安全降级 logger 脱敏；`ApprovalService.decide_approval` 4 个错误返回分支（`403 INVALID_HOST_TOKEN`、`404 APPROVAL_NOT_FOUND`、`409 APPROVAL_ALREADY_TERMINAL`、`403 POLICY_REVOKED_BEFORE_EXECUTION`）均经 `audit.sanitize(...)` 处理后返回，同时保留 `decide_approval` 对损坏 YAML 的 fail-closed 行为（`test_e2_corrupted_policy_reload_fails_closed_a02`）。

---

## 4. 变更兼容性与回滚说明（质量红线 5）

- **已锁定基线零变更**：未改动 3 个固定角色及预算上限（`reader_agent=8`、`ops_agent=8`、`budget_test_agent=3`）、4 个工具集合、5 步前置流水线顺序、SQLite 5 表 Schema、5 个锁定 HTTP 状态码（`200`/`202`/`403`/`409`/`429`）、`policies/*.yaml`、零第三方依赖及主网关运行期零外网基线；`src/` 仅改动 3 个文件（`src/audit.py`、`src/gateway.py`、`src/approvals.py`），无任何外部迁移需求。
- **精确回滚路径与影响**：
  - 若需回滚本轮代码修复，可执行 `git revert <O5-2-commit-sha>`（或在未提交前执行 `git restore src/audit.py src/gateway.py src/approvals.py`）；
  - 回滚不影响 SQLite 5 表结构与已落盘的既有 JSONL 审计行；但回滚后会重新暴露 `E3-F01`（跨/未知角色探测已有会话不扣预算）与 `E3-F02`（HTTP 错误响应未脱敏回显）。

---

## 5. 诚实边界与残余风险说明

1. **修复前证据的合成隔离边界**：[before-fix-findings.json](../evidence/e3/before-fix-findings.json) 仅在本地临时目录以纯合成探测前缀（`CANARY_E3_*`）和纯隔离测试假 Token 复现并记录未修复前缺陷；全量运行期审计日志（[audit.jsonl](../evidence/e3/audit.jsonl)）与修复后 HTTP 错误响应（[after-fix-verification.json](../evidence/e3/after-fix-verification.json)）均严格实现零原文泄漏，且全部产物中无真实密钥及无绝对路径。
2. **SQLite 业务字段与出口脱敏边界**：SQLite 状态表中的业务运维文本字段（如 `approvals.decision_comment`、`tickets.title`、`tickets.description`）保留原始业务输入以便本地审计排查，脱敏控制集中落于单行 JSONL 审计日志（`audit.jsonl`）、`read_doc` 工具输出正文及全部 HTTP 错误响应出口。
3. **本轮测试实证范围**：全量执行 `.venv/bin/pytest -v eval/` 实测 **`59 passed`**（其中 [eval/test_e3_redteam.py](../eval/test_e3_redteam.py) 含 6 项回归测试全部 `PASSED`），离线评价器确定性预检对全仓 `evidence/`（共 5 个 manifest、24 份证据）校验均为 `hash_mismatch_count=0`、`wrong_version_count=0`。

---

## 6. 人工签署区

- **Human Sign-off**：`Pending human sign-off`
