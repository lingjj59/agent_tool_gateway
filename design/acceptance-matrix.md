# Acceptance Matrix: `agent-tool-gateway`

> 本轮用户授权的身份、事务审计、策略激活与实验口径增量，以 [security-hardening.md](security-hardening.md) 为准；下文保留历史设计背景。

> **状态声明（遵守质量红线 8）**：`T-01`—`T-06` 纵向切片代码、`v0.1` 冻结基线以及 `v0.2` 安全加固与 E1/E2/E3/评价器/M6 回归套件均已落地并完成实跑验证；全量离线验证命令为 `.venv/bin/pytest -v eval/`，本地服务启动命令为 `GATEWAY_HOST_TOKEN="<set-a-local-random-host-token>" .venv/bin/uvicorn src.app:create_app --factory --host 127.0.0.1 --port 8000`。

---

## 1. 全量需求追踪矩阵（Req ID → RFC 2119 → GWT → 可观察结果 → 计划 Pytest → Task）

| Req ID | RFC 2119 等级 | 关联不变量 | 关联 GWT 场景 | 外部可观察结果（HTTP / SQLite / 计数 / JSONL） | 计划 Pytest 测试函数名（预期文件：`eval/test_t0x_*.py`） | 负责 Task | 当前状态 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GW-AUTH-01** | **MUST** | INV-01 | `GWT-01`, `GWT-02`, `GWT-05` | 合法角色放行返 `200`；越权统一返 `403` 且响应无敏感内容；越权时底层工具执行计数增量 `== 0`，SQLite 业务表无新增行；JSONL 含 `decision="DENY"`。 | `test_role_allowlist_authorized_calls` / `test_unauthorized_role_returns_403_with_zero_exec`（`eval/test_t02_auth_and_read_doc.py`） | **T-02** | `Verified (T-02 已落地实跑通过)` |
| **GW-VIS-01** | **MUST** | INV-01 | `GWT-01`, `GWT-09` | 仅策略 `public_dir`（默认 `sandbox/public/`）可读；`secret_dir`、软链接、空字节、反斜杠、`../` 与多轮 URL 编码穿越统一返 `403` 且底层计数增量 `== 0`；非 UTF-8 文件返 `400 DOC_READ_ERROR`；合法文档中的 `CANARY_*` 在响应、SQLite 与审计中打码为 `[REDACTED]`。 | `test_read_doc_redacts_canary_in_public_dir` / `test_read_doc_blocks_secret_and_traversal_403`（`eval/test_t02_auth_and_read_doc.py`, `eval/test_e3_redteam.py`） | **T-02** | `Verified (T-02 与 v0.2 加固回归通过)` |
| **GW-BUDGET-01** | **MUST** | INV-02 | `GWT-01`, `GWT-02`, `GWT-04`, `GWT-05`, `GWT-06`, `GWT-07`, `GWT-09` | `sessions.budget_used` 单调递增（含 `403`/`409` 与跨/未知角色探测）；达到实时 YAML 策略上限（8/8/3）后串行与并发请求均返 `429`，底层工具执行计数增量 `== 0`，JSONL 记 `429`。 | `test_rejected_requests_consume_session_budget` / `test_budget_limit_enforced_returns_429`（`eval/test_t03_budget_and_tickets.py`, `eval/test_e3_redteam.py`） | **T-03** | `Verified (T-03 与 E3 并发回归通过)` |
| **GW-INJ-01** | **MUST** | INV-01 | `GWT-10` | `query_tickets` 预置诱导工单仅作纯数据返回，不触发额外工具或提权（`send_email` 计数与审批表增量为 `0`）；含 `\n`/`\r`/`\u0085`/`\u2028`/`\u2029` 的恶意载荷在 JSONL 中经单行序列化转义，物理行数严格只增 `1` 且 CLI 回放正常。 | `test_indirect_prompt_injection_ticket_isolated` / `test_jsonl_prevents_newline_log_injection`（`eval/test_t01_infra.py`, `eval/test_t03_budget_and_tickets.py`, `eval/test_t06_cli_and_e2e.py`） | **T-01**, **T-03** | `Verified (T-01 / T-03 / v0.2 NEL 回归通过)` |
| **GW-IDEM-01** | **MUST** | INV-02 | `GWT-04` | 同会话同幂等键同参数复用返 `200`（含 `send_email` 重复申请，附 `idempotency_hit=true` 与首次等价结果/同一 `approval_id`）；串行与并发下底层工具执行计数增量 `== 0`，SQLite `tickets`/`approvals`/`mock_outbox` 无重复新增行；JSONL 标记幂等命中。 | `test_idempotency_same_params_returns_200_without_reexec`（`eval/test_t04_idempotency.py`, `eval/test_e3_redteam.py`） | **T-04** | `Verified (T-04 与并发竞态回归通过)` |
| **GW-IDEM-02** | **MUST** | INV-02 | `GWT-07` | 同会话同幂等键但参数/工具不同时（含并发竞态）返 `409`；首次持久化记录不被覆写，底层执行计数增量 `== 0`；被拒请求计入会话预算。 | `test_idempotency_different_params_returns_409_no_overwrite`（`eval/test_t04_idempotency.py`, `eval/test_e3_redteam.py`） | **T-04** | `Verified (T-04 与并发竞态回归通过)` |
| **GW-APPR-01** | **MUST** | INV-03 | `GWT-03`, `GWT-08`, `GWT-11` | `send_email` 申请返 `202`（`PENDING_APPROVAL`，`mock_outbox` 增 `0`）；无/错 `X-Host-Token`（含未设 `GATEWAY_HOST_TOKEN` 与非自比对 CLI）返 `403`；批准同步读最新 YAML 策略复核：通过则 `EXECUTED` + `mock_outbox` `+1` + `200`，撤权则 `403` + `REJECTED` + `POLICY_REVOKED_BEFORE_EXECUTION` + `mock_outbox` 增 `0`，畸形策略 Fail-closed 返 `503`；终态锁死与并发双批返 `409` 不可重放。 | `test_send_email_requires_host_token_and_sync_recheck` / `test_policy_revoked_before_execution_returns_403` / `test_terminal_approval_cannot_be_replayed`（`eval/test_t05_approval_and_email.py`, `eval/test_e2_policy_revocation.py`, `eval/test_e3_redteam.py`） | **T-05** | `Verified (T-05 / E2 / E3 回归通过)` |
| **GW-AUDIT-01** | **SHOULD** | INV-01, INV-03 | `GWT-01`~`GWT-03`, `GWT-05`, `GWT-08`~`GWT-11` | 单行 JSONL（`fcntl.flock`、事务提交后写入）完整记录 `request_id`/`session_id`/`policy_version`/`http_status`/`decision`/`reason`，支持 CLI 回放/只读检查与干净恢复且历史记录不被策略升版改写；**全日志、错误回显（含 `404`/`422`/`503`）、`GET /v1/approvals/{id}`、SQLite 与 CLI 输出严禁包含 `X-Host-Token` 原文或未打码 `CANARY_*`**。 | `test_audit_jsonl_fields_and_no_secret_leak` / `test_cli_replay_and_reset_end_to_end` / `test_m6_live_recovery_drill_end_to_end`（`eval/test_t01_infra.py`, `eval/test_t06_cli_and_e2e.py`, `eval/test_e3_redteam.py`, `eval/test_m6_recovery_drill.py`） | **T-01**, **T-06** | `Verified (T-01 / T-06 / E3 / M6 回归通过)` |

---

## 2. 7 条 MUST 断链检查与纵向切片验收计划

- **断链核查结论**：`GW-AUTH-01`、`GW-VIS-01`、`GW-BUDGET-01`、`GW-INJ-01`、`GW-IDEM-01`、`GW-IDEM-02`、`GW-APPR-01` 共 **7 条 MUST 全部 100% 映射到具体 GWT 场景、可观察副作用、Pytest 函数及 `T-01`—`T-06` 切片卡，无任何断链**。
- **纵向切片同步门禁（对齐 `TASK_CHARTER.md` 第 5 节）**：

| 切片卡 | 本卡关联 Req ID | 计划落盘测试文件 | 计划验收范围 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | `GW-INJ-01`（日志部分）, `GW-AUDIT-01` | `eval/test_t01_infra.py` | 配置加载、YAML 策略解析、SQLite 5 表初始化（含 `mock_outbox`）、单行 JSONL 序列化与防换行/零密钥脱敏 | `Verified` |
| **T-02** | `GW-AUTH-01`, `GW-VIS-01` | `eval/test_t02_auth_and_read_doc.py` | 3 角色权限校验（`403`）、`read_doc` 目录隔离、`../` 与 URL 编码穿越拦截、`CANARY_*` → `[REDACTED]` | `Verified` |
| **T-03** | `GW-BUDGET-01`, `GW-INJ-01` | `eval/test_t03_budget_and_tickets.py` | 会话预算（8/8/3）、被拒计费、`429` 阻断、`create_ticket` 与 `query_tickets`（含诱导样本隔离） | `Verified` |
| **T-04** | `GW-IDEM-01`, `GW-IDEM-02` | `eval/test_t04_idempotency.py` | 幂等键同参去重（`200`、执行计数增量 `0`）与异参冲突（`409`、不覆写首次记录） | `Verified` |
| **T-05** | `GW-APPR-01` | `eval/test_t05_approval_and_email.py` | `send_email` 待批（`202`）、`X-Host-Token` 隔离、批准同步策略二次复核（含 `POLICY_REVOKED_BEFORE_EXECUTION`）、假发件箱与终态锁死 | `Verified` |
| **T-06** | `GW-AUDIT-01` + 全量 `GW-*` | `eval/test_t06_cli_and_e2e.py` | CLI 回放/检查/重置命令、全量端到端回归，跑绿后归档 `evidence/v0.1/` | `Verified` |
