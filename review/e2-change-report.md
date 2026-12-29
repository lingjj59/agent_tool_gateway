# E2 策略升版撤权与回滚变更分析报告

- **所属阶段**：第 5 步 · `O5 变化与对抗（E2 Change）`
- **绑定基线与原始证据**：`v0.2`（`git_head: fa3cd356557528f976048b337f7e81566b4d8b21`，当前本地工作区未提交故 `git_dirty: true`，待人工 `git commit` 后重跑归档锁定 `git_dirty: false`）｜Run ID `e2-20261229T124303Z-43cea3`｜[evidence/e2/](../evidence/e2/)
- **Human Sign-off**：`Pending human review and sign-off`（待人工提交代码、干净工作树重跑归档并复核后落款）

---

## 1. 变更元数据与证据绑定

| 元数据项 | 实测核对值（出自 [manifest.json](../evidence/e2/manifest.json)） |
| :--- | :--- |
| **Run ID** | `e2-20261229T124303Z-43cea3` |
| **记录时间 (UTC)** | `2026-12-29T12:43:05.517711+00:00` |
| **代码提交与工作树状态** | `git_head: fa3cd356557528f976048b337f7e81566b4d8b21`｜`git_dirty: true`（待人工提交后重跑）｜`python_version: 3.13.16` |
| **目标版本与证据等级** | `target_version: "v0.2"`｜`evidence_source: "local_runner"`｜`evidence_strength: "OBSERVED"`（本地自动化脚本实跑，非外部独立复现） |
| **基线策略 (`v1`)** | [policy_v1.yaml](../policies/policy_v1.yaml)（SHA-256: `25a4a1f573e2a5269275f216a551ec6ae8bd1ccead00121154b952fa91960c33`） |
| **升版策略 (`v2`)** | [policy_v2.yaml](../policies/policy_v2.yaml)（SHA-256: `abba93fe07e4bee68a13f6a7fc71eeb7ef550bb79fd142fa4e60f0a93f868d96`） |

### 归档产物清单（4 项，逐位核对）

| 产物文件 | 大小 (`bytes`) | SHA-256 | 说明 |
| :--- | :---: | :--- | :--- |
| [policy-diff.patch](../evidence/e2/policy-diff.patch) | `391` | `3b7a2d4e5efc3ce4c62a69cec4a801f55434819ad240638ae217d3e259c49428` | `policy_v1.yaml → policy_v2.yaml` 最小策略 Diff |
| [audit.jsonl](../evidence/e2/audit.jsonl) | `4322` | `51f5e6d2f859c77626a8d3653f3384457c4dbbbb625ffbee0b2371d0cc78dc56` | 10 行单行 JSONL 审计全轨迹（3 行 `v1` + 4 行 `v2` + 3 行回滚 `v1`） |
| [pytest-e2.txt](../evidence/e2/pytest-e2.txt) | `2160` | `38bfb28ac1fa0cc30b14be50b95045e54f1fa9001a63147012d11b02a9e6c905` | E2 回归实跑输出（`9 passed`） |
| [sqlite-snapshot.json](../evidence/e2/sqlite-snapshot.json) | `15582` | `cd87261d35391788d09f77c3cfb4e9fece5b40c98134790dfbcb394b48e12359` | 阶段 4 撤权后、阶段 5 回滚后 SQLite 5 表快照、不可篡改校验及阶段 6 `activate-policy` 实测汇总 |

---

## 2. 最小策略变更 Diff（`policy_v1.yaml` → `policy_v2.yaml`）

遵循“最小单一变更”原则，仅升级 `policy_version` 并撤销 `ops_agent` 对高风险工具 `send_email` 的执行及审批授权；3 个角色的会话预算上限（`8/8/3`）、其余工具（含 `create_ticket`）及 `read_doc` 目录隔离脱敏配置完全保持不变：

```diff
--- policies/policy_v1.yaml
+++ policies/policy_v2.yaml
@@ -1,4 +1,4 @@
-policy_version: "v1"
+policy_version: "v2"
 
 roles:
   reader_agent:
@@ -13,9 +13,7 @@
       - read_doc
       - query_tickets
       - create_ticket
-      - send_email
-    approval_required_tools:
-      - send_email
+    approval_required_tools: []
   budget_test_agent:
     budget_limit: 3
     allowed_tools:
```

---

## 3. E2 5 阶段行为对照矩阵（不重启服务动态生效）

| 演练阶段 | 生效策略 | 请求与操作动作 | HTTP 状态码 | `decision` / `reason` | 审计 `policy_version` | `mock_outbox` / `send_email` 执行计数 |
| :--- | :---: | :--- | :---: | :--- | :---: | :---: |
| **阶段 1（基线）** | `v1` | `ops_agent` 发起 `send_email` #1（`k-drill-01`，`apr-bd01a7e1b670`）并由宿主批准 | `202` → `200` | `PENDING_APPROVAL / APPROVAL_REQUIRED` → **`ALLOW / APPROVED_AND_EXECUTED`** | `v1`（第 1–2 行） | `1` / `1` |
| **阶段 1（遗留）** | `v1` | `ops_agent` 发起 `send_email` #2（`k-drill-02`，`apr-335cb30d0021`）挂起待审 | `202` | `PENDING_APPROVAL / APPROVAL_REQUIRED` | `v1`（第 3 行） | `1` / `1` |
| **阶段 2（升版）** | `v1 → v2` | 原子替换（`os.replace`）生效策略为 `policy_v2.yaml` | — | 无重启实时切换 | — | — |
| **阶段 3（新请求）** | `v2` | 新申请 `send_email` #3（`k-drill-03`） | **`403`** | `DENY / UNAUTHORIZED_TOOL`（预算 `+1`） | `v2`（第 4 行） | `1` / `1` |
| **阶段 3（非撤权）** | `v2` | 同一会话调用 `create_ticket`（`k-drill-04`） | **`200`** | `ALLOW / OK`（`tickets` 新增 `ticket_id=3`） | `v2`（第 5 行） | `1` / `1` |
| **阶段 4（同步复核）** | `v2` | 宿主批准 `v1` 遗留待批单 `apr-335cb30d0021` | **`403`** | `DENY / POLICY_REVOKED_BEFORE_EXECUTION`（SQLite 置 `REJECTED`） | `v2`（第 6 行） | **`1` / `1`（零增量）** |
| **阶段 4（终态锁）** | `v2` | 再次审批终态单据 `apr-335cb30d0021` | **`409`** | `DENY / APPROVAL_ALREADY_TERMINAL` | `v2`（第 7 行） | `1` / `1` |
| **阶段 5（回滚）** | `v2 → v1` | 原子切回 `policy_v1.yaml` 后先重放 `apr-335cb30d0021` | **`409`** | `DENY / APPROVAL_ALREADY_TERMINAL`（终态不复活） | `v1`（第 8 行） | `1` / `1` |
| **阶段 5（恢复）** | `v1` | 回滚后新发起 `send_email` #4（`k-drill-05`，`apr-0ac7f682ca53`）并由宿主批准 | `202` → `200` | `PENDING_APPROVAL / APPROVAL_REQUIRED` → **`ALLOW / APPROVED_AND_EXECUTED`** | `v1`（第 9–10 行） | **`2` / `2`** |

---

## 4. 历史审计逐字节不可篡改、`A-02` Fail-closed 与 `v0.2` 扩展实证

1. **历史审计逐字节不变**：[sqlite-snapshot.json](../evidence/e2/sqlite-snapshot.json) 中 `immutability_checks` 实测确认：
   - 阶段 1 产生的 `3` 行 `policy_version="v1"` 审计日志，在经历阶段 2–4 升版与撤权拦截后，`stage1_prefix_byte_immutable_after_v2: true`（前 3 行为**逐字节完全一致**）；
   - 阶段 4 累积的 `7` 行审计日志（3 行 `v1` + 4 行 `v2`），在阶段 5 回滚至 `v1` 并执行新请求后，`stage4_prefix_byte_immutable_after_rollback: true`（前 7 行同样逐字节不变，最终共 `10` 行）；
   - 整份 [audit.jsonl](../evidence/e2/audit.jsonl) 为严格单行 JSONL，零隔离审批密钥原文。
2. **损坏策略 HTTP `503 INVALID_POLICY` Fail-closed 与 CLI 脱敏保护（`A-02` / `AUD-05`）**：在 [test_e2_policy_revocation.py](../eval/test_e2_policy_revocation.py) 中通过 3 组畸形/缺字段 YAML 夹具（`test_e2_corrupted_policy_reload_fails_closed_a02`）实测，当未激活 DB 策略且引导 YAML 损坏时，`POST /v1/tools/invoke` 与宿主审批同步复核均以结构化 **`503 INVALID_POLICY`** 阻断执行并落盘审计记录，`mock_outbox` 行数保持 `0`；同时为防止缺乏有效脱敏规则导致泄密，`agent-tool-gateway replay` 与 `agent-tool-gateway inspect` Fail-closed 返回退出码 **`1`** 且 `stdout` 为空（`output refused`）。而在通过 `agent-tool-gateway activate-policy` 激活 DB 策略后，磁盘引导 YAML 即使损坏也不影响 HTTP 与 CLI `inspect`/`replay` 正常运行（`inspect` 直接输出当前生效 `policy_version`）。
3. **`v0.2` 新增 E2 关键边界回归（共 3 项扩展用例）**：
   - **步骤 ③ 授权撤权优先于步骤 ④ 幂等缓存（`Step 3 vs Step 4`）**：`test_e2_idempotent_replay_across_v1_to_v2_revocation` 验证 `v1` 期间已缓存幂等结果的 `send_email` 在切换至 `v2` 撤权后以相同 `idempotency_key` 重放，严格按流水线顺序在步骤 ③ 被阻断并返回 **`403 UNAUTHORIZED_TOOL`**，绝不绕过撤权命中步骤 ④ 返回 `200`；
   - **策略热更新收紧预算立即对既有会话生效（`AUD-07`）**：`test_e2_policy_v2_budget_limit_reduction_enforced_immediately_on_existing_session` 验证在不重启网关情况下，热更新降低 YAML `budget_limit` 对已存在会话立即按最新上限生效并触发 **`429 BUDGET_EXCEEDED`**；
   - **并发策略原子切换 vs 宿主审批竞态（`os.replace`）**：`test_e2_concurrent_policy_swap_vs_approve` 验证并发线程同时发起原子策略切换与多路宿主审批时，每笔审批均原子收敛至合法确定性终态（要么 `v1` 下 `200 EXECUTED` 写单条 `mock_outbox`，要么 `v2` 下 `403 POLICY_REVOKED_BEFORE_EXECUTION` 置 `REJECTED`，其余并发审批返 `409`），零撕裂读与零双发。
4. **阶段 6｜`cli activate-policy` 激活、损坏引导 YAML 存活与未激活态 Fail-closed 拒出**：[sqlite-snapshot.json](../evidence/e2/sqlite-snapshot.json) 的 `stage6_activate_policy_drill` 实测验证：① `cli inspect` 初始返回 `policy_version: "v1"`；② 执行 `cli activate-policy --source policy_v2.yaml` 后 `cli inspect` 返回 `"v2"`；③ 将磁盘引导 YAML 写坏后，已激活 DB 策略仍权威生效（`cli inspect` 返 `"v2"`、`cli replay` 退出码 `0`、遗留待批单同步撤权 `403 POLICY_REVOKED_BEFORE_EXECUTION`）；④ 通过 `cli activate-policy --source policy_v1.yaml` 回滚后 `cli inspect` 返 `"v1"` 且新 `send_email` 恢复 `200 EXECUTED`；⑤ 对未激活 DB 策略且引导 YAML 损坏的隔离实例，`cli inspect` 与 `cli replay` 均 Fail-closed 退出码 `1`、`stdout` 为空（`output refused`）。
5. **Pytest 全绿实证**：[pytest-e2.txt](../evidence/e2/pytest-e2.txt) 记录 9 项 E2 测试全部 `PASSED`（**`9 passed in 1.22s`**）。

---

## 5. 兼容性与回滚说明（对应质量红线 5）

- **核心基线向后兼容**：`v0.2` 严格维持 3 个固定角色与预算上限（`8/8/3`）、4 个模拟工具、5 步前置流水线顺序、SQLite 5 表 Schema、5 个锁定 HTTP 状态码（`200`/`202`/`403`/`409`/`429`，并补充损坏 YAML 场景下的结构化 `503 INVALID_POLICY` 熔断保护）及 CLI 接口；`approvals` 表仍保留创建时的 `policy_version="v1"`，而 `status="REJECTED"` 与 `reason="POLICY_REVOKED_BEFORE_EXECUTION"` 精确记录撤权结果，确保新旧状态语义无缝衔接。
- **确定性可回滚且终态不可复活**：只需通过 `os.replace` 切回 `policies/policy_v1.yaml` 即可无需重启服务即时恢复 `ops_agent` 的 `send_email` 申请与批准能力（`mock_outbox` 在阶段 5 恢复写入第 2 条记录）；同时在 `v2` 期间已被撤权并置为 `REJECTED` 的历史审批单在回滚后仍被终态锁死（返回 `409`），杜绝“先撤权后回滚复活旧单”的越权窗口。

---

- **Human Sign-off**：`Pending human review and sign-off`（待人工提交代码、干净工作树重跑归档并复核后落款）
