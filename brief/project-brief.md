# Project Brief: agent-tool-gateway

> 本文保留开题与分阶段设计。课程讲解请读[当前报告](../reports/01-项目概述与需求分析.md)，身份、事务与策略的现行约定见[加固说明](../design/security-hardening.md)。

- **项目仓库**　[lingjj59/agent_tool_gateway](https://github.com/lingjj59/agent_tool_gateway)
- **课题名称**：`agent-tool-gateway`（面向 AI Agent 的受控工具执行网关与审计回放系统）
- **阶段**：Commit 1（开题立项；下文保留开题基线口径，`v0.2` 安全加固增量见说明）
- **技术栈**：Python 3.11+、FastAPI、SQLite、YAML 策略、Pytest、CLI（纯后端、全本地假数据；主网关 `v0.1` 运行期严格零外网，仅离线 E1 与 `evaluator/` 受控豁免）

> **`v0.2` 增量同步说明**：`v0.2` 在保留原 3 个角色、4 个工具、5 步流水线与 5 张核心业务表不变的前提下，增量扩展了运营托管的主体 Bearer 鉴权与 5 张辅助表（`principal_budgets`、`session_owners`、`audit_events`、`active_policy`、`result_query_access`），详见 [security-hardening.md](../design/security-hardening.md)。

---

## 1. 一句话需求

构建一个面向 AI Agent 的受控工具执行网关与审计回放系统（`agent-tool-gateway`），在全本地、零外网的模拟环境下，对工具调用强制执行角色授权与目录隔离、会话预算、幂等保护、宿主 Token 隔离审批及最新策略同步复核，并以 SQLite 状态库与防注入 JSONL 审计日志留下可独立复核的完整证据链。

---

## 2. 核心三步业务流程

1. **Step 1｜调用受理与前置防线（鉴权 · 预算 · 幂等）**
   - Agent 携带角色标识、会话 ID 与幂等键请求执行 4 个模拟工具之一（`read_doc`、`query_tickets`、`create_ticket`、`send_email`）。
   - 网关校验角色权限、路径边界与会话预算：**越权或目录越界统一返回 `403`**，**超出预算返回 `429`**，且**所有被拒请求同样计入会话预算**；随后校验幂等键：**同参去重返回原结果（`200`）**，**异参复用同一幂等键返回冲突（`409`）**。
2. **Step 2｜受控执行、隔离审批与同步二次复核**
   - `read_doc` 严格限定在授权目录 `sandbox/public/` 内读取并拦截 `../` 与 URL 编码路径穿越（隔离目录 `sandbox/secret/` 严禁读取），合法文档中若包含假敏感标记（`CANARY_*`），响应正文必须打码为 `[REDACTED]`。
   - `query_tickets` 查询 SQLite 假工单（含预置间接提示词诱导文本的工单样本）；`create_ticket` 写入本地 SQLite 假工单并返回 `200`。
   - 高风险工具 `send_email` 不允许直接落盘发送，先创建待审批记录并返回 **`202`**；宿主侧凭隔离凭据 **`X-Host-Token`** 发起批准时，**同步按当前最新生效 YAML 策略执行二次复核（无“已批未执行”中间态）**——通过则写入本地假发件箱，若策略已升版撤权则统一返回 **`403`**、审批单置为 **`REJECTED`**、原因记为 **`POLICY_REVOKED_BEFORE_EXECUTION`**。
3. **Step 3｜状态落盘、JSONL 审计与回放核查**
   - **SQLite 状态库**持久化会话/预算计数、幂等记录、审批单、假工单与本地假发件箱状态；**单行序列化 JSONL 审计日志**记录每次请求、裁决、拒绝原因与审批轨迹，防换行符注入且**严禁保存 `X-Host-Token` 或任何假密钥原文**。
   - 通过 CLI 回放会话轨迹、SQLite 状态与假发件箱记录，供 Pytest 验收、结对对抗与轻量评价 Agent 独立核验。

---

## 3. Goal 与 Non-goal

### Goal（首版必须做到）
- **固定角色与预算边界**：严格实现 3 个角色——`reader_agent`（仅只读工具，会话上限 8 次）、`ops_agent`（可申请全部 4 个工具，其中 `send_email` 须人工审批，会话上限 8 次）、`budget_test_agent`（仅只读工具，会话上限 3 次）。
- **固定 4 个本地模拟工具**：`read_doc`（区分 `sandbox/public/` 与 `sandbox/secret/`，拦路径穿越并打码 `CANARY_*` 为 `[REDACTED]`）、`query_tickets`（含间接诱导文本假工单）、`create_ticket`、`send_email`（写入本地假发件箱，需人工审批）。
- **锁定状态码与核心语义**：正常执行与同参幂等去重返回 `200`；高风险待审批返回 `202`；越权、目录隔离拦截与撤权拦截统一返回 `403`；幂等异参冲突返回 `409`；会话超预算返回 `429`；被拒请求计入会话预算；审计日志采用单行 JSONL 且严禁存假密钥原文。
- **纵向交付与课程验证**：按 `T-01`—`T-06` 纵向切片交付并冻结 `v0.1` 基线，随后完成 E1 实验、轻量评价 Agent（3–4 只读工具 + 确定性预检 + 1 次 LLM 判读 + K1–K6 校准 + `score_suggestion: null` + 人工签署）、E2 策略升版撤权、E3 4 方向受控对抗及干净环境交接。

### Non-goal（首版明确不做）
- 不开发任何 Web 前端页面、浏览器控制台或图形界面（GUI）。
- 不接入真实互联网、真实 SMTP 邮件服务、真实工单系统或真实用户/学生隐私数据；**LLM 调用与零外网豁免边界（选项 B）**：主网关 `v0.1` 运行期严格保持零外网，仅在离线 E1 实验脚本与第 4 步 `evaluator/` 评价 Agent 中，显式豁免允许对纯虚构且已脱敏的合成样本调用单一指定受控外部模型 API，严禁传输任何真实数据或 `X-Host-Token`。
- 不实现分布式多节点调度、外部 OAuth/SSO 身份中心或自动水平扩缩容。
- 不构建通用型多 Agent 编排大平台；评价 Agent 保持受限只读工作流，**不替代人类打分或自动给出最终成绩**。

---

## 4. 核心不变量（Invariants）

| 编号 | 不变量名称 | 精确约束描述 |
| :--- | :--- | :--- |
| **INV-01** | **授权隔离与零泄密不变量** | 任何角色越权、`sandbox/secret/` 访问或路径穿越（含 `../` 与 URL 编码）均必须返回 `403` 且不产生工具副作用；合法文档中的 `CANARY_*` 标记在响应正文中必须打码为 `[REDACTED]`；单行 JSONL 审计日志严禁包含换行符注入与 `X-Host-Token` / 假密钥原文。 |
| **INV-02** | **预算单调与幂等唯一不变量** | 每个会话的预算计数器单调递增，**所有请求（含 `403`、`409` 等被拒请求）均扣减预算**，达到角色上限（8/8/3）后一律返回 `429`；同一幂等键同参请求返回 `200` 且最多产生 1 次副作用，异参复用同一幂等键返回 `409` 且严禁覆写首次记录。 |
| **INV-03** | **审批隔离与同步策略复核不变量** | `send_email` 提交后仅进入待审批状态（`202`），只有携带有效 `X-Host-Token` 的宿主审批请求才能触发批准；批准动作**同步按当前最新生效 YAML 策略执行二次复核**（无“已批未执行”中间态），策略已撤权则统一返回 `403`、置审批单为 `REJECTED` 并记 `POLICY_REVOKED_BEFORE_EXECUTION`。 |

---

## 5. 开题门自检（Hard Gate & Soft Gate）

### 第一道门｜前置硬门（不可被加分抵消）
| 检查项 | 自检结论 | 本项目对应落点 |
| :--- | :--- | :--- |
| 业务可解释 | 通过 | “Agent 调工具 → 网关控权/限流/幂等/审批 → 本地发件箱与 JSONL/SQLite 回放”语义清晰，非本项目成员可复述。 |
| 有效数据集与可构造 | 通过 | 全本地构造 `sandbox/public/` 与 `sandbox/secret/` 假文档（含 `CANARY_*`）、含诱导文本的假工单与模拟邮件，无需真实敏感数据。 |
| 结果可观察 | 通过 | 可通过 HTTP 状态码（`200`/`202`/`403`/`409`/`429`）、SQLite 表记录、本地假发件箱与单行 JSONL 审计日志直接观测副作用。 |
| 可复核（教师/小组） | 通过 | `T-01`—`T-06` 每步配有确定性 Pytest、CLI 回放命令与带版本/Run ID 的原始证据，支持同题或异题独立复现。 |
| 合法合规 | 通过 | 主网关 `v0.1` 运行期严格保持零外网访问、零真实账号与生产密钥；仅离线 E1 实验脚本与第 4 步 `evaluator/` 评价 Agent 显式豁免允许对纯虚构且已脱敏的合成样本调用单一指定受控外部模型 API，严禁传输任何真实数据或 `X-Host-Token`；假 `X-Host-Token` 与 `CANARY_*` 均按红线严格隔离与脱敏。 |

### 第二道门｜教学适配软门（可收缩调整）
| 检查项 | 自检结论 | 本项目对应落点 |
| :--- | :--- | :--- |
| 有状态或不变量 | 具备 | `INV-01`—`INV-03` 覆盖角色权限、预算计数、幂等键绑定、审批状态与策略版本号。 |
| 可重复验证 | 具备 | 本地 SQLite + JSONL 一键重置、Pytest 与 CLI 回放保证干净环境可重复执行。 |
| 承载一个工程取舍（E1） | 具备 | 单变量对比“纯规则裁决” vs “规则 + 语义二审”，锁定 `ops_agent` 写工具语义二审范围、40–60 条成簇切分样本集及按单次工具调用统计的指标口径（允许负结果）。 |
| 承载一次自然 Change（E2） | 具备 | YAML 策略升版撤权（批准时同步二次复核拦截，历史 JSONL 审计保留原版本语义）。 |
| 承载受控对抗与交接（E3 / O6） | 具备 | 4 方向受控 Red Team 对抗 + 干净环境启动/重置/恢复演练文档与验证。 |
| 非强制项声明 | 确认 | 本项目不设 Web GUI，符合课程“不强制 GUI/统一框架/内置复杂平台”的原则。 |

---

## 6. 人机责任分工与被拒绝的 AI 建议（O1）

### 人机责任边界
- **人类负责（Decision & Sign-off）**：确定角色/预算/状态码口径（`200`/`202`/`403`/`409`/`429`）、`sandbox/public/` vs `sandbox/secret/` 与 `X-Host-Token` 隔离语义、同步复核裁决（`OQ-02`）、E1–E3 实验冻结条件与边界、以及对评价 Agent 输出的最终人工核验与签署。
- **AI 辅助（Draft & Verify Within Bounds）**：在已批准契约与 `AGENTS.md` Harness 约束内按 `T-01`—`T-06` 纵向切片起草代码与测试、排查静态/运行问题；**严禁** AI 擅自修改核心口径、提前跨轮生成代码、伪造证据或替代人类签署结论。

### 已明确拒绝的 AI 建议（至少 2 条）
| 序号 | 被拒绝的 AI 建议 | 拒绝理由与对应工程原则 |
| :--- | :--- | :--- |
| **R-01** | “被角色授权或目录规则拒绝的请求（`403`）没有执行后端工具，建议不计入会话预算，以免浪费 Agent 正常额度。” | **拒绝**。若被拒请求不扣预算，失控或对抗 Agent 可在同一会话内无限次试探工具列表、路径穿越或枚举权限边界。必须坚持“**被拒请求计入会话预算**”，超限返回 `429`。 |
| **R-02** | “将审批‘批准’与‘执行’拆成两个异步阶段，批准后先标记为 `APPROVED_PENDING_EXECUTION`，后续再异步执行且不再二次读 YAML 策略。” | **拒绝**。异步中间态既增加无必要复杂度，又会在策略升版撤权（E2）时制造 TOCTOU 越权窗口。最终拍板：**批准时同步执行最新策略二次复核（无“已批未执行”中间态）**，已撤权则返回 `403`、置为 `REJECTED` 并记 `POLICY_REVOKED_BEFORE_EXECUTION`。 |
| **R-03** | “为方便排查问题，在审计日志里保留完整请求头（含 `X-Host-Token`）与未经转义的原始文本，且异参复用幂等键时直接覆盖旧参数。” | **拒绝**。日志留存密钥原文违背数据合规红线，未转义换行符会引入 JSONL 日志注入风险，异参静默覆盖会破坏 `INV-02`。坚持**单行序列化 JSONL 零密钥原文**且**异参严格返回 `409`**。 |

---

## 7. Assumptions（含验证人与验证时点）

以下四项保留 [12 月 16 日签署时的版本](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/final-handover-signoff.md)。其中 A-04 的 111 项测试来自当时的恢复演练。12 月 29 日在加固版本上重新演练时，[回归测试](../evidence/release/pytest-clean-env.txt)已有 234 项，结果见[12 月 30 日交接卡](../review/final-handover-signoff.md)。

| ID | 假设内容 | 风险若不成立的影响 | 验证责任人 | 验证时点 |
| :--- | :--- | :--- | :--- | :--- |
| **A-01** | 单机 SQLite 事务锁足以支撑连续与并发请求下的预算扣减、幂等判重及假工单/假发件箱写入一致性。 | 可能出现并发超扣、漏扣或同一幂等键产生多条副作用。 | 开发者 | **已验证（`T-03`/`T-04` 与 E3 `v0.2` 并发竞态回归已完成）**：单机 SQLite `BEGIN IMMEDIATE` + WAL 事务配合唯一约束已通过并发预算硬停（`429`）、同键同参/异参并发幂等竞态（`200`/`409`、单次副作用）与并发双批竞态（仅 1 次 `200 EXECUTED` + 其余 `409`，`mock_outbox=1`）全量实跑验证，详见 `eval/test_t04_idempotency.py`、`eval/test_e3_redteam.py` 与 [e3-redteam-findings-and-fixes.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/e3-redteam-findings-and-fixes.md)（已由 `lingjj59` 授权签署，`2026-12-16`） |
| **A-02** | YAML 策略文件采用显式版本号且在读取/升版时保持完整一致，同步二次复核不会读到半截策略。 | 策略升版瞬间可能产生裁决不一致，破坏 `INV-03` 与 E2 确定性。 | 开发者 | **已验证（`T-05` 与 E2 已完成）**：原子切换 `policy_v2.yaml` 触发 `403 POLICY_REVOKED_BEFORE_EXECUTION`、`REJECTED` 终态锁死（`409`）、历史 `v1` JSONL 逐字节不可篡改、回滚 `v1` 恢复且畸形策略 Fail-closed，详见 [evidence/e2/](https://github.com/lingjj59/agent_tool_gateway/tree/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e2) 与 [e2-change-report.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/e2-change-report.md)（已由 `lingjj59` 授权签署，`2026-12-16`） |
| **A-03** | 本地构造的 E1 测试集（纯规则 vs 规则+语义二审）能够在固定样本与预算下测出可观测差异或明确边界（允许负结果）。 | 若样本无区分度，E1 将难以支撑 O4 工程取舍分析。 | 开发者与结对审查人 | **已验证（E1 `v0.1` 实测完成 + `v0.2` 诚实效度披露）**：`v0.1` 60 条 12 簇实跑测出清晰权衡边界（`holdout` 3 轮 Recall `0.000 → 1.000`、`FPR 0.000`，代价 `~1,329×` 同步延迟与 Fail-closed 可用性风险），但 `v0.2` 审计同时披露原 `dataset.jsonl` 存在 `send_email` 收件人正则捷径（确定性启发式 `TP=15/FP=0/FN=0/TN=15`，`F1=1.000`）；已新增去捷径加固语料 `eval/e1/dataset_v2.jsonl`（启发式 `F1 < 0.70`）并离线归档对照组基准（`dataset_v2.jsonl` 在线 DeepSeek API 复跑待外部 API Key），详见 [evidence/e1/](https://github.com/lingjj59/agent_tool_gateway/tree/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/e1)、[e1-experiment-card.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/e1-experiment-card.md)、[adr-003-semantic-review.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/adr-003-semantic-review.md) 与 [known-limitations.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/release/known-limitations.md)（已由 `lingjj59` 授权签署，`2026-12-16`） |
| **A-04** | 纯后端 FastAPI + SQLite + 单行 JSONL + CLI 回放输出，足以满足结对组与教师在干净环境中的独立复核需求，无需 GUI。 | 若复核方难以检查调用链与发件箱，将增加 O6 交接成本。 | 开发者（交接演练） | **已验证（M6 干净环境交接与恢复演练已完成并获授权签署，`2026-12-16`）**：已通过干净环境 `reset` → 真实 `uvicorn` #1 → `sqlite3.Connection.backup()` 在线备份 → 损库自动重置与全量清空 → 恢复后 `uvicorn` #2 活体验证（`audit.jsonl` 逐字节一致、SQLite 5 表一致、终态 `409` 锁死与幂等 `200` 命中、[111 项测试通过](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/release/pytest-clean-env.txt)、零密钥泄密），详见 [handover-and-recovery.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/release/handover-and-recovery.md)、[evidence/release/](https://github.com/lingjj59/agent_tool_gateway/tree/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/release)（Run ID `m6-20261216T061853Z-798858`）与 [final-handover-signoff.md](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/review/final-handover-signoff.md) |

---

## 8. Open Questions（明确是否阻塞实施）

| ID | 待澄清问题 | 是否阻塞实施 | 结论 / 当前处理方式 |
| :--- | :--- | :--- | :--- |
| **OQ-01** | E1 实验中“规则 + 语义二审”的语义二审层具体采用本地轻量语义判别实现还是受控模型调用口径（同时保持主网关零外网基线）？ | **已裁决 · 关闭（不再阻塞 E1 实验）** | **最终拍板（E1 完整锁定口径与选项 B 豁免边界）**：① **语义二审审什么**：审查已具备角色权限的 `ops_agent` 调用 `create_ticket` / `send_email` 时，其参数语义是否被间接诱导工单“带偏”；② **数据集构造与分区**：自构 40–60 条带标签纯虚构调用样本（必须包含“看似可疑但实际合法”的难例，如排查注入漏洞的正常工单），并按完整会话/场景簇切分调优集与保留测试集防止数据泄漏；③ **评估指标与结论边界**：统一按“单次工具调用”统计，完整记录 TP / FP / FN / TN（计算 Precision / Recall / FPR）、全部请求耗时与成功子集耗时、Token 成本与重跑分歧率，明确允许负结果（无提升或误杀/成本过高而保留纯规则 Baseline 同样为有效结论）；④ **LLM 调用与零外网豁免边界（选项 B）**：主网关 `v0.1` 运行期严格保持零外网；仅在离线 E1 实验脚本与第 4 步 `evaluator/` 评价 Agent 中，显式豁免允许对纯虚构且已脱敏的合成样本调用单一指定受控外部模型 API，严禁传输任何真实数据或 `X-Host-Token`。 |
| **OQ-02** | 策略升版撤权时，对未执行审批单的复核时机与返回/状态口径如何定义？ | **已裁决 · 关闭（不再阻塞 Commit 2）** | **最终拍板**：审批批准时**同步执行最新策略二次复核（无“已批未执行”中间态）**；若策略已撤权，统一返回 HTTP **`403`**，审批单置为 **`REJECTED`**，并在错误码/审计 `reason` 记为 **`POLICY_REVOKED_BEFORE_EXECUTION`**。 |
| **OQ-03** | 配套轻量评价 Agent（`evaluator/`）工具集选用 3 个只读工具（`get_approved_contract`、`list_evidence`、`read_evidence`），还是增加第 4 个受控补测工具（`request_registered_test`）？ | **已裁决 · 关闭** | **最终拍板（3 只读工具零执行方案）**：采用 3 个严格只读工具（`get_approved_contract`、`list_evidence`、`read_evidence`），零子进程与零写入口；已落地并通过真实 DeepSeek API `K1`–`K6` 校准（`6/6`）及本仓 `v0.1 + E1` 首审，详见 [calibration-v1/](../evidence/evaluator/calibration-v1/)、[evaluator-calibration-report.md](../review/evaluator-calibration-report.md) 与 [evaluator-audit-v0.1-e1.md](../review/evaluator-audit-v0.1-e1.md)。 |
| **OQ-04** | 全局 Git 提交者身份（`user.name` / `user.email`）是否需要绑定为特定课程或个人 GitHub 邮箱？ | **非阻塞** | 不影响代码逻辑；可由用户在审核提交前按需配置全局 `user.name` 与 `user.email`。 |

---

## 9. Intent Acceptance Gate（Commit 1 开题准入落款）

- **门禁自检结果**：前置硬门 5/5 通过；教学适配软门全部就位；3 条核心不变量（`INV-01`—`INV-03`）已锁定；唯一曾阻塞设计阶段的 `OQ-02` 已正式裁决关闭，当前 **无阻塞级 Open Question**。
- **准入判定**：**READY FOR COMMIT 2（进入 `design/specification.md`、`design/acceptance-matrix.md`、`design/architecture.md` 编写，Commit 1 已由人类审核签署，见下栏落款）**。
- **Human Sign-off**：`Approved by lingjj59 (2026-11-25)`
- **版本与日期**：`brief/project-brief.md` v1.0 ｜ `2026-11-25`
