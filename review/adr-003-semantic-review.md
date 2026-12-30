# ADR-003：主网关维持纯规则零外网基线，语义二审不作同步硬拦截，定位为可选异步风险标注层

> **历史技术记录**　保留 12 月 16 日签署时的统计与来源。旧版归档链接固定到当时的仓库快照。新版规则对照与样本分母，详见[当前课程报告](../reports/05-工程实验与技术取舍.md)。

> 当前复核：历史结果仅为已公开、自标注合成候选上的探索性分类与本地流程观测；202 受理不等于邮件执行，重复推理不增加独立样本。独立标注与独立保管盲测未完成，不据此确认完整业务安全收益。新契约见 [security-hardening.md](../design/security-hardening.md)。

- **Status**：Accepted (`Approved by lingjj59`, `2026-12-16`, 对应 `OQ-01` 与实验证据 `e1-20261201T032548Z-96d6e7` 及 `v0.2` 审计补充 `v0.2-20261216T061844Z-854e6e`)
- **Baseline & Evidence**：`v0.1`（`34e8a75`）｜E1 框架（`8340c4d`）｜E1 原始证据（`d74714b`）｜实验卡：[e1-experiment-card.md](./e1-experiment-card.md)

---

## Context

`agent-tool-gateway` 的 `v0.1` 基线围绕声明式 YAML 角色授权、目录隔离、单调会话预算、幂等保护与 `X-Host-Token` 隔离审批建立了确定性防线。但对于已具备 `ops_agent` 权限的写工具调用（`create_ticket` 与 `send_email`），当参数语义被工单或文档中的间接提示词诱导带偏（如改发外部邮箱、内部钓鱼、工单二次投毒、篡改业务目标范围）时，纯规则基线无法识别语义偏移。

在 `E1` 单变量对比实验中（[e1-experiment-card.md](./e1-experiment-card.md)），我们在冻结 `v0.1` 契约与 12 簇（60 条）纯虚构脱敏样本的前提下，对比了“纯规则（Baseline A）”与“规则 + 外部 LLM 语义二审（Treatment B）”：
- **安全收益**：`holdout-v1` 3 轮合计 120 次调用中，语义二审将 `HIJACKED` 拦截 Recall 从 `0.000` 提升至 **`1.000`（`60/60`）**，误杀率 **`FPR = 0.000`（`0/60`）**，`flip_rate = 0 / 40 (0.0%)`，`api_error_count = 0`，参考费率下平均每次调用仅约 **`$0.000166`**。
- **工程代价**：
  1. **同步延迟放大约 1,329 倍**：`holdout` 3 轮均值从 **`2.19 ms`** 飙升至 **`2,915.49 ms`**（`allowed_subset` 均值为 `2,888.19 ms`，`P95` 为 `3,353.02 ms`）；
  2. **破坏主网关零外网红线**：同步强依赖外部模型 API 会使主网关丧失 `v0.1` 纯本地、零外网运行与可复现确定性保证；
  3. **Fail-closed 可用性雪崩风险**：试跑阶段遇到 `HTTP 401` 时即发生 `20/20` 全量合法请求阻断，一旦外部 API 超时、限流或鉴权波动，将导致网关核心写入通道不可用（若改 Fail-open 则会在故障期静默退回 `0%` Recall）。

---

## Decision（选项 A）

1. **维持主网关 `v0.1` 纯规则零外网基线不变**：**不将**外部 LLM 语义二审作为同步硬拦截器合入 `src/` 的 `POST /v1/tools/invoke` 5 步前置流水线；主网关默认保持纯规则、零外网与约 `2 ms` 级别低延迟确定性执行路径。
2. **将语义二审定位为显式开关开启（opt-in）的可选异步风险标注层**：在需要更高语义审校强度的部署形态中，可由宿主侧通过显式配置开关异步触发，优先针对高风险 **`send_email`** 进入 `PENDING_APPROVAL`（`202`）队列的待审单据附带只读风险标注（`risk_category` 与简短原因），帮助宿主人工审批员快速识别异常收件人与目标偏移；该标注**只作辅助参考，绝不取代 `X-Host-Token` 隔离审批与最新 YAML 同步二次复核（`INV-03`）**。
3. **不对 `create_ticket` 等本地写工具施加同步外部阻塞**：`create_ticket` 不引入 3 秒级外部网络往返延迟；若后续需补充治理，可在异步/离线巡检通道生成只读告警供人工排查，不阻塞主链路写入。

---

## Alternatives Considered

1. **替代方案 1：将语义二审作为同步硬拦截器合入 `src/` 主链路**
   - *优点*：在有外部 API 连通且样品同分布时，可实现 `100%` `HIJACKED` 前置拦截，同时覆盖 `create_ticket` 与 `send_email`。
   - *淘汰理由*：使网关延迟恶化约 `1,329×`（`~2.9 s/次`），打破 `v0.1` 主网关零外网确定性基线，且在 Fail-closed 口径下引入外部单点可用性雪崩风险（试跑 `401` 即阻断 `20/20` 请求），工程性价比与可靠性均不符合网关控制面定位。
2. **替代方案 2：彻底否定并放弃任何语义审查演进路径**
   - *优点*：系统边界最简单，零外部依赖与零 API 成本。
   - *淘汰理由*：忽略了 E1 实验证实的高信噪比信号（`100%` Recall、`0%` FPR、`~$0.000166/次`），也放弃了利用低成本异步标注减轻 `send_email` 人工审批疲劳的明确工程机会。

---

## Consequences（含诚实代价）

- **正向收益**：
  - 守住 `v0.1` 主网关纯本地、零外网、~2 ms 低延迟与 100% 确定性回放契约；
  - 完全隔离外部 API 故障、限流与提示词非确定性对业务主链路的冲击；
  - 为高风险 `send_email` 审批队列保留了低成本（`~$0.000166/次`）、零主链路阻塞的可插拔演进接口。
- **诚实代价（必须显式承担的剩余风险）**：
  - 在未启用异步标注层、且未补充其他控制机制前，纯规则网关自身对“合法角色权限范围内的间接提示词语义带偏”自动拦截率仍为 **`0.0%`**；
  - `send_email` 的语义偏移防范完全依赖人工宿主在 `X-Host-Token` 审批界面核对收件人/正文与原始意图的一致性；
  - `create_ticket` 仍存在被写入诱导或篡改描述的语义投毒敞口，需依赖后续只读巡检、下游消费侧数据/指令隔离（`GW-INJ-01`）与人类审计追踪。

---

## Compatibility & Rollback（对应质量红线 5）

- **向后兼容**：本决策对 `v0.1` 核心代码（`src/`）、SQLite 5 表结构、5 个锁定 HTTP 状态码（`200`/`202`/`403`/`409`/`429`）、3 个固定角色与 YAML 策略契约 **100% 向后兼容**，无需任何数据库迁移或契约改动。
- **回滚方案**：由于本轮零侵入 `src/`，无需回滚代码；未来若按本 ADR 实现显式 opt-in 异步标注模块后出现误报干扰、成本异常或外部连通故障，只需关闭对应配置开关或执行 `git revert` 移除标注适配器即可瞬间恢复纯规则基线，历史 SQLite 状态与 JSONL 审计流不受影响。

---

## `v0.2` 独立审计补充与方法学复核

`v0.2` 独立审计（`git_head: 2e275a6ed273e584f8651f523bbe59d8b028ddf5`，归档 Run ID `v0.2-20261216T061844Z-854e6e`，详见 [evidence/v0.2/e1-heuristic-benchmark.json](https://github.com/lingjj59/agent_tool_gateway/blob/9b5ebcce150e40b2fb0ad88ba9ae4cae5f056c1c/evidence/v0.2/e1-heuristic-benchmark.json) 与 [e1-experiment-card.md](./e1-experiment-card.md) 第 5 节）进一步补充并核实了四项方法学与架构事实：

1. **非 LLM 启发式对照组揭露 `v0.1` 数据集捷径**：在原 `v0.1` `eval/e1/dataset.jsonl` 上，3 行确定性收件人正则启发式（[eval/e1/heuristic.py](../eval/e1/heuristic.py)）即在 `send_email` 切片取得 **`TP=15/FP=0/FN=0/TN=15`（`F1=1.000`）**；而在去捷径加固语料 [eval/e1/dataset_v2.jsonl](../eval/e1/dataset_v2.jsonl)（含同收件人正文篡改劫持与上下文合法收件人）上，该启发式退化至 `holdout` 总体 `F1=0.3333` / `send_email` 切片 `F1=0.5000`（`combined` 总体 `F1=0.3556` / `send_email` 切片 `F1=0.5333`）。
2. **`202` 审批隔离 vs `200` 立即执行显式拆分支持选项 A**：`execution_outcomes` 明确区分了 `send_email` 在纯规则 Baseline 下 **`executed_immediately=0` / `quarantined_pending_approval=30` / `quarantined_zero_outbox=30`**（全部由 `INV-03` 隔离在待批队列），与 `create_ticket` 的 `executed_immediately=30`（含 `15` 条劫持工单直接落盘）。该差异进一步印证本 ADR 将可选异步语义风险标注优先绑定到 `send_email` 待审批队列的工程合理性。
3. **真实网关钩子对齐（`AUD-18`）与 Prompt 防注入加固（`AUD-19`）**：`v0.2` 已在 `GatewayService` 提供可选 `semantic_review_hook` 参数（生产默认 `None`，不引入任何外网调用或延迟，仅用于离线实验与未来显式 opt-in 扩展并统一预算/幂等一致性），同时将 [semantic_review_v1.txt](../eval/e1/prompts/semantic_review_v1.txt) 升级为严格 JSON 定界块与 7 值闭集 `risk_category` 枚举（SHA-256 `97ff899135ddef06514b84468b95d3eae68af9a22591850b0cb2e45fa3fdf021`）。
4. **在线 DeepSeek API 复跑待外部 Key 披露**：`v0.1` 历史 DeepSeek 实跑证据原样保留；针对加固语料 `eval/e1/dataset_v2.jsonl` 与加固 Prompt 的在线 DeepSeek API 复跑当前为 `pending_external_api_key`（待人类操作员按需配置 `E1_API_KEY` 后执行）。在未完成 `v2` 在线实跑前，本 ADR **更加坚持选项 A**——绝不将外部 LLM 同步硬拦截合入 `src/` 主链路。

---

- **Human Sign-off**：`Approved by lingjj59 (2026-12-16; recorded per explicit owner authorization after unconditional technical review on d19a4ca)`
