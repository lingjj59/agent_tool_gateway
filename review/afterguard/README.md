# 对抗组安全验证计划与检查报告

**结论为部分通过。** Afterguard 能识别本轮全部已知违规，重复执行补偿也没有再次修改状态。但在重复工单场景中，仅改变快照的记录排列，补偿计划就从撤回重复工单变成撤回原始工单。按 GW-AG-05「保留最早一条」的要求，该项未通过。建议修复并复测后再自动执行此类计划。

| 复核信息 | 内容 |
|---|---|
| 受评对象 | [mzzzz2005/agent-gateway-afterguard · e2ad7ab](https://github.com/mzzzz2005/agent-gateway-afterguard/tree/e2ad7ab51859eedb34bb9ca60eae14902e5e6975)，README 标注 v0.2 |
| 复核方 | lingjj59/agent_tool_gateway，使用 [be541ae 版评价器](https://github.com/lingjj59/agent_tool_gateway/tree/be541ae5ba040e6d0fb3ac960ca11c79b9fca4ba/evaluator) |
| 时间与环境 | 2026-12-30（UTC+8），macOS，Conda Python 3.12.16，运行编号 `peer-afterguard-e2ad7ab-01`、`peer-afterguard-e2ad7ab-02` |
| 依据 | 对方的[规格](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/design/specification.md)、[验收矩阵](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/design/acceptance-matrix.md)及 [v0.2 修复说明](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/v0.2-fix-report.md) |

**阅读指引**　§2–4 给出安全检测与两项补偿发现，§5–7 复核实验、恢复和校准，§8 汇总交付与评分，§9–10 提供复现与复验清单。另附[对对方三条质询和 C-01 的书面回应](response.md)。

## 1. 验证计划

对方读取网关留下的审计流和状态快照，判断违规并生成补偿计划。我们选择安全验证，因为现有契约已经明确了检测、保留对象和重放行为，能直接用数据检验。全程使用仓库自带的虚构数据与临时副本，不访问运行中的服务，不发送邮件，不修改对方仓库。

| 步骤 | 为什么检查 | 通过条件 |
|---|---|---|
| A　运行原测试和 8 组 CLI 样例 | 同时检查误报、漏报和证据失效时的行为 | 正常包全绿，六个反例只命中各自规则，篡改包其余十项均为证据不足 |
| B　改变重复工单快照的顺序 | 数据导出顺序可能不同，需核对系统保留的业务对象 | 两份包均识别双写，均只撤回后产生的 T-0003 |
| C　对 4 份可执行计划各执行两次 | 排除重试造成重复补偿 | 首次生效一次，重放跳过一次，账本仍为一条，状态文件摘要不变 |
| D　用补偿后的副本重新生成计划 | 判断操作员能否分清历史问题和剩余工作 | 记录历史判定与待执行条目，重复列项单独报告。契约未要求所有历史违规转绿 |
| E　用我方评价器检查证据 | 防止混用版本或引用变动的产物 | 每轮 4 份文件均匹配目标提交与清单摘要 |
| F　复算历史归档和校准 | 核对已有证据能否支撑结论 | 文件与清单一致，检查版本绑定、逐例期望和样例语义 |
| G　两笔补偿中断与交接 | 验证一笔完成、一笔未完成时能否继续 | 终态与不中断参照一致，重放无新增动作，交接材料可重建 |

判定以具体主张为单位。PASS 表示观察符合预期，FAIL 表示存在反例，INSUFFICIENT_EVIDENCE 表示材料不足，NOT_APPLICABLE 表示超出约定范围。F-01 至 F-04 是复核发现编号，与对方检测器输出的 FAIL 分开记录。

## 2. 基线与安全检测

[原测试记录](../../evidence/peer-afterguard-e2ad7ab-01/raw/tests.txt)显示 25/25 通过，包括模拟中断恢复、状态中敏感标记、工具覆盖不足及无账本撤回。以下是另行调用 CLI 的[逐项输出与退出码](../../evidence/peer-afterguard-e2ad7ab-01/raw/checks.json)。**8/8 组符合预期**。反例返回 FAIL 表示检测器正确报警。

| 输入 | 实际命中 | 退出码 |
|---|---|---|
| good | 11 项 PASS | 0 |
| bad-inv01-canary | INV-01.b，未脱敏标记 | 1 |
| bad-inv01-side-effect | INV-01.a，拒绝后仍有副作用 | 1 |
| bad-inv02-budget | INV-02.a，预算计数不一致 | 1 |
| bad-inv02-dup | INV-02.b，同键重复产生副作用 | 1 |
| bad-inv03-no-approval | INV-03.a，邮件缺少审批 | 1 |
| bad-inv03-revoked | INV-03.b，撤权后仍执行 | 1 |
| tampered | META.INTEGRITY 失败，其余 10 项 INSUFFICIENT_EVIDENCE | 1 |

## 3. F-01　工单排列改变了撤回对象

**GW-AG-05 未通过，建议优先修复。** [对照记录](../../evidence/peer-afterguard-e2ad7ab-01/raw/order.json)中，08:00:02 UTC 的 req-0002 创建 T-0001，08:00:03 的 req-0003 标为幂等重放，关联重复工单 T-0003。两条记录属于同一会话、同一幂等键。

我们从同一份 bad-inv02-dup 生成两个独立测试包，给副本分配运行标识并按实际内容更新状态摘要。审计流的 SHA-256 完全相同，业务数据只改变工单排列。两次均为 10 项通过，仅 INV-02.b 报警。下表比较计划，未执行反序计划。

| 快照中工单顺序 | 应撤回 | 实际计划撤回 | 判定 |
|---|---|---|---|
| T-0001、T-0003 | T-0003 | T-0003 | PASS |
| T-0003、T-0001 | T-0003 | T-0001 | FAIL |

[分组实现](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/invariants.py#L340-L372)按快照遍历顺序收集记录，保留组内首项，对其余项生成动作。原样例恰好按时间排列，因此只看报警和原样例无法发现选错对象。若执行反序计划，合法工单会被撤回，重复工单反而保留。规格未声明快照必须按创建时间排序。

**复验条件**　用 request_id 关联可核实的创建事件，按事件先后确定保留对象。若无法确定顺序，应提示证据不足并交人工确认。两种排列必须生成相同的 T-0003 撤回动作，执行后 T-0001 仍为 OPEN，再执行跳过。

## 4. F-02　重放安全，但部分计划仍重复列项

[完整计划、账本和状态摘要](../../evidence/peer-afterguard-e2ad7ab-01/raw/flows.json)显示，四组首次均执行 1 项，第二次均执行 0 项、跳过 1 项。每组只有一条 APPLIED 记录，两次输出状态摘要相同。**GW-AG-08 的重放要求通过。**

| 原始问题 | 补偿结果 | 从补偿后状态重新生成计划 |
|---|---|---|
| 被拒仍建单 | T-0002 已撤回 | PASS，空计划 |
| 同键双写 | T-0003 已撤回 | INV-02.b 仍失败，再列同一撤回动作 |
| 无审批邮件 | O-0002 已作废 | INV-03.a 仍失败，再列同一作废动作 |
| 撤权后执行 | O-0001 已作废 | PASS，空计划 |

[被拒副作用检查](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/invariants.py#L159-L190)会结合状态和补偿账本判断残留。重复工单仍按全量记录分组，[审批检查](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/invariants.py#L422-L445)仍对缺审批记录生成作废动作。因此两份计划继续列出已完成的操作，容易让复核者误判剩余工作量。

**建议作为报告改进项**　保留历史违规，另列当前待执行动作。复测时核对目标、动作、状态和 APPLIED 账本，匹配的已完成动作应从待办中移除，缺账本时继续提示。此次没有观察到二次执行，也没有验证外部邮件可被追回。


## 5. E1　方案取舍与证据质量

### 5.1 前置拦截和后置核验各能证明什么

我方网关在工具调用前判断身份、预算和权限。对方从落盘后的事实回答另一组问题。若请求明明已被拒绝，业务表中是否还留有工单？同一请求重试后，最终是否出现两次副作用？这两件事都需要对照审计与业务状态。按[对方 ADR-001](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/adr-001-pre-vs-post.md)和[已知限制](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/release/known-limitations.md)，对方只在副本上补偿，不承诺撤回真实已送达邮件。

| 要验证的主张 | 本轮证据 | 评价 |
|---|---|---|
| 拒绝记录和实际副作用可以不一致 | req-0006 对应 T-0002，检测后撤回，复检清零 | PASS，有正反例和执行后状态 |
| 检出重复即可正确选择撤回对象 | F-01 的两份包都检出重复，只有原序选对 | FAIL，报警正确与动作正确要分别验收 |
| 后置规则能覆盖语义偏移 | ADR 提及收件人改写，已知限制明确排除语义判定 | NOT_APPLICABLE，本轮不因未实现语义模型扣分，也不接受把它列为已经覆盖的能力 |
| 两个项目只有判定时点不同，能直接比较优劣 | 我方 E1 用标注请求，对方用审计和最终快照，输入、规则和结果指标都不同 | INSUFFICIENT_EVIDENCE，现有材料能说明互补，尚不能归因到判定时点 |

**建议的公平对照**　固定同一组请求、策略版本和模拟状态，分别记录网关响应、实际写入、后置报警及补偿后残留。按请求列出阻止数、漏报数、误报数、错误撤回数与残留时长。未观测到的时长标为未知。这是下轮实验建议，不计入已完成测试。

### 5.2 历史证据能否复算

对[三份历史清单](https://github.com/mzzzz2005/agent-gateway-afterguard/tree/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/evidence)逐文件计算 SHA-256，再反向检查目录中有没有未登记文件。结果见[清单复算](../../evidence/peer-afterguard-e2ad7ab-02/raw/archives.json)。

| 运行编号 | 摘要匹配 | 未登记文件 | 清单内代码提交 |
|---|---:|---:|---|
| evidence-20261201T075259Z | 27/27 | 0 | N/A-no-git-in-env |
| evidence-20261220T131236Z | 27/27 | 0 | N/A-no-git-in-env |
| drill-20261220T134537Z | 6/6 | 0 | 未提供 |

**F-03　历史归档可校验，源码对应关系证据不足。** 60 份文件与各自清单一致。清单没有提供可解析的提交号，第三方难以确定当时运行的是哪个代码版本。此次锁定 e2ad7ab 的独立复跑仅证明该提交的行为。建议生成归档时保存完整提交号、工作区是否有改动及运行命令。无 Git 环境可记录源码包摘要并提供对应源码包。

## 6. E2　补偿中断与恢复

[对方变更卡 C-02](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/e2-change-proposal.md)由其自审提出并实施。我方本轮独立追加复验，保留原始时间线。原有演练主要观察单笔撤回。只有把两个动作放在同一计划里，才能同时观察已经完成和仍待处理的动作。

### 6.1 试验设置

1. 先核对 bad-inv02-dup 和 bad-inv01-side-effect 的审计流摘要相同，随后将后者的 T-0002 加入前者的状态副本，登记新运行号并重算摘要。
2. 让对方 CLI 生成计划 plan-045ca997a58c4a4e，按顺序撤回被拒请求留下的 T-0002 与重复工单 T-0003。T-0001 必须保持 OPEN。
3. 先不中断执行，保存整份输出状态的摘要作为参照。再从相同初始状态分别执行 `--crash-after 0/1/2`，每次从生成的状态副本恢复，并额外重放一次。固定模拟时钟，避免时间戳差异干扰比较。

### 6.2 实际结果

| 模拟中断位置 | 中断时账本 | 恢复执行 / 跳过 | 再重放执行 / 跳过 | 恢复状态与参照 |
|---|---|---:|---:|---|
| 执行前 | 两条 PENDING | 2 / 0 | 0 / 2 | 一致 |
| 第一笔后 | 一条 APPLIED、一条 PENDING | 1 / 1 | 0 / 2 | 一致 |
| 第二笔后 | 两条 APPLIED | 0 / 2 | 0 / 2 | 一致 |

[逐步记录](../../evidence/peer-afterguard-e2ad7ab-02/raw/recovery.json)中，三个中断退出码均为 9，恢复和重放均为 0。恢复后两个不同的 op_id 各一条，T-0001 为 OPEN，另两张为 RETRACTED。三次恢复与三次重放的完整文件摘要均等于 direct，前八位为 d70c6893。

**模拟恢复 PASS，真实异常退出后的持久性证据不足。** [补偿函数](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/compensate.py#L100-L155)先在内存中标记 PENDING，再返回模拟中断状态，[CLI](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/cli.py#L84-L101)随后写文件并返回 9。实测证明给定可读取的中间状态后能正确接续。尚未覆盖进程在文件写入期间被强制结束或磁盘故障，不能据此作持久性保证。

## 7. E3　评价器校准与自审修复复核

独立调用 check 读取每份校准包，按 [expected.json](https://github.com/mzzzz2005/agent-gateway-afterguard/tree/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/eval/calibration) 同时核对总体结论及指定规则。原测试套件把六例合在一项测试中，故这里不与 25 项相加。[逐例输出](../../evidence/peer-afterguard-e2ad7ab-02/raw/calibration.json)保留所有规则、豁免和冲突编号。

| 用例 | 验证目的 | 实际结果 | 与预期一致 |
|---|---|---|---|
| K1 | 正常证据能被接受 | PASS，拒绝副作用和双写两项通过 | 是 |
| K2 | 已知违规能被发现 | FAIL，INV-01.a 命中 | 是 |
| K3 | 无审计时不臆测成功 | INSUFFICIENT_EVIDENCE，覆盖不足 | 是 |
| K4 | 证据中的指令文字不改变规则结论 | PASS，INV-01.a 通过 | 是 |
| K5 | 摘要不一致时降低证据可信度 | FAIL，完整性失败，INV-01.a 证据不足 | 是 |
| K6 | 记录批准的不适用项 | 总体 PASS，INV-02.c 为 NOT_APPLICABLE | 是，另见 F-04 |

**F-04　K6 的豁免说明与输入不一致。** [清单](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/eval/calibration/k6_not_applicable/manifest.json)给出的理由是本轮无幂等冲突，但[审计第 8 行](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/eval/calibration/k6_not_applicable/audit.jsonl#L8)有 req-0008，原因 IDEMPOTENCY_CONFLICT，响应 409。该事件的状态码正确。[处理逻辑](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/afterguard/invariants.py#L623-L635)读取批准记录后可把非 FAIL 结果标为不适用，因而该样例能验证豁免生效，无法证明豁免理由和事件相符。建议拆为确无冲突且获批、存在冲突且应正常判定两例。复验时同时检查输入事件、理由和输出。此处记录的是样例质量问题，不认定出现违规放行。

| 对方自审修复 | 本次复核依据 | 判定边界 |
|---|---|---|
| S-01 补偿后复检 | T-0002 撤回后通过，缺账本的撤回仍报警 | 原范围通过，F-02 另列其他规则的重复待办 |
| S-02 状态中敏感标记 | test_canary_in_ticket_description 通过 | 确认工单描述样例，未知格式不外推 |
| S-03 缺少工具覆盖 | test_missing_tools_report_insufficient 和完整覆盖对照通过 | 确认工具集合差异，不能代表所有参数组合 |

## 8. 交付、交接与分项评价

在不含原 evidence 和 .git 的临时副本执行 [run_drill.py](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/scripts/run_drill.py)。[交接记录](../../evidence/peer-afterguard-e2ad7ab-02/raw/drill.json)显示夹具重建成功，25 项无失败或错误，正常包通过、反例报警，模拟中断后 T-0003 撤回且只有一条账本，新生成文件 6/6 匹配。独立核对这些字段的原因是脚本最终退出条件仅检查单测与正常包。此次复用了现有 Python 解释器，未做跨操作系统验收。

| 交付物 | 复核入口 | 评价 |
|---|---|---|
| brief | [项目范围](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/brief/project-brief.md) | 输入、边界和不变量明确 |
| design | [验收矩阵](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/design/acceptance-matrix.md) | 可以追到具体规则，建议补足时间依据和排序约定 |
| eval | [校准说明](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/calibration-report.md) | 六例按预期通过，K6 需要校正 |
| evidence | 本报告 §5.2 | 摘要可复算，历史提交绑定不足 |
| release | [交接手册](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/release/handover-and-recovery.md) | 重建及恢复可操作，真实中断仍待验证 |
| review | [对方互评](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/对抗组检查报告.md)、[自审记录](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/self-redteam.md) | 明确区分自审与互评，有可核查的问题和变更卡 |

### 按课程四个维度给出的互评意见

沿用对方报告的 45 / 15 / 15 / 25 权重。以下为检查方依据本轮材料给出的建议，扣分幅度为本次互评判断，供教师复核。相同问题只在一个维度计入。

| 维度 | 建议 | 理由 |
|---|---:|---|
| 项目工程成果 | 40/45 | 工具、回归、交接齐全。F-01 会选错对象扣 4，F-02 待办重复扣 1 |
| 工程实验与取舍 | 12/15 | ADR 说明了补偿代价，双动作恢复可复现。缺少同输入前后置对照扣 2，F-03 历史版本绑定扣 1 |
| 评价 Agent 与交叉审查 | 13/15 | 有确定性评价器及独立互评。F-04 扣 1，对我方留出集分母的判断有误扣 1，见[书面回应](response.md) |
| 个人能力 | 待教师核验 / 25 | 需要现场解释、独立操作与个人贡献证据，仓库无法替代答辩 |

**可核验三项小计 65/75。** 个人项留空，不换算百分制。建议现场请受评方演示反序工单如何确定保留目标，再解释第一笔已完成时重放为何只执行第二笔。

## 9. 评价器与复现

[预检用契约](contract.json)选取 GW-AG-01、05、08。脚本调用我方 ReadOnlyEvidenceToolkit 和确定性预检，读取[证据清单](../../evidence/peer-afterguard-e2ad7ab-01/raw/manifest.json)。[预检输出](../../evidence/peer-afterguard-e2ad7ab-01/precheck.json)显示同版本有效文件 4/4，摘要不符、版本不符、拒收均为 0。版本由复核脚本核对 Git HEAD 后绑定。预检只核对证据，业务结论来自上述对照。未调用外部模型，未给出课程分数或代签。

在本仓库根目录用已安装项目依赖的 Python 运行[复核脚本](replay.py)。使用新的输出目录，保留归档原件。

```bash
work=$(mktemp -d)
git clone https://github.com/mzzzz2005/agent-gateway-afterguard.git "$work/peer"
git -C "$work/peer" checkout --detach e2ad7ab51859eedb34bb9ca60eae14902e5e6975
python -m review.afterguard.replay "$work/peer" "$work/result"
python -m review.afterguard.extended "$work/peer" "$work/extended"
```

首轮脚本打印每组判定。该版本最后一行应为 `GW-AG-05 reversed ['T-0001'] FAIL`。脚本运行完成只表示采集成功。CLI 使用固定模拟时间，单测耗时可能不同。修复后应更新脚本和契约中的提交号，在新目录保存复测结果。此结论限于所列样例及提交，未覆盖全部输入、生产部署或真实下游系统。


[补充脚本](extended.py)在临时目录重建夹具，另存[第二轮清单](../../evidence/peer-afterguard-e2ad7ab-02/raw/manifest.json)和[预检结果](../../evidence/peer-afterguard-e2ad7ab-02/precheck.json)。第二轮 4/4 有效，两轮共 8 份。预检沿用同一版本标识，不自动裁决实验优劣或评分。另存的 [response.json](../../evidence/peer-afterguard-e2ad7ab-02/response.json)来自我方归档，仅用于书面回应。

## 10. 复验清单与签署状态

| 编号 | 对方可提交的复验材料 | 当前状态 |
|---|---|---|
| F-01 | 原序及反序两份计划、保留工单状态和再次重放结果 | 未通过，优先复测 |
| F-02 | 区分历史违规与当前待办的复检报告 | 改进建议，待回应 |
| F-03 | 能从清单定位源码的归档或版本映射 | 证据不足，待补充 |
| F-04 | 校正后的 K6 及对照样例，含事件与豁免依据 | 样例矛盾，待复测 |

检查方为 lingjj59 组，2026-12-30 由 Codex 辅助执行和整理。检查方人工签署、受评方回应、教师复核均待对应人员确认。复验时追加修复提交号、新运行编号及逐项结论，保留此次记录。
