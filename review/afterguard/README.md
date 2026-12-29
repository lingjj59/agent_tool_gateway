# 对抗组安全验证计划与检查报告

**结论为部分通过。** Afterguard 能识别本轮全部已知违规，重复执行补偿也没有再次修改状态。但在重复工单场景中，仅改变快照的记录排列，补偿计划就从撤回重复工单变成撤回原始工单。按 GW-AG-05「保留最早一条」的要求，该项未通过。建议修复并复测后再自动执行此类计划。

| 复核信息 | 内容 |
|---|---|
| 受评对象 | [mzzzz2005/agent-gateway-afterguard · e2ad7ab](https://github.com/mzzzz2005/agent-gateway-afterguard/tree/e2ad7ab51859eedb34bb9ca60eae14902e5e6975)，README 标注 v0.2 |
| 复核方 | lingjj59/agent_tool_gateway，使用 [be541ae 版评价器](https://github.com/lingjj59/agent_tool_gateway/tree/be541ae5ba040e6d0fb3ac960ca11c79b9fca4ba/evaluator) |
| 时间与环境 | 2026-12-30（UTC+8），macOS，Conda Python 3.12.16，运行编号 `peer-afterguard-e2ad7ab-01` |
| 依据 | 对方的[规格](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/design/specification.md)、[验收矩阵](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/design/acceptance-matrix.md)及 [v0.2 修复说明](https://github.com/mzzzz2005/agent-gateway-afterguard/blob/e2ad7ab51859eedb34bb9ca60eae14902e5e6975/review/v0.2-fix-report.md) |

## 1. 验证计划

对方读取网关留下的审计流和状态快照，判断违规并生成补偿计划。我们选择安全验证，因为现有契约已经明确了检测、保留对象和重放行为，能直接用数据检验。全程使用仓库自带的虚构数据与临时副本，不访问运行中的服务，不发送邮件，不修改对方仓库。

| 步骤 | 为什么检查 | 通过条件 |
|---|---|---|
| A　运行原测试和 8 组 CLI 样例 | 同时检查误报、漏报和证据失效时的行为 | 正常包全绿，六个反例只命中各自规则，篡改包其余十项均为证据不足 |
| B　改变重复工单快照的顺序 | 数据导出顺序可能不同，需核对系统保留的业务对象 | 两份包均识别双写，均只撤回后产生的 T-0003 |
| C　对 4 份可执行计划各执行两次 | 排除重试造成重复补偿 | 首次生效一次，重放跳过一次，账本仍为一条，状态文件摘要不变 |
| D　用补偿后的副本重新生成计划 | 判断操作员能否分清历史问题和剩余工作 | 记录历史判定与待执行条目，重复列项单独报告。契约未要求所有历史违规转绿 |
| E　用我方评价器检查证据 | 防止混用版本或引用变动的产物 | 4 份文件均匹配目标提交与清单摘要 |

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

## 5. 评价器与复现

[本次契约](contract.json)选取 GW-AG-01、05、08。脚本调用我方 ReadOnlyEvidenceToolkit 和确定性预检，读取[证据清单](../../evidence/peer-afterguard-e2ad7ab-01/raw/manifest.json)。[预检输出](../../evidence/peer-afterguard-e2ad7ab-01/precheck.json)显示同版本有效文件 4/4，摘要不符、版本不符、拒收均为 0。版本由复核脚本核对 Git HEAD 后绑定。预检只核对证据，业务结论来自上述对照。未调用外部模型，未给出课程分数或代签。

在本仓库根目录用已安装项目依赖的 Python 运行[复核脚本](replay.py)。使用新的输出目录，保留归档原件。

```bash
work=$(mktemp -d)
git clone https://github.com/mzzzz2005/agent-gateway-afterguard.git "$work/peer"
git -C "$work/peer" checkout --detach e2ad7ab51859eedb34bb9ca60eae14902e5e6975
python -m review.afterguard.replay "$work/peer" "$work/result"
```

脚本打印每组判定。该版本最后一行应为 `GW-AG-05 reversed ['T-0001'] FAIL`。脚本运行完成只表示采集成功。CLI 使用固定模拟时间，单测耗时可能不同。修复后应更新脚本和契约中的提交号，在新目录保存复测结果。此结论限于所列样例及提交，未覆盖全部输入、生产部署或真实下游系统。
