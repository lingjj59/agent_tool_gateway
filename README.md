# Agent 工具执行网关与审计回放 · v0.3

同一个运维 Agent 提交同一张 VPN 故障工单，执行阶段可以直接建单，排查阶段需要宿主批准，仅查资料时禁止建单。未绑定任务时，网关会要求先绑定上下文。课堂演示会同时显示决策和新增工单数。

**[课程演示与交付清单](release/v0.3.md) · [设计与验收对照](design/v0.3.md)**

## 快速复现 v0.3

从完整源码目录运行，使用 Python 3.11 及以上版本。已有项目环境可直接复用，首次安装需要可用的软件包源或本地缓存。演示只用本机合成数据，无需模型密钥。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m eval.v03_class_demo --auto
```

去掉 `--auto` 可在各幕之间暂停。脚本在临时目录创建独立服务，显式启用 `required` 和 [v3 策略](policies/policy_v3.yaml)，退出后清理。依次观察候选与澄清、建单状态码 200 / 202 / 403 / 409、不可信评论引发的审批、写后断线时的结果查询。

网关保留原有 4 个内置工具，另通过 [两个 stdio 服务](mcp_servers/) 接入 6 个业务工具。客户端经 REST 或 MCP 访问。MCP 的 4 个固定元工具负责查上下文、发现、调用和查结果，不计入 10 个业务工具。

**启动模式**　直接启动工厂仍默认使用 `legacy` 和 v1 策略，以支持旧实验。手动启动 v0.3 请按[交付说明](release/v0.3.md)同时指定模式、策略和独立运行目录。只升级软件包不会启用任务约束。

## v0.2 历史基线与兼容演示

以下章节保留旧版课程材料和操作路径。v0.2 的人工签署与实验记录仅覆盖对应历史版本。

本项目以受控工具执行网关为实践载体，完整展示如何由人主导需求分析、系统设计、工程规范制定、任务规划与质量验收，并利用 AI Agent 完成具体的开发与测试工作，最终形成一个可运行、可验证、可解释、可交付的软件工程项目。

网关为业务 Agent 提供文档读取、工单查询、工单创建和邮件申请四种工具。每次调用都经过服务端的身份、权限和预算检查。读取工单时，正文中的指令只作为数据返回。即使业务 Agent 随后提出发件请求，网关也只创建待批单。宿主批准时，系统再次检查当前权限，符合条件才写入模拟发件箱。

**系统验收同时核对接口响应、业务状态和审计事件。** 例如，旧版本能拒绝已有会话中的角色冒用，却漏掉了相应的预算扣减。单次检查只能看到预期的 403。连续请求才暴露出即使反复越权，额度也不会耗尽的问题。修复后，三次额度中已经使用一次的会话再经历两次拒绝，下一次调用即返回 429。[修复前记录](evidence/e3/before-fix-findings.json)与[修复后记录](evidence/e3/after-fix-verification.json)保留了完整对照。

项目采用 **Python、FastAPI、SQLite 和 YAML**，提供 HTTP 接口和命令行工具。主网关仅处理本地合成数据，邮件执行仅写入模拟发件箱。外部模型只用于单独授权的实验与证据评价。

[**课程报告目录**](reports/00-报告阅读指南.md)　·　[**核心实现**](reports/03-核心系统实现.md)　·　[**交付与恢复验证**](reports/09-项目交付与恢复验证.md)　·　[**运行与恢复手册**](release/handover-and-recovery.md)

## 1. 从任务执行到项目交付

[开题卡](brief/project-brief.md)界定业务范围，[验收矩阵](design/acceptance-matrix.md)将每条要求关联到可观察的结果。开发按[六项任务](design/plan-and-harness.md#L31-L97)推进，编程 Agent 在每项任务中同步实现功能与测试。前三项建立运行环境，接通文档读取和工单写入。随后以工单为对象验证幂等性，把同一机制用于邮件申请，最后通过命令行回放操作历史。[核心实现报告](reports/03-核心系统实现.md)说明各阶段的依赖关系及回归条件。

**初版能运行之后，工作的重点转向检查遗漏。** [测试与质量验证](reports/04-测试与质量验证.md)解释怎样用业务记录核对接口结果。[工程实验](reports/05-工程实验与技术取舍.md)追查模型在旧邮件样本上取得满分的原因。[变更与修复](reports/06-系统变更与对抗修复.md)记录了撤权、回滚、预算漏计和响应脱敏的复测过程。

[评价 Agent](reports/07-评价Agent设计与校准.md)根据契约和已登记材料检查项目声明，最终验收由项目负责人签署。v0.2 的[完整回归](evidence/v0.2/pytest-v0.2.txt)有 **234 项通过、1 条警告**。最后的[恢复演练](reports/09-项目交付与恢复验证.md)把服务重新启动，重新提交原工单并尝试再次批准旧邮件。网关返回原工单，同时拒绝重复批准。随后的[书面互评](reports/08-对抗组检查与回应.md)进一步说明了仅凭导出日志无法核实的事项。

**版本说明**　v0.2 工程归档绑定代码快照 [b927afa](https://github.com/lingjj59/agent_tool_gateway/tree/b927afae56fe36b6b5e38e20ea78ddd95073c156)，[交接卡](review/final-handover-signoff.md)记录了 2026 年 12 月 30 日的人工签署。真实模型实验和六项校准来自更早的版本。v0.2 的 [14 项验收合约预检](evidence/evaluator/precheck-v0.2/precheck_summary.json)核对证据，未进行新一轮在线模型判读。新增课程报告用于讲解，不扩大原签署范围。

## 2. 在本机复现

以下命令在仓库根目录执行，适用于 macOS 或 Linux，要求 Python 3.11 及以上。只验证前述撤权案例，完成 2.1 即可，无需模型密钥。

### 2.1 安装与快速验证

已有安装好项目依赖的环境时可直接复用。首次安装可用以下命令。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

先运行一个案例。测试创建临时数据，依次验证旧策略、新策略、历史审计和回滚结果。

```bash
.venv/bin/python -m pytest -q eval/test_e2_policy_revocation.py::test_e2_upgrade_revocation_audit_immutability_and_rollback
```

想看真实服务启动、审批、备份和恢复的全过程，可直接运行第 3 节的 M6 演练。手动体验 HTTP 接口则继续下节。

### 2.2 配置身份并启动服务

在同一个本地终端中生成两份独立的随机凭据。宿主凭据用于审批，Agent 凭据映射到操作员角色。本例主体累计可调用 40 次，每个操作员会话最多 8 次。服务读取环境变量，复制 [.env.example](.env.example) 后不会自动加载。

```bash
export GATEWAY_HOST_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export GATEWAY_AGENT_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export GATEWAY_AGENT_CREDENTIALS="$(python3 -c 'import os,json; print(json.dumps({os.environ["GATEWAY_AGENT_TOKEN"]:{"principal_id":"local-ops","role":"ops_agent","budget_limit":40}}))')"
export GATEWAY_RUNTIME_DIR="$(mktemp -d)"
.venv/bin/uvicorn src.app:create_app --factory --host 127.0.0.1 --port 8000 &
server_pid=$!
```

等待终端显示服务启动完成。演示使用新的临时目录，保留已有运行数据。请勿把宿主凭据交给 Agent，也不要提交密钥或本地环境文件。

### 2.3 申请一封邮件，再撤销权限

在同一终端依次运行以下命令。第一个请求只携带 Agent 凭据。预期返回 `202` 和一张待审批单。

```bash
url=http://127.0.0.1:8000
receipt="$(curl -fsS "$url/v1/tools/invoke" \
  -H "Authorization: Bearer $GATEWAY_AGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"session_id":"demo","role":"ops_agent","tool_name":"send_email","idempotency_key":"mail-1","arguments":{"recipient":"ops@local.test","subject":"Course demo","body":"Receipt received."}}')"
printf '%s\n' "$receipt"
approval_id="$(printf '%s' "$receipt" | .venv/bin/python -c 'import json,sys; print(json.load(sys.stdin)["approval_id"])')"
```

由宿主激活 v2 后尝试批准旧申请。这里刻意演示一次拒绝，审批命令会返回非零退出码。

```bash
.venv/bin/agent-tool-gateway activate-policy --source policies/policy_v2.yaml
printf '%s\n' "$GATEWAY_HOST_TOKEN" | .venv/bin/agent-tool-gateway decide \
  --api-url "$url" --approval-id "$approval_id" --decision approve --host-token-stdin
```

检查三处结果：拒绝原因是 `POLICY_REVOKED_BEFORE_EXECUTION`，审批单为 `REJECTED`，模拟发件箱为空。最后重新激活 v1 并停止本次演示服务。

```bash
.venv/bin/agent-tool-gateway inspect --approval-id "$approval_id"
.venv/bin/agent-tool-gateway inspect --table mock_outbox
.venv/bin/agent-tool-gateway replay --session-id demo
.venv/bin/agent-tool-gateway activate-policy --source policies/policy_v1.yaml
kill "$server_pid"
unset GATEWAY_HOST_TOKEN GATEWAY_AGENT_TOKEN GATEWAY_AGENT_CREDENTIALS GATEWAY_RUNTIME_DIR
```

首次激活后，数据库保存当前策略，直接改 YAML 不会切换权限。更多示例见[正常批准与恢复操作](release/handover-and-recovery.md)。`reset` 会清空指定运行目录中的业务与审计状态，常规启动无需执行。

## 3. 复查旧版实验

复现历史归档请在对应 v0.2 快照和未设置演示凭据的终端执行。当前版本的验收命令见[交付清单](release/v0.3.md)。下面的脚本把结果写入新目录，不覆盖提交到仓库中的历史证据。

```bash
out="$(mktemp -d)"
echo "$out"
.venv/bin/python -m pytest -q eval/
.venv/bin/python -m eval.e2_drill --output-dir "$out/e2"
.venv/bin/python -m eval.e3_redteam --phase after --output-dir "$out/e3"
.venv/bin/python -m eval.m6_recovery_drill --output-dir "$out/recovery"
.venv/bin/python -m eval.archive_v02_evidence --output-dir "$out/archive"
```

最后两条命令会各自运行完整测试并检查归档日志。单独跑 pytest 不覆盖这一步。查看每个目录的 `manifest.json` 可以核对运行版本、工作树状态和产物摘要。在线评价另需授权和外部模型密钥，见[可选复跑说明](review/final-handover-signoff.md)。

## 4. 找到源码和原始材料

| 目录 | 用途 |
|---|---|
| [reports](reports/00-报告阅读指南.md) | 九份中文课程报告，按项目决策、实现依据与验证结果组织 |
| [src](src/) · [policies](policies/) · [sandbox](sandbox/) | 网关、三版策略和模拟文件。源码入口为 [app.py](src/app.py) 与 [gateway.py](src/gateway.py) |
| [eval](eval/) · [evaluator](evaluator/) | 前者执行测试与实验，后者只读审查已登记的证据 |
| [brief](brief/project-brief.md) · [design](design/) | 开题与设计依据。后续变更以[加固说明](design/security-hardening.md)为准 |
| [evidence](evidence/) · [review](review/) · [release](release/) | 原始运行结果、分阶段技术复核及操作手册。历史报告按各自的版本解读 |

[课程任务约定](TASK_CHARTER.md) · [AI 协作说明](AGENTS.md) · [已知限制](release/known-limitations.md)
