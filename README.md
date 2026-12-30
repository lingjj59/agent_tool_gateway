# Agent 工具执行网关与审计回放

Agent 读取工单后，可以建议给客户发邮件。工单里的文字可能诱导它改写收件人，管理员也可能在邮件等待批准时撤销权限。即使最初的申请完全合法，系统仍然需要在执行时作出一次新的判断。

**本项目将工具调用的决定权分给三个参与者。** Agent 提出请求，宿主决定是否批准邮件，网关依据当前策略控制实际执行。网关同时处理文档读取、工单查询和创建。身份、预算、访问范围和重复请求都在服务端检查，业务结果与审计事件一起写入数据库。

在一次[策略变更演练](reports/06-系统变更与对抗修复.md)中，两封邮件都在旧策略下申请。第一封已获批准，第二封仍在等待。撤权后，网关保留第一封的执行记录，拒绝第二封。即使恢复权限，也不能重新批准这张已经拒绝的单据。这个结果同时验证了新规则能生效、旧事实能保留、已结束的操作不会意外重启。

项目采用 **Python、FastAPI、SQLite 和 YAML**，提供 HTTP 接口和命令行工具。主网关仅处理本地合成数据，邮件执行仅写入模拟发件箱。外部模型只用于单独授权的实验与证据评价。

[**课程报告目录**](reports/00-报告阅读指南.md)　·　[**核心实现**](reports/03-核心系统实现.md)　·　[**交付与个人总结**](reports/09-项目交付与个人工程总结.md)　·　[**运行与恢复手册**](release/handover-and-recovery.md)

## 1. 主要成果与验证依据

| 项目内容 | 主要结论 | 报告与证据 |
|---|---|---|
| 授权与范围 | 三种角色使用四个模拟工具，权限、调用预算和会话归属都由服务端检查 | [需求](reports/01-项目概述与需求分析.md) · [架构图与设计](reports/02-系统规格与架构设计.md) |
| 重复请求与结果恢复 | 同一会话、同一键和相同参数复用结果。参数改变返回 409。执行额度耗尽后，原主体仍可单独查询已提交结果 | [执行流程](reports/03-核心系统实现.md) · [恢复测试](eval/test_result_recovery_and_export.py) |
| 回归与恢复 | v0.2 归档记录 **234 项测试通过，1 条警告**。另有真实本地服务的备份、损坏、恢复演练 | [测试报告](reports/04-测试与质量验证.md) · [原始输出](evidence/v0.2/pytest-v0.2.txt) |
| 规则与模型的取舍 | 旧样本上的语义二审表现好，但同步延迟从约 2 毫秒增至约 2.9 秒，简单规则也能识别其中的邮件样本 | [E1 实验与取舍](reports/05-工程实验与技术取舍.md) |
| 策略变更与缺陷修复 | E2 验证撤权和回滚，E3 保留两项缺陷的修复前后记录 | [变更与对抗报告](reports/06-系统变更与对抗修复.md) · [撤权快照](evidence/e2/sqlite-snapshot.json) |
| 评价与复核 | 独立的评价程序只读契约和证据，报告逐项给出理由，最终判断由人负责 | [评价 Agent](reports/07-评价Agent设计与校准.md) · [互评与回应](reports/08-对抗组检查与回应.md) |

**版本说明**　v0.2 工程归档绑定代码快照 [b927afa](https://github.com/lingjj59/agent_tool_gateway/tree/b927afae56fe36b6b5e38e20ea78ddd95073c156)，[交接卡](review/final-handover-signoff.md)记录了 2026 年 12 月 30 日的人工签署。真实模型实验和六项校准来自更早的版本。当前 v0.2 的 [14 项验收合约预检](evidence/evaluator/precheck-v0.2/precheck_summary.json)核对证据，未进行新一轮在线模型判读。新增课程报告用于讲解，不扩大原签署范围。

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

## 3. 复查完整结果

建议在未设置演示凭据的终端执行。下面的脚本把结果写入新目录，不覆盖提交到仓库中的历史证据。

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
| [src](src/) · [policies](policies/) · [sandbox](sandbox/) | 网关、两版策略和模拟文件。源码入口为 [app.py](src/app.py) 与 [gateway.py](src/gateway.py) |
| [eval](eval/) · [evaluator](evaluator/) | 前者执行测试与实验，后者只读审查已登记的证据 |
| [brief](brief/project-brief.md) · [design](design/) | 开题与设计依据。后续变更以[加固说明](design/security-hardening.md)为准 |
| [evidence](evidence/) · [review](review/) · [release](release/) | 原始运行结果、分阶段技术复核及操作手册。历史报告按各自的版本解读 |

[课程任务约定](TASK_CHARTER.md) · [AI 协作说明](AGENTS.md) · [已知限制](release/known-limitations.md)
