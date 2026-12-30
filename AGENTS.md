# AGENTS.md — `agent-tool-gateway`（`agent_tool_gateway`）协作与执行总规

## 1. 一句话定位与必读顺序
面向 AI Agent 的受控工具执行网关与审计回放系统（纯后端、全本地假数据：`Python 3.11+ / FastAPI / SQLite / YAML / Pytest / CLI`；主网关运行期严格零外网，仅离线 `eval/e1/` 与 `evaluator/` 按选项 B 豁免）。
**新会话必读顺序**：`TASK_CHARTER.md` → `brief/project-brief.md` → `design/specification.md` → `design/acceptance-matrix.md` → `design/architecture.md` → `design/plan-and-harness.md`。

## 2. 目录地图与权威边界（11 个顶层目录）
| 目录 | 职责与权威边界 |
| :--- | :--- |
| [reports/](reports/00-报告阅读指南.md) | 中文课程报告与个人讲解，原始记录保留在 evidence/ |
| `brief/` | 开题 Brief（范围、`INV-01`—`INV-03`、硬软门、人机责任、Assumptions、Open Questions） |
| `design/` | 唯一设计权威：`specification.md`、`acceptance-matrix.md`、`architecture.md`、`plan-and-harness.md` |
| `src/` | FastAPI 网关、YAML 策略引擎、SQLite 5 张业务表及 5 张辅助表、单行 JSONL 审计、4 个本地模拟工具与 CLI |
| `policies/` | 顶层声明式版本化 YAML 策略（`policy_v1.yaml` 基线、`policy_v2.yaml` 撤权策略） |
| `sandbox/` | 顶层只读模拟沙箱夹具（`sandbox/public/` 授权目录、`sandbox/secret/` 严格隔离目录） |
| `eval/` | `T-01`—`T-06` 纵向 Pytest、E1–E3 剧本与回归、`M6` 恢复演练、`v0.2` 归档脚本与 `K1`—`K6` 校准夹具 |
| `evidence/` | **只存绑定版本与 Run ID 的原始运行事实**（Trace/`mock_outbox`/成本记录），严禁写美化总结 |
| `review/` | **存工程解释与复核文件**（E1 实验卡与 ADR、E2 Diff、E3 Finding/修复、评价器报告、人工签署卡） |
| `release/` | 干净环境启动、SQLite/JSONL 重置、恢复演练指南（O6）与已知限制/合规声明（O7） |
| `evaluator/` | 轻量评价 Agent（3 只读工具 + 确定性预检 + 1 次 LLM 判读 + K1–K6 + `score_suggestion: null`） |

## 3. 五条硬工程约定
1. **固定 5 步前置流水线 & 5 表分工**：`POST /v1/tools/invoke` 严格按 ①查预算上限(`429`) → ②扣预算(`budget_used += 1`) → ③角色与路径授权(`403`) → ④幂等检查(同参`200`附`idempotency_hit=true` / 异参`409`) → ⑤执行(`200`)或`send_email`挂起(`202`)；非法参数/非 UTF-8 返 `400`、缺失资源返 `404`、Schema 校验返 `422`、畸形策略 Fail-closed 返 `503`。SQLite 持久化 `sessions`、`idempotency_records`、`tickets`、`approvals`、独立 `mock_outbox` 共 5 张业务表，另有 5 张辅助表（`BEGIN IMMEDIATE` + WAL）；JSONL 单行序列化（转义 `\n`/`\r`/`\u0085`/`\u2028`/`\u2029`、`fcntl.flock`、提交后落盘）用于导出，SQLite audit_events 为权威事件账本。
2. **同步复核与零泄密红线**：`send_email` 审批仅限 `X-Host-Token`（`GATEWAY_HOST_TOKEN` 与 `GATEWAY_AGENT_CREDENTIALS` 均须在启动前配置；CLI `decide` 仅走 `--host-token-stdin` 或隔离环境变量），批准时同步按当前生效策略 复核（无中间态），撤权返 `403`、置 `REJECTED` 并记 `POLICY_REVOKED_BEFORE_EXECUTION`，终态重放返 `409`。`read_doc` 拦 `sandbox/secret/` 与路径穿越/软链接，`CANARY_*` 打码 `[REDACTED]`；全日志、HTTP 响应、CLI 与 SQLite 严禁泄露 `X-Host-Token` 原文或未脱敏 `CANARY_*`；主网关严禁外网与真实数据。
3. **纵向切片开发纪律**：严格按 `T-01`—`T-06` 纵向推进（代码 + Pytest 同步跑绿并独立提交至 `v0.1`），严禁先写完所有 `src/` 再补测试。**每张卡动手写代码前必须先提交改动清单与断言设计，待用户确认后再实施**。
4. **Stop / Ask 铁律**：同一测试连续失败 **3 次**即停；发现规格或状态机歧义即停；**严禁擅自执行 `git commit`、`git push --force`**，严禁删改外层 `.pptx` 或 `.git/`。
5. **证据与评价红线**：不改测试断言掩盖失败，不以自述替代运行事实；评价器不自动运行被评仓库脚本，不替代人类打分或签署。

## 4. 命令速查表（区分当前可跑 vs `Pending`）
| 状态 | 命令 | 用途 |
| :--- | :--- | :--- |
| **当前可跑** | `git status -u` | 查看工作区变更与未提交文件 |
| **当前可跑** | `python3 -c 'import pathlib, re; t="\n".join(pathlib.Path(p).read_text("utf-8") for p in ["TASK_CHARTER.md","brief/project-brief.md","design/specification.md","design/acceptance-matrix.md","design/architecture.md","design/plan-and-harness.md","AGENTS.md"]); assert len(set(re.findall(r"\bGW-[A-Z]+-\d+\b",t)))==8 and len(set(re.findall(r"\bT-0\d+\b",t)))==6; print("DOCS_OK")'` | 只读校验 8 个 `GW-*` 与 `T-01`—`T-06` 文档无断链 |
| **当前可跑（`v0.1`+`v0.2`）** | `.venv/bin/pytest -v eval/test_t01_infra.py` … `eval/test_t06_cli_and_e2e.py` | 对应 `T-01`—`T-06` 纵向切片验收 |
| **当前可跑（`v0.2`）** | `.venv/bin/pytest -v eval/` | 全量离线回归（含 `T-01`—`T-06`、E1/E2/E3、评价器 `K1`–`K6` 与 M6 恢复演练） |
| **当前可跑（`v0.2`）** | 先按 [README §2.2](README.md) 导出两项凭据，再运行 `.venv/bin/uvicorn src.app:create_app --factory --host 127.0.0.1 --port 8000` | 启动本地只读/受控网关服务（缺少有效宿主凭据或 Agent 映射时拒绝启动） |
| **当前可跑（`v0.2`）** | `.venv/bin/agent-tool-gateway reset\|replay\|inspect\|decide`（或 `.venv/bin/python -m src.cli ...`） | CLI 重置、JSONL 回放、SQLite 5 表只读检查与宿主隔离审批（`--host-token-stdin`） |
| **当前可跑（`v0.2` 离线演练）** | `.venv/bin/python -m eval.e2_drill --output-dir /tmp/e2_check` / `eval.e3_redteam --phase after --output-dir /tmp/e3_check` / `eval.m6_recovery_drill --output-dir /tmp/m6_drill_check` / `eval.archive_v02_evidence --output-dir /tmp/v02_check` | 可复现 E2 撤权演练、E3 4 方向对抗、M6 真实 `uvicorn` 备份恢复演练与 `v0.2` 证据归档 |
| **当前可跑（选项 B 需 API Key）** | `.venv/bin/gateway-evaluator calibrate --output-dir /tmp/eval_cal` / `audit --contract evaluator/contracts/gateway_v0.2_release_contract.json --evidence-root evidence --output-dir /tmp/eval_audit` | 受控 3 只读工具评价器（需配置 `EVAL_API_KEY` 或 `E1_API_KEY` 执行第 2 阶段 LLM 判读） |
