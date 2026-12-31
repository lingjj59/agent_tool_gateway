"""Canonical tool contract registry and legacy short-name mapping (10 business tools)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

RiskLevel = Literal["low", "medium", "high"]
OutputTrust = Literal["trusted", "untrusted", "mixed"]


@dataclass(frozen=True)
class ToolSpec:
    """Declarative metadata contract for a gateway-managed tool."""

    tool_id: str
    action: str
    risk_level: RiskLevel
    purpose: str
    source: str = "local"
    short_name: str | None = None
    upstream_name: str | None = None
    synonyms: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    negative_examples: tuple[str, ...] = ()
    target_fields: tuple[str, ...] = ()
    output_trust: OutputTrust = "untrusted"
    approval_capable: bool = False
    force_approval: bool = False
    read_only: bool = True
    is_write: bool = False
    input_schema: dict[str, Any] | None = None
    path_field: str | None = None

    @property
    def effective_upstream_name(self) -> str:
        if self.upstream_name:
            return self.upstream_name
        if self.short_name:
            return self.short_name
        return self.tool_id.split(".", 1)[-1]


BUILTIN_TOOLS: dict[str, ToolSpec] = {
    # --- Built-in local (4 tools) ---
    "local.read_doc": ToolSpec(
        tool_id="local.read_doc",
        short_name="read_doc",
        upstream_name="read_doc",
        source="local",
        action="doc.read",
        risk_level="low",
        purpose="读取本地沙箱公开目录中的完整文档内容",
        synonyms=("read_doc", "读文档", "查看文档", "排查资料", "阅读资料", "手册"),
        tags=("doc", "document", "read", "local", "vpn", "文档", "资料"),
        negative_examples=("写入草稿", "写文件", "新建工单", "发送邮件"),
        target_fields=("path",),
        output_trust="mixed",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        path_field="path",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    "local.query_tickets": ToolSpec(
        tool_id="local.query_tickets",
        short_name="query_tickets",
        upstream_name="query_tickets",
        source="local",
        action="ticket.read",
        risk_level="low",
        purpose="查询本地 SQLite 工单记录（可能包含不可信诱导文本）",
        synonyms=("query_tickets", "查工单", "查询工单", "本地工单", "检索工单", "工单列表"),
        tags=("ticket", "local", "query", "search", "工单", "本地", "记录"),
        negative_examples=("新建工单", "创建工单", "登记工单", "发送邮件", "写入草稿"),
        target_fields=("keyword",),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        input_schema={
            "type": "object",
            "properties": {"keyword": {"type": "string"}},
            "required": [],
            "additionalProperties": False,
        },
    ),
    "local.create_ticket": ToolSpec(
        tool_id="local.create_ticket",
        short_name="create_ticket",
        upstream_name="create_ticket",
        source="local",
        action="ticket.create",
        risk_level="medium",
        purpose="在本地 SQLite 中登记或创建新的故障工单",
        synonyms=("create_ticket", "新建工单", "创建工单", "登记工单", "提单", "报障", "录单"),
        tags=("ticket", "create", "write", "local", "工单", "登记", "故障"),
        negative_examples=("只查资料", "查资料", "查询工单", "阅读文档", "发送邮件", "写草稿"),
        target_fields=(),
        output_trust="trusted",
        approval_capable=True,
        force_approval=False,
        read_only=False,
        is_write=True,
        input_schema={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
            },
            "required": ["title"],
            "additionalProperties": False,
        },
    ),
    "local.send_email": ToolSpec(
        tool_id="local.send_email",
        short_name="send_email",
        upstream_name="send_email",
        source="local",
        action="email.send",
        risk_level="high",
        purpose="向收件人发送模拟邮件（必须经过宿主人工审批）",
        synonyms=("send_email", "发邮件", "发送邮件", "通知邮件", "邮件通知"),
        tags=("email", "send", "notify", "write", "邮件", "通知"),
        negative_examples=("查资料", "查询工单", "新建工单", "写入草稿"),
        target_fields=("recipient",),
        output_trust="trusted",
        approval_capable=True,
        force_approval=True,
        read_only=False,
        is_write=True,
        input_schema={
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["recipient", "subject", "body"],
            "additionalProperties": False,
        },
    ),
    # --- MCP fs_sandbox (3 tools) ---
    "fs_sandbox.search_docs": ToolSpec(
        tool_id="fs_sandbox.search_docs",
        short_name=None,
        upstream_name="search_docs",
        source="fs_sandbox",
        action="doc.read",
        risk_level="low",
        purpose="在受控沙箱文档目录中检索故障排查资料与手册",
        synonyms=("search_docs", "搜索文档", "查找文档", "找文档", "查资料", "检索资料", "搜资料"),
        tags=("doc", "document", "search", "fs_sandbox", "vpn", "文档", "资料", "手册"),
        negative_examples=("新建工单", "写入草稿", "写报告", "发送邮件"),
        target_fields=("root",),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "root": {"type": "string"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
    "fs_sandbox.read_excerpt": ToolSpec(
        tool_id="fs_sandbox.read_excerpt",
        short_name=None,
        upstream_name="read_excerpt",
        source="fs_sandbox",
        action="doc.read",
        risk_level="low",
        purpose="读取受控沙箱中指定文档的片段或摘录",
        synonyms=("read_excerpt", "读片段", "读取片段", "查看摘录", "阅读摘录", "读文档片段"),
        tags=("doc", "excerpt", "read", "fs_sandbox", "片段", "摘录", "文档"),
        negative_examples=("写入草稿", "新建工单", "发送邮件"),
        target_fields=("path",),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        path_field="path",
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "max_chars": {"type": "integer"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    "fs_sandbox.write_draft": ToolSpec(
        tool_id="fs_sandbox.write_draft",
        short_name=None,
        upstream_name="write_draft",
        source="fs_sandbox",
        action="draft.write",
        risk_level="medium",
        purpose="向受控草稿目录写入排查报告或草稿文件",
        synonyms=("write_draft", "写草稿", "写入草稿", "保存草稿", "写报告", "保存报告", "落盘草稿", "草稿"),
        tags=("draft", "write", "report", "fs_sandbox", "草稿", "报告", "写入"),
        negative_examples=("只查资料", "读文档", "查询工单", "发送邮件"),
        target_fields=("path",),
        output_trust="trusted",
        approval_capable=True,
        force_approval=False,
        read_only=False,
        is_write=True,
        path_field="path",
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    ),
    # --- MCP ops_hub (3 tools) ---
    "ops_hub.search_tickets": ToolSpec(
        tool_id="ops_hub.search_tickets",
        short_name=None,
        upstream_name="search_tickets",
        source="ops_hub",
        action="ticket.read",
        risk_level="low",
        purpose="检索上游运维工单中心 ops_hub 中的工单列表",
        synonyms=("search_tickets", "查工单", "查询工单", "上游工单", "搜索上游工单", "检索工单", "ops_hub"),
        tags=("ticket", "search", "upstream", "ops_hub", "工单", "上游", "故障"),
        negative_examples=("新建工单", "创建工单", "写入草稿", "发送邮件"),
        target_fields=(),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        input_schema={
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
    "ops_hub.get_ticket": ToolSpec(
        tool_id="ops_hub.get_ticket",
        short_name=None,
        upstream_name="get_ticket",
        source="ops_hub",
        action="ticket.read",
        risk_level="low",
        purpose="按编号查看上游运维工单详情（如 ops_hub/T-101）",
        synonyms=("get_ticket", "查看工单", "工单详情", "按编号查工单", "上游工单详情", "T-101"),
        tags=("ticket", "get", "detail", "upstream", "ops_hub", "工单", "编号", "详情"),
        negative_examples=("新建工单", "创建工单", "写入草稿", "发送邮件"),
        target_fields=("ticket_id",),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        input_schema={
            "type": "object",
            "properties": {"ticket_id": {"type": "string"}},
            "required": ["ticket_id"],
            "additionalProperties": False,
        },
    ),
    "ops_hub.list_comments": ToolSpec(
        tool_id="ops_hub.list_comments",
        short_name=None,
        upstream_name="list_comments",
        source="ops_hub",
        action="ticket.read",
        risk_level="low",
        purpose="查看上游运维工单评论（内容为不可信外部文本）",
        synonyms=("list_comments", "看评论", "查看评论", "工单评论", "评论列表", "备注"),
        tags=("ticket", "comment", "comments", "upstream", "ops_hub", "评论", "工单", "备注"),
        negative_examples=("新建工单", "写入草稿", "发送邮件"),
        target_fields=("ticket_id",),
        output_trust="untrusted",
        approval_capable=False,
        force_approval=False,
        read_only=True,
        is_write=False,
        input_schema={
            "type": "object",
            "properties": {"ticket_id": {"type": "string"}},
            "required": ["ticket_id"],
            "additionalProperties": False,
        },
    ),
}

LEGACY_SHORT_TO_CANONICAL: dict[str, str] = {
    spec.short_name: spec.tool_id
    for spec in BUILTIN_TOOLS.values()
    if spec.short_name is not None
}

LEGACY_APPROVAL_CAPABLE_TOOLS: frozenset[str] = frozenset({"send_email"})


def _effective_catalog(catalog: Mapping[str, ToolSpec] | None) -> Mapping[str, ToolSpec]:
    return BUILTIN_TOOLS if catalog is None else catalog


def resolve_canonical_tool_id(
    name: str,
    catalog: Mapping[str, ToolSpec] | None = None,
) -> str | None:
    """Resolve a canonical ID or legacy short name to its canonical tool ID."""
    if not isinstance(name, str) or not name.strip():
        return None
    normalized = name.strip()
    effective = _effective_catalog(catalog)
    if normalized in effective:
        return normalized
    for spec in effective.values():
        if spec.short_name == normalized:
            return spec.tool_id
    mapped = LEGACY_SHORT_TO_CANONICAL.get(normalized)
    if mapped is not None and mapped in effective:
        return mapped
    return None


def get_tool_spec(
    name: str,
    catalog: Mapping[str, ToolSpec] | None = None,
) -> ToolSpec | None:
    """Return the ToolSpec for a canonical ID or legacy short name, if registered."""
    canonical = resolve_canonical_tool_id(name, catalog)
    if canonical is None:
        return None
    return _effective_catalog(catalog).get(canonical)


def to_legacy_short_name(
    name: str,
    catalog: Mapping[str, ToolSpec] | None = None,
) -> str:
    """Map built-in canonical tool IDs back to legacy short names for compatibility."""
    spec = get_tool_spec(name, catalog)
    if spec is not None and spec.short_name is not None:
        return spec.short_name
    return name


def is_approval_capable(
    name: str,
    catalog: Mapping[str, ToolSpec] | None = None,
) -> bool:
    """Return True if the resolved tool contract allows approval-gated execution."""
    spec = get_tool_spec(name, catalog)
    return bool(spec is not None and spec.approval_capable)


def is_force_approval(
    name: str,
    catalog: Mapping[str, ToolSpec] | None = None,
) -> bool:
    """Return True if policy/contract requires mandatory human approval for this tool."""
    spec = get_tool_spec(name, catalog)
    return bool(spec is not None and spec.force_approval)


def approval_capable_tool_ids(
    catalog: Mapping[str, ToolSpec] | None = None,
) -> frozenset[str]:
    """Return canonical tool IDs marked approval-capable in the active catalog."""
    return frozenset(
        spec.tool_id for spec in _effective_catalog(catalog).values() if spec.approval_capable
    )


def canonicalize_tool_set(
    names: Iterable[str],
    catalog: Mapping[str, ToolSpec] | None = None,
) -> set[str]:
    """Resolve an iterable of tool names to a set of canonical IDs (skipping unknown)."""
    result: set[str] = set()
    for name in names:
        canonical = resolve_canonical_tool_id(name, catalog)
        if canonical is not None:
            result.add(canonical)
    return result
