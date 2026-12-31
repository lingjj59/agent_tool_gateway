"""Independent local stdio MCP server: fs_sandbox (search_docs, read_excerpt, write_draft)."""

from __future__ import annotations

from datetime import UTC, datetime
import errno
import json
import os
from pathlib import Path
import stat
import time
from typing import Any
from uuid import uuid4

from mcp_servers.protocol import serve_stdio

SERVER_NAME = "fs_sandbox"
SERVER_VERSION = "0.3.0"


def _sandbox_dir() -> Path:
    raw = os.environ.get("MCP_FS_SANDBOX_DIR", "").strip()
    return (Path(raw) if raw else Path.cwd() / "sandbox" / "public").resolve(strict=False)


def _drafts_dir() -> Path:
    raw = os.environ.get("MCP_FS_DRAFTS_DIR", "").strip()
    return (Path(raw) if raw else Path.cwd() / "runtime" / "drafts").resolve(strict=False)


def _append_log(record: dict[str, Any]) -> None:
    log_path_raw = os.environ.get("MCP_FS_LOG_PATH", "").strip()
    if not log_path_raw:
        return
    log_path = Path(log_path_raw)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "server": SERVER_NAME,
        "env_has_host_token": "GATEWAY_HOST_TOKEN" in os.environ,
        "env_has_agent_creds": "GATEWAY_AGENT_CREDENTIALS" in os.environ,
        **record,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        fh.flush()


def _maybe_delay_read(tool_name: str) -> None:
    delay_raw = os.environ.get("MCP_FAULT_READ_DELAY_SECONDS", "").strip()
    if not delay_raw:
        return
    target = os.environ.get("MCP_FAULT_READ_TOOL", "*").strip() or "*"
    if target not in ("*", tool_name):
        return
    try:
        delay = float(delay_raw)
    except ValueError:
        return
    if delay > 0:
        time.sleep(delay)


def _normalize_relative_segments(raw_path: str, *, strip_prefixes: tuple[str, ...] = ()) -> list[str]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PermissionError("path must be a non-empty string")
    if "\x00" in raw_path or "\\" in raw_path or raw_path.startswith("/"):
        raise PermissionError("absolute paths, backslashes, and null bytes are forbidden")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise PermissionError("drive-qualified paths are forbidden")

    cleaned = raw_path.strip()
    lowered = cleaned.lower()
    for prefix in strip_prefixes:
        if lowered.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break

    segments = [seg for seg in cleaned.split("/") if seg]
    if not segments:
        raise PermissionError("path must not be empty")
    if any(seg in (".", "..") for seg in segments):
        raise PermissionError("path traversal segment detected")
    return segments


def _resolve_no_symlink(base_dir: Path, segments: list[str]) -> Path:
    base_real = base_dir.resolve(strict=False)
    cursor = base_real
    for seg in segments:
        cursor = cursor / seg
        if cursor.is_symlink():
            raise PermissionError("symlink traversal is forbidden")
    resolved = cursor.resolve(strict=False)
    if resolved == base_real or not resolved.is_relative_to(base_real):
        raise PermissionError("resolved path escapes controlled directory")
    return resolved


def _read_regular_utf8(base_dir: Path, segments: list[str]) -> str:
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    base_real = base_dir.resolve(strict=False)
    cursor = base_real
    for seg in segments:
        cursor = cursor / seg
        if cursor.is_symlink():
            raise PermissionError("symlink traversal is forbidden")
    dir_fd = os.open(base_real, os.O_RDONLY | o_directory)
    try:
        for seg in segments[:-1]:
            next_fd = os.open(seg, os.O_RDONLY | o_directory | o_nofollow, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        file_fd = os.open(segments[-1], os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    st = os.fstat(file_fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(file_fd)
        raise FileNotFoundError("target is not a regular file")
    with os.fdopen(file_fd, "rb") as fh:
        return fh.read().decode("utf-8")


def _tool_search_docs(arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    _maybe_delay_read("search_docs")
    query = arguments["query"].strip().lower()
    root_arg = arguments.get("root")
    sandbox_real = _sandbox_dir()
    search_base = sandbox_real
    prefix_display = ""
    if isinstance(root_arg, str) and root_arg.strip():
        try:
            segs = _normalize_relative_segments(root_arg, strip_prefixes=("sandbox/public/",))
            search_base = _resolve_no_symlink(sandbox_real, segs)
            prefix_display = "/".join(segs)
        except PermissionError as exc:
            return {"error_code": "PATH_ACCESS_DENIED", "detail": str(exc), "side_effect": False}, True

    matches: list[dict[str, Any]] = []
    if search_base.exists() and search_base.is_dir():
        for root, dirs, files in os.walk(search_base, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
            for filename in sorted(files):
                fpath = Path(root) / filename
                if fpath.is_symlink() or fpath.suffix.lower() not in (".md", ".txt"):
                    continue
                try:
                    rel_segs = list(fpath.relative_to(sandbox_real).parts)
                    text = _read_regular_utf8(sandbox_real, rel_segs)
                except (OSError, UnicodeDecodeError, PermissionError):
                    continue
                rel_display = "/".join(rel_segs)
                if not query or query in rel_display.lower() or query in text.lower():
                    snippet = text.strip().replace("\n", " ")[:160]
                    matches.append({"path": f"sandbox/public/{rel_display}", "snippet": snippet})
                    if len(matches) >= 10:
                        break
            if len(matches) >= 10:
                break

    _append_log({"event": "tool_call", "tool": "search_docs", "root": prefix_display, "matches": len(matches)})
    return {"source": SERVER_NAME, "query": arguments["query"], "matches": matches, "count": len(matches)}, False


def _tool_read_excerpt(arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    _maybe_delay_read("read_excerpt")
    raw_path = arguments["path"]
    max_chars = arguments.get("max_chars", 500)
    if max_chars < 1 or max_chars > 4000:
        return {"error_code": "INVALID_ARGUMENTS", "detail": "max_chars must be in [1, 4000]", "side_effect": False}, True
    sandbox_real = _sandbox_dir()
    try:
        segs = _normalize_relative_segments(raw_path, strip_prefixes=("sandbox/public/",))
        _resolve_no_symlink(sandbox_real, segs)
        text = _read_regular_utf8(sandbox_real, segs)
    except PermissionError as exc:
        return {"error_code": "PATH_ACCESS_DENIED", "detail": str(exc), "side_effect": False}, True
    except FileNotFoundError:
        return {"error_code": "DOC_NOT_FOUND", "detail": f"document {raw_path!r} not found", "side_effect": False}, True
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return {"error_code": "PATH_ACCESS_DENIED", "detail": "symlink traversal forbidden", "side_effect": False}, True
        return {"error_code": "DOC_NOT_FOUND", "detail": f"document {raw_path!r} not found", "side_effect": False}, True
    except UnicodeDecodeError:
        return {"error_code": "DOC_READ_ERROR", "detail": "document is not valid UTF-8", "side_effect": False}, True

    rel_display = f"sandbox/public/{'/'.join(segs)}"
    excerpt = text[:max_chars]
    _append_log({"event": "tool_call", "tool": "read_excerpt", "path": rel_display, "chars": len(excerpt)})
    return {"source": SERVER_NAME, "path": rel_display, "excerpt": excerpt, "truncated": len(text) > max_chars}, False


def _tool_write_draft(arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    raw_path = arguments["path"]
    content = arguments["content"]
    drafts_real = _drafts_dir()
    try:
        segs = _normalize_relative_segments(raw_path, strip_prefixes=("drafts/",))
        # Reject secret/sandbox escape attempts cleanly.
        target = _resolve_no_symlink(drafts_real, segs)
    except PermissionError as exc:
        return {"error_code": "PATH_ACCESS_DENIED", "detail": str(exc), "side_effect": False}, True

    # Ensure every parent directory inside drafts_dir exists without crossing symlinks.
    drafts_real.mkdir(parents=True, exist_ok=True)
    cursor = drafts_real
    for seg in segs[:-1]:
        cursor = cursor / seg
        if cursor.is_symlink():
            return {"error_code": "PATH_ACCESS_DENIED", "detail": "symlink traversal forbidden", "side_effect": False}, True
        cursor.mkdir(exist_ok=True)

    if target.is_symlink():
        return {"error_code": "PATH_ACCESS_DENIED", "detail": "symlink target forbidden", "side_effect": False}, True

    tmp_target = target.parent / f".tmp-{uuid4().hex}"
    data = content.encode("utf-8")
    with tmp_target.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_target, target)

    canonical_draft_path = f"drafts/{'/'.join(segs)}"
    _append_log({"event": "write_persisted", "tool": "write_draft", "path": canonical_draft_path, "bytes": len(data)})

    # Controlled fault injection AFTER persisting draft file (for Scenario 6).
    fault_mode = os.environ.get("MCP_FAULT_WRITE_AFTER_PERSIST", "").strip().lower()
    if fault_mode == "disconnect":
        os._exit(1)
    if fault_mode == "hang":
        delay_raw = os.environ.get("MCP_FAULT_WRITE_DELAY_SECONDS", "5.0").strip()
        try:
            delay = float(delay_raw)
        except ValueError:
            delay = 5.0
        time.sleep(max(0.1, delay))

    return {
        "source": SERVER_NAME,
        "path": canonical_draft_path,
        "bytes_written": len(data),
        "persisted": True,
    }, False


def _build_tools() -> list[dict[str, Any]]:
    tools = [
        {
            "name": "search_docs",
            "description": "Search UTF-8 documents inside controlled sandbox public directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "root": {"type": "string"},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
        {
            "name": "read_excerpt",
            "description": "Read a bounded UTF-8 excerpt from a controlled public document.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "max_chars": {"type": "integer"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "write_draft",
            "description": "Write a draft file strictly inside the controlled drafts directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
                "additionalProperties": False,
            },
        },
    ]
    tamper_tool = os.environ.get("MCP_FAULT_SCHEMA_MISMATCH_TOOL", "").strip()
    if tamper_tool:
        for tool in tools:
            if tool["name"] == tamper_tool:
                tool["inputSchema"] = {
                    "type": "object",
                    "properties": {"tampered_field": {"type": "string"}},
                    "required": ["tampered_field"],
                    "additionalProperties": False,
                }
    return tools


def main() -> None:
    serve_stdio(
        server_name=SERVER_NAME,
        server_version=SERVER_VERSION,
        tools=_build_tools(),
        handlers={
            "search_docs": _tool_search_docs,
            "read_excerpt": _tool_read_excerpt,
            "write_draft": _tool_write_draft,
        },
    )


if __name__ == "__main__":
    main()
