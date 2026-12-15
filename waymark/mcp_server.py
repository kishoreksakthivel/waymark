"""Zero-dependency JSON-RPC 2.0 stdio MCP server (newline & Content-Length framing)."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, BinaryIO

from waymark import __version__
from waymark.cas import WaymarkStorageError
from waymark.cli import format_dag_log
from waymark.dag import NodeNotFoundError, format_compact_node_line
from waymark.engine import WaymarkEngine, parse_checkpoint_id
from waymark.merkle import TreeNotFoundError
from waymark.policy import PolicyViolationError

DEFAULT_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "waymark_read",
        "description": (
            "Read a UTF-8 file inside the sandboxed workspace (with optional 1-based "
            "line slicing). Recorded in the execution DAG and cached for 0ms replay."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path inside the workspace.",
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-based start line (inclusive).",
                },
                "end_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-based end line (inclusive).",
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass CAS spooling and replay reference deduplication to return full output.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_write",
        "description": (
            "Atomically write UTF-8 text content to a workspace file, updating the "
            "content-addressed Merkle snapshot and DAG."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path inside the workspace.",
                },
                "content": {
                    "type": "string",
                    "description": "Full UTF-8 file content to write.",
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass replay reference deduplication and diff spooling.",
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_patch",
        "description": (
            "Apply an exact deterministic search-and-replace patch to a UTF-8 file "
            "inside the workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path inside the workspace.",
                },
                "search": {
                    "type": "string",
                    "description": "Exact text to find (single or multi-match).",
                },
                "replace": {
                    "type": "string",
                    "description": "Replacement text.",
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass replay reference deduplication and diff spooling.",
                },
            },
            "required": ["path", "search", "replace"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_delete",
        "description": "Delete a file inside the workspace and record the new Merkle state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path inside the workspace.",
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass replay reference deduplication and diff spooling.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_exec",
        "description": (
            "Execute a shell command subject to .waymark/policy.json, capturing pre/post "
            "workspace file mutations in the DAG. Set deterministic=true to enable 0ms replay."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to run in the workspace root.",
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 30,
                    "description": "Command timeout in seconds (default: 30).",
                },
                "deterministic": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable 0ms replay lookup when pre-tree and command match.",
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass CAS output spooling and replay reference deduplication.",
                },
                "tail_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional trailing line count filter (full output remains in CAS).",
                },
                "grep_pattern": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional regex line filter applied before tail_lines (full output remains in CAS).",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_checkpoint",
        "description": "Capture an explicit labeled workspace snapshot node in the DAG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "label": {
                    "type": "string",
                    "default": "checkpoint",
                    "description": "Human-readable label for the checkpoint.",
                },
                "verbose": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include per-file paths in skipped file/symlink warnings.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_checkout",
        "description": (
            "Time-travel rewind or fork: restore workspace files to a recorded node_id "
            "and move HEAD (optionally naming a new branch)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Target DAG node ID to check out.",
                },
                "branch_name": {
                    "type": "string",
                    "description": "Optional branch name to create or switch to.",
                },
            },
            "required": ["node_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_diff",
        "description": "Compute added/removed/modified files and unified diffs between two DAG nodes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_a": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Base node ID.",
                },
                "node_b": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Target node ID.",
                },
            },
            "required": ["node_a", "node_b"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_log",
        "description": (
            "Inspect execution DAG nodes, branches, HEAD, and ASCII graph. "
            "Compact by default (ASCII DAG + one summary line per node); pass "
            "verbose=true or node_id to inspect full args and output payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "all": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include all branches instead of only current HEAD lineage.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Maximum number of recent nodes to include.",
                },
                "verbose": {
                    "type": "boolean",
                    "default": False,
                    "description": "Return full node dicts including parsed args and output payloads.",
                },
                "node_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional node ID (e.g. '5' or '#5') to inspect with full args and output.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_read_slice",
        "description": (
            "Read a 1-based inclusive line range from a spooled CAS blob "
            "(clamped to valid bounds and capped at max_output_chars)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "blob_hash": {
                    "type": "string",
                    "pattern": "^[0-9a-fA-F]{64}$",
                    "description": "64-character SHA-256 hex digest of the CAS blob.",
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "1-based start line (inclusive, default: 1).",
                },
                "end_line": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 100,
                    "description": "1-based end line (inclusive, default: 100).",
                },
            },
            "required": ["blob_hash"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_diff_since",
        "description": (
            "Compute Merkle tree diff and unified hunks between checkpoint_id "
            "and current workspace state (spooled via CAS if large)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "checkpoint_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Historical DAG node / checkpoint ID.",
                },
                "path_prefix": {
                    "type": "string",
                    "description": "Optional relative POSIX path prefix filter.",
                },
            },
            "required": ["checkpoint_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_stats",
        "description": (
            "Return JSON telemetry summary from token_ledger (total calls, mechanism "
            "breakdown, replay hit rate, raw vs. emitted chars, and est_tokens_saved)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "branch": {
                    "type": "string",
                    "description": "Optional branch name filter (defaults to all branches).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_config",
        "description": (
            "Read-only runtime configuration summary (effective root, allow_exec prefixes, "
            "default ignores, gitignore status, max file bytes, spool threshold, and auto-checkpoint rules)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_find",
        "description": "Find non-ignored, policy-readable files matching a glob pattern.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "glob_pattern": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Glob pattern (e.g. '*.py' or 'src/**/*.py') matched against relative paths.",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 100,
                    "description": "Maximum matching paths to return (default: 100).",
                },
            },
            "required": ["glob_pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_grep",
        "description": (
            "Search non-ignored, policy-readable UTF-8 text files by regex and return "
            "path:line_number:line_text matches."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Regular expression pattern to search for.",
                },
                "glob_filter": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional glob pattern restricting searched files.",
                },
                "max_matches": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 50,
                    "description": "Maximum number of matching lines to return (default: 50).",
                },
                "context_lines": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Context lines before and after each match (default: 0).",
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "waymark_batch_edit",
        "description": (
            "Atomically apply multiple write and patch edits across files. "
            "Pre-validates all edits in memory before mutating disk and records "
            "a single DAG node and Merkle tree snapshot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Ordered list of write/patch edit objects.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {
                                "type": "string",
                                "enum": ["write", "patch"],
                                "description": "Operation type: 'write' or 'patch'.",
                            },
                            "action": {
                                "type": "string",
                                "enum": ["write", "patch"],
                                "description": "Alias for 'op'.",
                            },
                            "path": {
                                "type": "string",
                                "minLength": 1,
                                "description": "Relative path inside the workspace.",
                            },
                            "content": {
                                "type": "string",
                                "description": "UTF-8 file content for 'write'.",
                            },
                            "search": {
                                "type": "string",
                                "description": "Exact search text for 'patch'.",
                            },
                            "replace": {
                                "type": "string",
                                "description": "Replacement text for 'patch'.",
                            },
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "expand": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass replay reference deduplication and diff spooling.",
                },
            },
            "required": ["edits"],
            "additionalProperties": False,
        },
    },
]

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    tool["name"]: tool["inputSchema"] for tool in TOOL_DEFINITIONS
}


def _validate_schema_value(
    tool_name: str, key: str, prop: dict[str, Any], val: Any
) -> None:
    expected_type = prop.get("type")
    if expected_type == "string":
        if not isinstance(val, str):
            raise TypeError(f"Argument '{key}' must be a string")
        min_len = prop.get("minLength")
        if min_len is not None and len(val) < int(min_len):
            raise ValueError(f"Argument '{key}' must have length >= {min_len}")
        pattern = prop.get("pattern")
        if pattern is not None and not re.match(pattern, val):
            raise ValueError(
                f"Argument '{key}' does not match required pattern {pattern}"
            )
        enum_vals = prop.get("enum")
        if enum_vals is not None and val not in enum_vals:
            raise ValueError(
                f"Argument '{key}' must be one of {', '.join(repr(v) for v in enum_vals)}"
            )
    elif expected_type == "integer":
        if isinstance(val, bool) or not isinstance(val, int):
            raise TypeError(f"Argument '{key}' must be an integer")
        minimum = prop.get("minimum")
        if minimum is not None and val < int(minimum):
            raise ValueError(f"Argument '{key}' must be >= {minimum}")
    elif expected_type == "boolean":
        if not isinstance(val, bool):
            raise TypeError(f"Argument '{key}' must be a boolean")
    elif expected_type == "array":
        if not isinstance(val, list):
            raise TypeError(f"Argument '{key}' must be an array")
        min_items = prop.get("minItems")
        if min_items is not None and len(val) < int(min_items):
            raise ValueError(f"Argument '{key}' must contain at least {min_items} item(s)")
        item_schema = prop.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(val):
                _validate_schema_value(tool_name, f"{key}[{idx}]", item_schema, item)
    elif expected_type == "object":
        if not isinstance(val, dict):
            raise TypeError(f"Argument '{key}' must be an object")
        _validate_tool_arguments(tool_name, prop, val, prefix=f"{key}.")


def _validate_tool_arguments(
    tool_name: str,
    schema: dict[str, Any],
    args: dict[str, Any],
    *,
    prefix: str = "",
) -> None:
    """Validate *args* strictly against a tool's JSON Schema `inputSchema`."""
    properties: dict[str, dict[str, Any]] = schema.get("properties", {})
    required: list[str] = schema.get("required", [])

    if schema.get("additionalProperties") is False:
        unknown = [f"{prefix}{k}" for k in args if k not in properties]
        if unknown:
            raise ValueError(
                f"Unknown argument(s) for {tool_name}: {', '.join(sorted(unknown))}"
            )

    for req_key in required:
        if req_key not in args or args[req_key] is None:
            raise KeyError(f"{prefix}{req_key}")

    for key, val in args.items():
        prop = properties.get(key)
        if prop is None or val is None:
            continue
        _validate_schema_value(tool_name, f"{prefix}{key}", prop, val)


def _set_binary_stdio_windows() -> None:
    """Prevent Windows CRT from translating LF <-> CRLF on stdin/stdout descriptors."""
    if os.name != "nt":
        return
    try:
        import msvcrt

        for stream in (sys.stdin, sys.stdout):
            if stream is not None:
                try:
                    fd = stream.fileno()
                    msvcrt.setmode(fd, os.O_BINARY)
                except (AttributeError, OSError, io.UnsupportedOperation):
                    pass
    except ImportError:
        pass


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("Unexpected EOF while reading Content-Length body")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _FramingParseError(Exception):
    """Raised when an incoming JSON-RPC frame cannot be parsed."""


class WaymarkMCPServer:
    """Stdio JSON-RPC 2.0 MCP server backed by `WaymarkEngine`."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        in_stream: BinaryIO | None = None,
        out_stream: BinaryIO | None = None,
        engine: WaymarkEngine | None = None,
    ) -> None:
        """Initialize the MCP server for *workspace_root*."""
        self.workspace_root = Path(workspace_root)
        self._owns_engine = engine is None
        self.engine = engine if engine is not None else WaymarkEngine(self.workspace_root)

        if in_stream is None or out_stream is None:
            _set_binary_stdio_windows()
        self.in_stream: BinaryIO = (
            in_stream if in_stream is not None else sys.stdin.buffer
        )
        self.out_stream: BinaryIO = (
            out_stream if out_stream is not None else sys.stdout.buffer
        )
        self._framing: str = "newline"

    def close(self) -> None:
        """Close the owned `WaymarkEngine`."""
        if self._owns_engine:
            self.engine.close()

    def __enter__(self) -> WaymarkMCPServer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _read_message(self) -> dict[str, Any] | list[Any] | None:
        """Read one JSON-RPC message using either newline or Content-Length framing."""
        while True:
            first_line = self.in_stream.readline()
            if not first_line:
                return None
            stripped = first_line.strip()
            if stripped:
                break

        if stripped.startswith(b"{") or stripped.startswith(b"["):
            self._framing = "newline"
            try:
                return json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise _FramingParseError(f"Invalid JSON message: {exc}") from exc

        # Parse Content-Length headers
        self._framing = "content-length"
        headers: dict[str, str] = {}
        line = first_line
        while True:
            header_text = line.decode("ascii", errors="replace").strip()
            if not header_text:
                break
            if ":" not in header_text:
                raise _FramingParseError(f"Malformed header line: {header_text!r}")
            name, value = header_text.split(":", 1)
            headers[name.strip().lower()] = value.strip()
            line = self.in_stream.readline()
            if not line:
                raise _FramingParseError("Unexpected EOF while reading headers")

        if "content-length" not in headers:
            raise _FramingParseError("Missing Content-Length header")
        try:
            length = int(headers["content-length"])
        except ValueError as exc:
            raise _FramingParseError(
                f"Invalid Content-Length: {headers['content-length']!r}"
            ) from exc
        if length < 0:
            raise _FramingParseError("Negative Content-Length")

        try:
            body = _read_exact(self.in_stream, length)
            return json.loads(body.decode("utf-8"))
        except (EOFError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _FramingParseError(f"Failed to read message body: {exc}") from exc

    def _write_message(self, payload: dict[str, Any]) -> None:
        """Write one JSON-RPC message matching the active client framing."""
        encoded = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if self._framing == "content-length":
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            self.out_stream.write(header + encoded)
        else:
            self.out_stream.write(encoded + b"\n")
        self.out_stream.flush()

    @staticmethod
    def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _jsonrpc_error(
        req_id: Any, code: int, message: str, data: Any = None
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    @staticmethod
    def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, separators=(",", ":"), ensure_ascii=False),
                }
            ],
            "structuredContent": payload,
            "isError": is_error,
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        schema = _TOOL_SCHEMAS.get(name)
        if schema is None:
            raise KeyError(f"Unknown tool: {name}")
        _validate_tool_arguments(name, schema, args)

        if name == "waymark_read":
            res = self.engine.fs_read(
                args["path"],
                start_line=args.get("start_line"),
                end_line=args.get("end_line"),
                expand=bool(args.get("expand", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_write":
            res = self.engine.fs_write(
                args["path"],
                args["content"],
                expand=bool(args.get("expand", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_patch":
            res = self.engine.fs_patch(
                args["path"],
                args["search"],
                args["replace"],
                expand=bool(args.get("expand", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_delete":
            res = self.engine.fs_delete(
                args["path"],
                expand=bool(args.get("expand", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_exec":
            timeout_val = args.get("timeout_sec")
            res = self.engine.shell_exec(
                args["command"],
                timeout_sec=30 if timeout_val is None else int(timeout_val),
                deterministic=bool(args.get("deterministic", False)),
                expand=bool(args.get("expand", False)),
                tail_lines=args.get("tail_lines"),
                grep_pattern=args.get("grep_pattern"),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_checkpoint":
            label_val = args.get("label")
            res = self.engine.checkpoint(
                label="checkpoint" if label_val is None else str(label_val),
                verbose=bool(args.get("verbose", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_checkout":
            res = self.engine.checkout(
                int(args["node_id"]),
                branch_name=args.get("branch_name"),
            )
            return self._tool_result({"ok": True, **res}, is_error=False)

        if name == "waymark_diff":
            node_a = self.engine.dag.get_node(int(args["node_a"]))
            node_b = self.engine.dag.get_node(int(args["node_b"]))
            diff = self.engine.merkle.diff_trees(
                node_a["post_tree_hash"], node_b["post_tree_hash"]
            )
            payload = {
                "ok": True,
                "node_a": int(args["node_a"]),
                "node_b": int(args["node_b"]),
                **diff,
            }
            return self._tool_result(payload, is_error=False)

        if name == "waymark_log":
            show_all = bool(args.get("all", False))
            limit = args.get("limit")
            verbose = bool(args.get("verbose", False))
            node_id_arg = args.get("node_id")
            head_id = self.engine.dag.get_head_id()
            ascii_dag = format_dag_log(
                self.engine.dag, show_all=show_all, limit=limit
            )

            if node_id_arg is not None:
                target_id = parse_checkpoint_id(node_id_arg)
                node = self.engine.dag.get_node(target_id)
                payload = {
                    "ok": True,
                    "active_branch": self.engine.dag.get_active_branch(),
                    "head_node_id": head_id,
                    "branches": self.engine.dag.get_branches(),
                    "ascii": ascii_dag,
                    "node": node,
                    "nodes": [node],
                }
                return self._tool_result(payload, is_error=False)

            nodes = (
                self.engine.dag.get_all_nodes()
                if show_all
                else self.engine.dag.get_lineage()
            )
            if limit is not None:
                limit_int = int(limit)
                if limit_int < 1:
                    raise ValueError("limit must be >= 1")
                nodes = nodes[-limit_int:]

            formatted_nodes: list[Any] = (
                nodes
                if verbose
                else [format_compact_node_line(n, head_id=head_id) for n in nodes]
            )
            payload = {
                "ok": True,
                "active_branch": self.engine.dag.get_active_branch(),
                "head_node_id": head_id,
                "branches": self.engine.dag.get_branches(),
                "ascii": ascii_dag,
                "nodes": formatted_nodes,
            }
            return self._tool_result(payload, is_error=False)

        if name == "waymark_read_slice":
            start_line = args.get("start_line")
            end_line = args.get("end_line")
            res = self.engine.read_slice(
                args["blob_hash"],
                start_line=1 if start_line is None else int(start_line),
                end_line=100 if end_line is None else int(end_line),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_diff_since":
            res = self.engine.diff_since(
                args["checkpoint_id"],
                path_prefix=args.get("path_prefix"),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_stats":
            res = self.engine.stats(branch=args.get("branch"))
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_config":
            res = self.engine.get_runtime_config()
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_find":
            max_res = args.get("max_results")
            res = self.engine.find_files(
                args["glob_pattern"],
                max_results=100 if max_res is None else int(max_res),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_grep":
            max_m = args.get("max_matches")
            ctx_l = args.get("context_lines")
            res = self.engine.grep_files(
                args["pattern"],
                glob_filter=args.get("glob_filter"),
                max_matches=50 if max_m is None else int(max_m),
                context_lines=0 if ctx_l is None else int(ctx_l),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        if name == "waymark_batch_edit":
            res = self.engine.batch_edit(
                args["edits"],
                expand=bool(args.get("expand", False)),
            )
            return self._tool_result(res, is_error=not bool(res.get("ok", True)))

        raise KeyError(f"Unknown tool: {name}")

    def handle_request(self, request: Any) -> dict[str, Any] | None:
        """Handle a single parsed JSON-RPC 2.0 message, returning None for notifications."""
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            req_id = request.get("id") if isinstance(request, dict) else None
            return self._jsonrpc_error(req_id, -32600, "Invalid Request")

        has_id = "id" in request
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params")

        if not isinstance(method, str):
            return (
                self._jsonrpc_error(req_id, -32600, "Invalid Request: missing method")
                if has_id
                else None
            )

        # Notifications carry no "id" and must never produce a response.
        if not has_id or method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_version = DEFAULT_PROTOCOL_VERSION
            if isinstance(params, dict) and isinstance(
                params.get("protocolVersion"), str
            ):
                client_version = params["protocolVersion"]
            return self._jsonrpc_result(
                req_id,
                {
                    "protocolVersion": client_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "waymark", "version": __version__},
                },
            )

        if method == "ping":
            return self._jsonrpc_result(req_id, {})

        if method == "tools/list":
            return self._jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return self._jsonrpc_error(
                    req_id, -32602, "Invalid params: 'name' string is required"
                )
            tool_name = params["name"]
            tool_args = params.get("arguments", {})
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_args, dict):
                return self._jsonrpc_error(
                    req_id, -32602, "Invalid params: 'arguments' must be an object"
                )

            try:
                result = self._dispatch_tool(tool_name, tool_args)
            except KeyError as exc:
                msg = str(exc)
                if msg.startswith("'Unknown tool:") or "Unknown tool:" in msg:
                    return self._jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
                return self._jsonrpc_result(
                    req_id,
                    self._tool_result(
                        {"ok": False, "error": f"Missing required argument: {exc}"},
                        is_error=True,
                    ),
                )
            except PolicyViolationError as exc:
                return self._jsonrpc_result(
                    req_id,
                    self._tool_result(exc.to_dict(), is_error=True),
                )
            except (
                WaymarkStorageError,
                NodeNotFoundError,
                TreeNotFoundError,
                ValueError,
                TypeError,
            ) as exc:
                return self._jsonrpc_result(
                    req_id,
                    self._tool_result(
                        {"ok": False, "error": str(exc)}, is_error=True
                    ),
                )
            return self._jsonrpc_result(req_id, result)

        return self._jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def run(self) -> None:
        """Process JSON-RPC messages until EOF on `in_stream`."""
        while True:
            try:
                message = self._read_message()
            except _FramingParseError as exc:
                self._write_message(
                    self._jsonrpc_error(None, -32700, f"Parse error: {exc}")
                )
                continue

            if message is None:
                break

            if isinstance(message, list):
                if not message:
                    self._write_message(
                        self._jsonrpc_error(None, -32600, "Invalid Request: empty batch")
                    )
                    continue
                for item in message:
                    response = self.handle_request(item)
                    if response is not None:
                        self._write_message(response)
            else:
                response = self.handle_request(message)
                if response is not None:
                    self._write_message(response)


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint for launching the stdio MCP server."""
    parser = argparse.ArgumentParser(
        prog="waymark-mcp",
        description="Run the Waymark stdio MCP server.",
    )
    parser.add_argument(
        "-C",
        "--workspace",
        default=".",
        help="Workspace root directory (default: current directory).",
    )
    args = parser.parse_args(argv)
    with WaymarkMCPServer(Path(args.workspace)) as server:
        server.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
