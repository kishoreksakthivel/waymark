"""Core execution engine wrapping filesystem & shell tools with DAG + 0ms replay."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from waymark.cas import atomic_write_bytes, safe_unlink
from waymark.config import WaymarkConfig
from waymark.dag import ExecutionDAG
from waymark.merkle import DEFAULT_MAX_FILE_SIZE_BYTES, WorkspaceMerkle, format_tree_diff
from waymark.policy import CapabilityPolicy
from waymark.slicer import (
    format_replay_hit_pointer,
    read_cas_slice,
    spool_output,
)

DEFAULT_WAYMARKIGNORE = "\n".join(
    [
        "# Waymark default ignore patterns",
        ".git/",
        ".waymark/",
        "__pycache__/",
        "*.py[cod]",
        "node_modules/",
        "target/",
        ".venv/",
        "venv/",
        ".DS_Store",
        "Thumbs.db",
        "",
    ]
)


def canonicalize_args(args: dict[str, Any]) -> tuple[str, str]:
    """Return `(canonical_json, sha256_hex)` for tool arguments."""
    args_json = json.dumps(args, sort_keys=True, separators=(",", ":"))
    args_hash = hashlib.sha256(args_json.encode("utf-8")).hexdigest()
    return args_json, args_hash


def _decode_subprocess_output(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def normalize_command(command: str) -> str:
    """Collapse unquoted whitespace runs in *command* while preserving quoted literals."""
    tokens: list[str] = []
    quote: str | None = None
    in_space = False
    s = command.strip()
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if quote is not None:
            tokens.append(ch)
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and s[i + 1] == '"':
                tokens.append(s[i + 1])
                i += 1
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            in_space = False
            tokens.append(ch)
            i += 1
            continue
        if ch.isspace():
            if not in_space:
                tokens.append(" ")
                in_space = True
            i += 1
            continue
        in_space = False
        tokens.append(ch)
        i += 1
    return "".join(tokens).strip()


def parse_checkpoint_id(checkpoint_id: str | int) -> int:
    """Parse a checkpoint / node identifier (`'5'`, `'#5'`, or `5`) into a positive integer."""
    if isinstance(checkpoint_id, bool):
        raise ValueError(f"Invalid checkpoint_id: {checkpoint_id!r}")
    if isinstance(checkpoint_id, int):
        node_id = checkpoint_id
    elif isinstance(checkpoint_id, str):
        cleaned = checkpoint_id.strip()
        if cleaned.startswith("#"):
            cleaned = cleaned[1:].strip()
        if not cleaned or not cleaned.isdigit():
            raise ValueError(f"Invalid checkpoint_id: {checkpoint_id!r}")
        node_id = int(cleaned)
    else:
        raise ValueError(f"Invalid checkpoint_id: {checkpoint_id!r}")
    if node_id < 1:
        raise ValueError(f"checkpoint_id must be >= 1, got {node_id}")
    return node_id


class WaymarkEngine:
    """Sandboxed, DAG-tracked, deterministically replayable execution runtime."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        policy: CapabilityPolicy | None = None,
        merkle: WorkspaceMerkle | None = None,
        dag: ExecutionDAG | None = None,
        replay_enabled: bool = True,
        max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    ) -> None:
        """Initialize the engine for *workspace_root*."""
        self.workspace_root = Path(workspace_root)
        self.waymark_dir = self.workspace_root / ".waymark"
        self.replay_enabled = bool(replay_enabled)

        self._owns_merkle = merkle is None
        self.merkle = (
            merkle
            if merkle is not None
            else WorkspaceMerkle(
                self.workspace_root,
                max_file_size_bytes=max_file_size_bytes,
            )
        )
        self.dag = dag if dag is not None else ExecutionDAG(self.merkle)
        self.policy = (
            policy
            if policy is not None
            else CapabilityPolicy.from_workspace(self.workspace_root, auto_create=False)
        )

    def close(self) -> None:
        """Close owned storage connections."""
        if self._owns_merkle:
            self.merkle.close()

    def __enter__(self) -> WaymarkEngine:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def reload_policy(self) -> CapabilityPolicy:
        """Reload `.waymark/policy.json` from disk."""
        self.policy = CapabilityPolicy.from_workspace(
            self.workspace_root, auto_create=False
        )
        return self.policy

    def get_config(self) -> WaymarkConfig:
        """Lazily load `.waymark/config.json`, falling back to defaults if missing."""
        return WaymarkConfig.from_workspace(self.workspace_root)

    def reload_config(self) -> WaymarkConfig:
        """Reload `.waymark/config.json` from disk."""
        return self.get_config()

    def _effective_spool_chars(
        self,
        *,
        tool_name: str,
        command: str | None = None,
        path: str | None = None,
    ) -> tuple[int, WaymarkConfig]:
        """Resolve `max_output_chars` precedence: Policy rule -> config.json -> 4000."""
        cfg = self.get_config()
        policy_limit = self.policy.get_max_output_chars(
            tool_name=tool_name,
            command=command,
            path=path,
        )
        effective = policy_limit if policy_limit is not None else cfg.output_spool_chars
        return effective, cfg

    def _compute_workspace_delta(
        self,
        *,
        pre_tree_hash: str,
        post_tree_hash: str,
        effective_spool_chars: int,
        config: WaymarkConfig,
    ) -> tuple[str | None, str | None, int, int]:
        """Return `(delta_text, delta_blob_hash, raw_chars, emitted_chars)` when trees differ."""
        if pre_tree_hash == post_tree_hash:
            return None, None, 0, 0
        diff = self.merkle.diff_trees(pre_tree_hash, post_tree_hash)
        raw_delta = format_tree_diff(diff, label="workspace_delta")
        spool_res = spool_output(
            raw_delta,
            self.merkle.cas,
            effective_spool_chars=effective_spool_chars,
            exit_code=0,
            config=config,
        )
        return (
            spool_res.text,
            spool_res.blob_hash,
            spool_res.raw_chars,
            spool_res.emitted_chars,
        )

    def _finalize_write_mutation(
        self,
        *,
        tool_name: str,
        args_json: str,
        args_hash: str,
        pre_tree_hash: str,
        post_tree_hash: str,
        payload: dict[str, Any],
        effective_spool_chars: int,
        config: WaymarkConfig,
        started_at: float,
    ) -> dict[str, Any]:
        """Attach Merkle post-mutation delta (spooled if large) and commit DAG + ledger."""
        delta_text, delta_blob_hash, d_raw, d_emit = self._compute_workspace_delta(
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            effective_spool_chars=effective_spool_chars,
            config=config,
        )
        mech = "passthrough"
        raw_chars: int | None = None
        emitted_chars: int | None = None
        if delta_text is not None:
            payload["workspace_delta"] = delta_text
            if delta_blob_hash is not None:
                payload["delta_blob_hash"] = delta_blob_hash
                payload["raw_chars"] = d_raw
                payload["emitted_chars"] = d_emit
                mech = "cas_spool"
            else:
                mech = "merkle_diff"
            raw_chars = d_raw
            emitted_chars = d_emit

        return self._record_result(
            tool_name=tool_name,
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            started_at=started_at,
            ledger_mechanism=mech,
            ledger_raw_chars=raw_chars,
            ledger_emitted_chars=emitted_chars,
        )

    def init(self, force: bool = False) -> dict[str, Any]:
        """Initialize `.waymark/`, default `policy.json`, `.waymarkignore`, and root node."""
        self.waymark_dir.mkdir(parents=True, exist_ok=True)
        policy_path = CapabilityPolicy.write_default_policy(
            self.workspace_root, force=force
        )
        ignore_path = self.workspace_root / ".waymarkignore"
        if force or not ignore_path.is_file():
            atomic_write_bytes(ignore_path, DEFAULT_WAYMARKIGNORE.encode("utf-8"))

        self.reload_policy()

        existing_head = self.dag.get_head_id()
        if existing_head is not None and not force:
            head_node = self.dag.get_node(existing_head)
            return {
                "initialized": False,
                "already_initialized": True,
                "node_id": existing_head,
                "branch_name": self.dag.get_active_branch(),
                "tree_hash": head_node["post_tree_hash"],
                "policy_path": str(policy_path),
                "ignore_path": str(ignore_path),
            }

        t0 = time.perf_counter()
        stats = self.merkle.snapshot_with_stats()
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        args_json, args_hash = canonicalize_args({"action": "init", "force": force})
        output_payload = {
            "ok": True,
            "exit_code": 0,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
        }
        node_id = self.dag.record_node(
            tool_name="init",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=stats.tree_hash,
            post_tree_hash=stats.tree_hash,
            output_json=json.dumps(output_payload, separators=(",", ":")),
            exit_code=0,
            effect_kind="init",
            is_deterministic=False,
            duration_ms=duration_ms,
        )
        return {
            "initialized": True,
            "already_initialized": False,
            "node_id": node_id,
            "branch_name": self.dag.get_active_branch(),
            "tree_hash": stats.tree_hash,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
            "policy_path": str(policy_path),
            "ignore_path": str(ignore_path),
        }

    def checkpoint(self, label: str = "checkpoint") -> dict[str, Any]:
        """Record an explicit labeled snapshot node in the execution DAG."""
        t0 = time.perf_counter()
        stats = self.merkle.snapshot_with_stats()
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        args_json, args_hash = canonicalize_args({"label": label})
        output_payload = {
            "ok": True,
            "label": label,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
            "exit_code": 0,
        }
        node_id = self.dag.record_node(
            tool_name="checkpoint",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=stats.tree_hash,
            post_tree_hash=stats.tree_hash,
            output_json=json.dumps(output_payload, separators=(",", ":")),
            exit_code=0,
            effect_kind="checkpoint",
            is_deterministic=False,
            duration_ms=duration_ms,
        )
        return {
            **output_payload,
            "node_id": node_id,
            "duration_ms": duration_ms,
            "replayed": False,
            "pre_tree_hash": stats.tree_hash,
            "post_tree_hash": stats.tree_hash,
        }

    def _try_replay(
        self,
        *,
        tool_name: str,
        args_json: str,
        args_hash: str,
        pre_tree_hash: str,
        effect_kind: str,
        expand: bool = False,
        config: WaymarkConfig | None = None,
    ) -> dict[str, Any] | None:
        if not self.replay_enabled:
            return None

        hit = self.dag.find_replay_hit(pre_tree_hash, tool_name, args_hash)
        if hit is None:
            return None

        cfg = config if config is not None else self.get_config()
        active_branch = self.dag.get_active_branch()
        already_on_branch = self.dag.has_branch_emitted_replay(
            active_branch, pre_tree_hash, tool_name, args_hash
        )

        post_tree_hash = hit["post_tree_hash"]
        if post_tree_hash != pre_tree_hash:
            self.merkle.restore_tree(post_tree_hash, base_tree_hash=pre_tree_hash)

        hit_out = dict(hit["output"])
        if "raw_chars" in hit_out and isinstance(hit_out["raw_chars"], int):
            orig_raw_chars = int(hit_out["raw_chars"])
        elif tool_name == "fs_read":
            orig_raw_chars = len(str(hit_out.get("content", "")))
        elif tool_name == "shell_exec":
            orig_raw_chars = (
                len(str(hit_out.get("stdout", "")))
                + len(str(hit_out.get("stderr", "")))
                + len(str(hit_out.get("workspace_delta", "")))
            )
        else:
            delta_text = hit_out.get("workspace_delta")
            orig_raw_chars = (
                len(str(delta_text)) if delta_text is not None else len(hit["output_json"])
            )

        if already_on_branch and cfg.replay_dedup_mode == "reference" and not expand:
            pointer, _ = format_replay_hit_pointer(
                checkpoint_id=hit["node_id"],
                raw_chars=orig_raw_chars,
                status="unchanged",
            )
            ref_payload: dict[str, Any] = {
                "ok": bool(hit_out.get("ok", True)),
                "exit_code": int(hit_out.get("exit_code", 0)),
                "replay_ref": True,
                "raw_chars": orig_raw_chars,
                "emitted_chars": len(pointer),
            }
            if "blob_hash" in hit_out:
                ref_payload["blob_hash"] = hit_out["blob_hash"]

            if tool_name == "fs_read":
                ref_payload.update(
                    {
                        "path": hit_out.get("path"),
                        "content": pointer,
                        "total_lines": hit_out.get("total_lines", 0),
                        "start_line": hit_out.get("start_line", 0),
                        "end_line": hit_out.get("end_line", 0),
                    }
                )
            elif tool_name == "shell_exec":
                ref_payload.update(
                    {
                        "command": hit_out.get("command"),
                        "stdout": pointer,
                        "stderr": "",
                        "timed_out": bool(hit_out.get("timed_out", False)),
                    }
                )
            else:
                if "path" in hit_out:
                    ref_payload["path"] = hit_out["path"]
                if "bytes_written" in hit_out:
                    ref_payload["bytes_written"] = hit_out["bytes_written"]
                if "replacements" in hit_out:
                    ref_payload["replacements"] = hit_out["replacements"]
                ref_payload["message"] = pointer

            node_id = self.dag.record_node(
                tool_name=tool_name,
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=post_tree_hash,
                output_json=json.dumps(ref_payload, separators=(",", ":")),
                exit_code=hit["exit_code"],
                effect_kind=effect_kind,
                is_deterministic=True,
                duration_ms=0,
                replayed=True,
            )
            self.dag.record_token_ledger(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name=tool_name,
                mechanism="replay_ref",
                raw_chars=orig_raw_chars,
                emitted_chars=len(pointer),
            )
            ref_payload.update(
                {
                    "node_id": node_id,
                    "replayed_from_node_id": hit["node_id"],
                    "replayed": True,
                    "duration_ms": 0,
                    "pre_tree_hash": pre_tree_hash,
                    "post_tree_hash": post_tree_hash,
                }
            )
            return ref_payload

        # Expand previously spooled output from CAS if caller explicitly set expand=True.
        if expand and hit_out.get("spooled") and isinstance(hit_out.get("blob_hash"), str):
            raw_blob_text = self.merkle.cas.get_text(hit_out["blob_hash"])
            if tool_name == "fs_read":
                hit_out["content"] = raw_blob_text
                hit_out["spooled"] = False
                hit_out["expanded"] = True
                hit_out["emitted_chars"] = len(raw_blob_text)
            elif tool_name == "shell_exec":
                stream_kind = hit_out.get("spooled_stream", "stdout")
                if stream_kind == "stderr":
                    hit_out["stderr"] = raw_blob_text
                else:
                    hit_out["stdout"] = raw_blob_text
                    if stream_kind == "combined":
                        hit_out["stderr"] = ""
                hit_out["spooled"] = False
                hit_out["expanded"] = True
                hit_out["emitted_chars"] = len(str(hit_out.get("stdout", ""))) + len(
                    str(hit_out.get("stderr", ""))
                )

        if expand and isinstance(hit_out.get("delta_blob_hash"), str):
            hit_out["workspace_delta"] = self.merkle.cas.get_text(
                hit_out["delta_blob_hash"]
            )

        stored_json = json.dumps(hit_out, separators=(",", ":"))
        node_id = self.dag.record_node(
            tool_name=tool_name,
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_json=stored_json,
            exit_code=hit["exit_code"],
            effect_kind=effect_kind,
            is_deterministic=True,
            duration_ms=0,
            replayed=True,
        )

        if hit_out.get("spooled") or hit_out.get("delta_blob_hash"):
            mech = "cas_spool"
            emitted_chars = int(hit_out.get("emitted_chars", orig_raw_chars))
        elif pre_tree_hash != post_tree_hash:
            mech = "merkle_diff"
            emitted_chars = orig_raw_chars
        else:
            mech = "passthrough"
            emitted_chars = orig_raw_chars

        self.dag.record_token_ledger(
            branch=active_branch,
            checkpoint_id=str(node_id),
            tool_name=tool_name,
            mechanism=mech,
            raw_chars=orig_raw_chars,
            emitted_chars=emitted_chars,
        )

        result = dict(hit_out)
        result.update(
            {
                "node_id": node_id,
                "replayed_from_node_id": hit["node_id"],
                "replayed": True,
                "duration_ms": 0,
                "pre_tree_hash": pre_tree_hash,
                "post_tree_hash": post_tree_hash,
            }
        )
        return result

    def _record_result(
        self,
        *,
        tool_name: str,
        args_json: str,
        args_hash: str,
        pre_tree_hash: str,
        post_tree_hash: str,
        output_payload: dict[str, Any],
        exit_code: int,
        effect_kind: str,
        is_deterministic: bool,
        started_at: float,
        ledger_mechanism: str = "passthrough",
        ledger_raw_chars: int | None = None,
        ledger_emitted_chars: int | None = None,
    ) -> dict[str, Any]:
        duration_ms = int(round((time.perf_counter() - started_at) * 1000))
        output_json = json.dumps(output_payload, separators=(",", ":"))
        node_id = self.dag.record_node(
            tool_name=tool_name,
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_json=output_json,
            exit_code=exit_code,
            effect_kind=effect_kind,
            is_deterministic=is_deterministic,
            duration_ms=duration_ms,
            replayed=False,
        )

        raw_val = len(output_json) if ledger_raw_chars is None else ledger_raw_chars
        emitted_val = (
            raw_val if ledger_emitted_chars is None else ledger_emitted_chars
        )
        self.dag.record_token_ledger(
            branch=self.dag.get_active_branch(),
            checkpoint_id=str(node_id),
            tool_name=tool_name,
            mechanism=ledger_mechanism,
            raw_chars=raw_val,
            emitted_chars=emitted_val,
        )

        return {
            **output_payload,
            "node_id": node_id,
            "replayed": False,
            "duration_ms": duration_ms,
            "pre_tree_hash": pre_tree_hash,
            "post_tree_hash": post_tree_hash,
        }

    def fs_read(
        self,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        *,
        expand: bool = False,
    ) -> dict[str, Any]:
        """Read a UTF-8 file inside the workspace with policy checks, spooling, and replay."""
        resolved_path, rel_posix = self.policy.check_read(path)
        if start_line is not None and start_line < 1:
            raise ValueError("start_line must be >= 1")
        if end_line is not None and end_line < 1:
            raise ValueError("end_line must be >= 1")
        if (
            start_line is not None
            and end_line is not None
            and end_line < start_line
        ):
            raise ValueError("end_line must be >= start_line")

        args_json, args_hash = canonicalize_args(
            {"end_line": end_line, "path": rel_posix, "start_line": start_line}
        )
        pre_tree_hash = self.merkle.snapshot()
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_read", path=rel_posix
        )

        replayed = self._try_replay(
            tool_name="fs_read",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="read",
            expand=expand,
            config=cfg,
        )
        if replayed is not None:
            return replayed

        t0 = time.perf_counter()
        if not resolved_path.is_file():
            err_msg = f"File not found: {rel_posix}"
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": err_msg,
            }
            return self._record_result(
                tool_name="fs_read",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="read",
                is_deterministic=True,
                started_at=t0,
                ledger_mechanism="passthrough",
                ledger_raw_chars=len(err_msg),
                ledger_emitted_chars=len(err_msg),
            )

        try:
            raw_bytes = resolved_path.read_bytes()
            if b"\x00" in raw_bytes:
                raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "NUL byte present")
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            err_msg = f"File is not valid UTF-8 text: {rel_posix}"
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": err_msg,
            }
            return self._record_result(
                tool_name="fs_read",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="read",
                is_deterministic=True,
                started_at=t0,
                ledger_mechanism="passthrough",
                ledger_raw_chars=len(err_msg),
                ledger_emitted_chars=len(err_msg),
            )

        lines = text.splitlines(keepends=True)
        total_lines = len(lines)
        if start_line is None and end_line is None:
            selected = text
            actual_start = 1 if total_lines > 0 else 0
            actual_end = total_lines
        else:
            s_idx = (start_line or 1) - 1
            e_idx = end_line if end_line is not None else total_lines
            sliced = lines[s_idx:e_idx]
            selected = "".join(sliced)
            actual_start = (start_line or 1) if sliced else 0
            actual_end = s_idx + len(sliced) if sliced else 0

        raw_chars = len(selected)
        payload = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "content": selected,
            "total_lines": total_lines,
            "start_line": actual_start,
            "end_line": actual_end,
        }
        mech = "passthrough"
        emitted_chars = raw_chars

        if not expand and raw_chars > effective_spool_chars:
            spool_res = spool_output(
                selected,
                self.merkle.cas,
                effective_spool_chars=effective_spool_chars,
                exit_code=0,
                config=cfg,
            )
            if spool_res.spooled:
                payload.update(
                    {
                        "content": spool_res.text,
                        "spooled": True,
                        "blob_hash": spool_res.blob_hash,
                        "raw_chars": spool_res.raw_chars,
                        "emitted_chars": spool_res.emitted_chars,
                    }
                )
                mech = "cas_spool"
                emitted_chars = spool_res.emitted_chars

        return self._record_result(
            tool_name="fs_read",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=pre_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="read",
            is_deterministic=True,
            started_at=t0,
            ledger_mechanism=mech,
            ledger_raw_chars=raw_chars,
            ledger_emitted_chars=emitted_chars,
        )

    def fs_write(
        self, path: str, content: str, *, expand: bool = False
    ) -> dict[str, Any]:
        """Atomically write UTF-8 *content* to *path* inside the workspace."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args(
            {"content": content, "path": rel_posix}
        )
        pre_tree_hash = self.merkle.snapshot()
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_write", path=rel_posix
        )

        replayed = self._try_replay(
            tool_name="fs_write",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
            expand=expand,
            config=cfg,
        )
        if replayed is not None:
            return replayed

        t0 = time.perf_counter()
        if resolved_path.is_dir():
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": f"Target path is a directory: {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_write",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        data = content.encode("utf-8")
        atomic_write_bytes(resolved_path, data)
        post_tree_hash = self.merkle.snapshot()
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "bytes_written": len(data),
        }
        return self._finalize_write_mutation(
            tool_name="fs_write",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    def fs_patch(
        self, path: str, search: str, replace: str, *, expand: bool = False
    ) -> dict[str, Any]:
        """Apply an exact deterministic single/multi-match replacement to *path*."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args(
            {"path": rel_posix, "replace": replace, "search": search}
        )
        pre_tree_hash = self.merkle.snapshot()
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_patch", path=rel_posix
        )

        replayed = self._try_replay(
            tool_name="fs_patch",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
            expand=expand,
            config=cfg,
        )
        if replayed is not None:
            return replayed

        t0 = time.perf_counter()
        if not search:
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": "search text must not be empty.",
            }
            return self._record_result(
                tool_name="fs_patch",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        if not resolved_path.is_file():
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": f"File not found: {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_patch",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        try:
            original = resolved_path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": f"File is not valid UTF-8 text: {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_patch",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        occurrences = original.count(search)
        if occurrences == 0:
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": f"Search text not found in {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_patch",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        updated = original.replace(search, replace)
        atomic_write_bytes(resolved_path, updated.encode("utf-8"))
        post_tree_hash = self.merkle.snapshot()
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "replacements": occurrences,
        }
        return self._finalize_write_mutation(
            tool_name="fs_patch",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    def fs_delete(self, path: str, *, expand: bool = False) -> dict[str, Any]:
        """Delete a single file inside the workspace and record the post-tree snapshot."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args({"path": rel_posix})
        pre_tree_hash = self.merkle.snapshot()
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_delete", path=rel_posix
        )

        replayed = self._try_replay(
            tool_name="fs_delete",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
            expand=expand,
            config=cfg,
        )
        if replayed is not None:
            return replayed

        t0 = time.perf_counter()
        if resolved_path.is_dir():
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": f"Cannot delete directory via fs_delete: {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_delete",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        if not safe_unlink(resolved_path):
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": f"File not found: {rel_posix}",
            }
            return self._record_result(
                tool_name="fs_delete",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        post_tree_hash = self.merkle.snapshot()
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
        }
        return self._finalize_write_mutation(
            tool_name="fs_delete",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    def shell_exec(
        self,
        command: str,
        timeout_sec: int = 30,
        deterministic: bool = False,
        *,
        expand: bool = False,
    ) -> dict[str, Any]:
        """Run *command* under capability policy, capturing pre/post workspace tree deltas."""
        clean_command = self.policy.check_exec(command)
        timeout_val = int(timeout_sec)
        if timeout_val <= 0:
            raise ValueError("timeout_sec must be > 0")

        is_det = bool(deterministic)
        args_json, args_hash = canonicalize_args(
            {
                "command": clean_command,
                "deterministic": is_det,
                "timeout_sec": timeout_val,
            }
        )
        pre_tree_hash = self.merkle.snapshot()
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="shell_exec", command=clean_command
        )

        if is_det:
            replayed = self._try_replay(
                tool_name="shell_exec",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                effect_kind="shell_delta",
                expand=expand,
                config=cfg,
            )
            if replayed is not None:
                return replayed

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        t0 = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(
                clean_command,
                shell=True,
                cwd=self.workspace_root,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_val,
            )
            exit_code = int(proc.returncode)
            raw_stdout = proc.stdout
            raw_stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            raw_stdout = _decode_subprocess_output(exc.stdout)
            raw_stderr = _decode_subprocess_output(exc.stderr)

        post_tree_hash = self.merkle.snapshot()

        # 1. CAS Output Spooling & Error-Weighted Slicing
        emitted_stdout = raw_stdout
        emitted_stderr = raw_stderr
        spooled = False
        blob_hash: str | None = None
        spooled_stream: str | None = None
        out_raw_chars = len(raw_stdout) + len(raw_stderr)
        out_emitted_chars = out_raw_chars

        if not expand and out_raw_chars > effective_spool_chars:
            if not raw_stderr:
                s_res = spool_output(
                    raw_stdout,
                    self.merkle.cas,
                    effective_spool_chars=effective_spool_chars,
                    exit_code=exit_code,
                    config=cfg,
                )
                if s_res.spooled:
                    emitted_stdout = s_res.text
                    blob_hash = s_res.blob_hash
                    spooled = True
                    spooled_stream = "stdout"
                    out_emitted_chars = s_res.emitted_chars
            elif not raw_stdout:
                s_res = spool_output(
                    raw_stderr,
                    self.merkle.cas,
                    effective_spool_chars=effective_spool_chars,
                    exit_code=exit_code,
                    config=cfg,
                )
                if s_res.spooled:
                    emitted_stderr = s_res.text
                    blob_hash = s_res.blob_hash
                    spooled = True
                    spooled_stream = "stderr"
                    out_emitted_chars = s_res.emitted_chars
            elif (
                len(raw_stdout) > effective_spool_chars
                and len(raw_stderr) <= min(1000, max(1, effective_spool_chars // 2))
            ):
                s_res = spool_output(
                    raw_stdout,
                    self.merkle.cas,
                    effective_spool_chars=effective_spool_chars,
                    exit_code=exit_code,
                    config=cfg,
                )
                if s_res.spooled:
                    emitted_stdout = s_res.text
                    blob_hash = s_res.blob_hash
                    spooled = True
                    spooled_stream = "stdout"
                    out_emitted_chars = s_res.emitted_chars + len(raw_stderr)
            elif (
                len(raw_stderr) > effective_spool_chars
                and len(raw_stdout) <= min(1000, max(1, effective_spool_chars // 2))
            ):
                s_res = spool_output(
                    raw_stderr,
                    self.merkle.cas,
                    effective_spool_chars=effective_spool_chars,
                    exit_code=exit_code,
                    config=cfg,
                )
                if s_res.spooled:
                    emitted_stderr = s_res.text
                    blob_hash = s_res.blob_hash
                    spooled = True
                    spooled_stream = "stderr"
                    out_emitted_chars = len(raw_stdout) + s_res.emitted_chars
            else:
                combined = f"--- stdout ---\n{raw_stdout}\n--- stderr ---\n{raw_stderr}"
                s_res = spool_output(
                    combined,
                    self.merkle.cas,
                    effective_spool_chars=effective_spool_chars,
                    exit_code=exit_code,
                    config=cfg,
                )
                if s_res.spooled:
                    emitted_stdout = s_res.text
                    emitted_stderr = ""
                    blob_hash = s_res.blob_hash
                    spooled = True
                    spooled_stream = "combined"
                    out_raw_chars = s_res.raw_chars
                    out_emitted_chars = s_res.emitted_chars

        # 2. Loop Guard on consecutive identical normalized failures
        active_branch = self.dag.get_active_branch()
        loop_guard_msg: str | None = None
        loop_guard_count = 0
        if exit_code != 0:
            prior_streak = self.dag.count_consecutive_failed_commands(
                active_branch, normalize_command(clean_command), normalize_command
            )
            loop_guard_count = prior_streak + 1
            if loop_guard_count >= 2:
                loop_guard_msg = (
                    f"[waymark:loop_guard] Identical command failed {loop_guard_count}x "
                    f'consecutively on branch "{active_branch}"; consider waymark_checkout '
                    f"to branch or roll back."
                )
                if emitted_stderr:
                    sep = "" if emitted_stderr.endswith("\n") else "\n"
                    emitted_stderr = f"{emitted_stderr}{sep}{loop_guard_msg}"
                else:
                    emitted_stderr = loop_guard_msg

        # 3. Post-Mutation Workspace Delta
        delta_text, delta_blob_hash, d_raw, d_emit = self._compute_workspace_delta(
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
        )

        payload: dict[str, Any] = {
            "ok": (exit_code == 0) and not timed_out,
            "exit_code": exit_code,
            "command": clean_command,
            "stdout": emitted_stdout,
            "stderr": emitted_stderr,
            "timed_out": timed_out,
        }
        if spooled:
            payload["spooled"] = True
            payload["blob_hash"] = blob_hash
            payload["spooled_stream"] = spooled_stream
        if loop_guard_msg is not None:
            payload["loop_guard"] = loop_guard_msg
            payload["loop_guard_count"] = loop_guard_count
        if delta_text is not None:
            payload["workspace_delta"] = delta_text
            if delta_blob_hash is not None:
                payload["delta_blob_hash"] = delta_blob_hash

        total_raw_chars = out_raw_chars + d_raw
        total_emitted_chars = out_emitted_chars + d_emit
        if spooled or delta_blob_hash is not None:
            mech = "cas_spool"
            payload["raw_chars"] = total_raw_chars
            payload["emitted_chars"] = total_emitted_chars
        elif delta_text is not None:
            mech = "merkle_diff"
        else:
            mech = "passthrough"

        return self._record_result(
            tool_name="shell_exec",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=exit_code,
            effect_kind="shell_delta",
            is_deterministic=is_det,
            started_at=t0,
            ledger_mechanism=mech,
            ledger_raw_chars=total_raw_chars,
            ledger_emitted_chars=total_emitted_chars,
        )

    def read_slice(
        self,
        blob_hash: str,
        start_line: int = 1,
        end_line: int = 100,
    ) -> dict[str, Any]:
        """Read a clamped 1-based inclusive line slice from CAS capped at `max_output_chars`."""
        effective_limit, _ = self._effective_spool_chars(tool_name="waymark_read_slice")
        res = read_cas_slice(
            self.merkle.cas,
            blob_hash,
            start_line=int(start_line),
            end_line=int(end_line),
            max_output_chars=effective_limit,
        )
        content_len = len(str(res.get("content", "")))
        self.dag.record_token_ledger(
            branch=self.dag.get_active_branch(),
            checkpoint_id=None,
            tool_name="waymark_read_slice",
            mechanism="passthrough",
            raw_chars=content_len,
            emitted_chars=content_len,
        )
        return res

    def diff_since(
        self,
        checkpoint_id: str | int,
        path_prefix: str | None = None,
    ) -> dict[str, Any]:
        """Compute Merkle diff + unified hunks from *checkpoint_id* to current workspace."""
        node_id = parse_checkpoint_id(checkpoint_id)
        node = self.dag.get_node(node_id)
        base_tree_hash = node["post_tree_hash"]
        live_tree_hash = self.merkle.snapshot()
        diff = self.merkle.diff_trees(
            base_tree_hash,
            live_tree_hash,
            path_prefix=path_prefix,
        )
        effective_limit, cfg = self._effective_spool_chars(
            tool_name="waymark_diff_since", path=path_prefix
        )
        raw_diff_text = format_tree_diff(diff, label="diff_since")
        spool_res = spool_output(
            raw_diff_text,
            self.merkle.cas,
            effective_spool_chars=effective_limit,
            exit_code=0,
            config=cfg,
        )

        mech = "cas_spool" if spool_res.spooled else "merkle_diff"
        self.dag.record_token_ledger(
            branch=self.dag.get_active_branch(),
            checkpoint_id=str(node_id),
            tool_name="waymark_diff_since",
            mechanism=mech,
            raw_chars=spool_res.raw_chars,
            emitted_chars=spool_res.emitted_chars,
        )

        payload: dict[str, Any] = {
            "ok": True,
            "checkpoint_id": str(node_id),
            "path_prefix": path_prefix,
            "tree_a": diff["tree_a"],
            "tree_b": diff["tree_b"],
            "added": diff["added"],
            "removed": diff["removed"],
            "modified": diff["modified"],
            "binary": diff["binary"],
            "diff_text": spool_res.text,
            "spooled": spool_res.spooled,
        }
        if spool_res.spooled:
            payload["blob_hash"] = spool_res.blob_hash
            payload["raw_chars"] = spool_res.raw_chars
            payload["emitted_chars"] = spool_res.emitted_chars
            payload["diffs"] = {}
        else:
            payload["diffs"] = diff["diffs"]
        return payload

    def stats(self, branch: str | None = None) -> dict[str, Any]:
        """Return aggregated token-saving telemetry from `token_ledger`."""
        data = self.dag.get_token_stats(branch=branch)
        return {"ok": True, **data}

    def replay_lineage(
        self,
        target_node_id: int,
        *,
        from_node_id: int | None = None,
        branch_name: str | None = None,
        expand: bool = False,
    ) -> dict[str, Any]:
        """Replay recorded tool calls from *from_node_id* (or root) up to *target_node_id*."""
        lineage = self.dag.get_lineage(target_node_id)
        if not lineage:
            raise ValueError(f"No lineage found for node {target_node_id}")

        if from_node_id is not None:
            start_idx = next(
                (i for i, node in enumerate(lineage) if node["node_id"] == from_node_id),
                None,
            )
            if start_idx is None:
                raise ValueError(
                    f"Node {from_node_id} is not an ancestor of node {target_node_id}"
                )
        else:
            start_idx = 0

        start_node = lineage[start_idx]
        steps_to_replay = lineage[start_idx + 1 :]

        if branch_name is not None:
            target_branch = branch_name.strip()
            if not target_branch:
                raise ValueError("branch_name must not be empty")
        else:
            existing_branches = self.dag.get_branches()
            base = f"replay-{target_node_id}"
            target_branch = base
            suffix = 2
            while target_branch in existing_branches:
                target_branch = f"{base}-{suffix}"
                suffix += 1

        self.dag.checkout(start_node["node_id"], branch_name=target_branch)

        cache_hits = 0
        re_executions = 0
        step_results: list[dict[str, Any]] = []

        for step in steps_to_replay:
            tool = step["tool_name"]
            args = step["args"]
            if tool == "fs_read":
                res = self.fs_read(
                    args["path"],
                    start_line=args.get("start_line"),
                    end_line=args.get("end_line"),
                    expand=expand,
                )
            elif tool == "fs_write":
                res = self.fs_write(args["path"], args["content"], expand=expand)
            elif tool == "fs_patch":
                res = self.fs_patch(
                    args["path"], args["search"], args["replace"], expand=expand
                )
            elif tool == "fs_delete":
                res = self.fs_delete(args["path"], expand=expand)
            elif tool == "shell_exec":
                res = self.shell_exec(
                    args["command"],
                    timeout_sec=args.get("timeout_sec", 30),
                    deterministic=args.get("deterministic", False),
                    expand=expand,
                )
            elif tool == "checkpoint":
                res = self.checkpoint(label=args.get("label", "checkpoint"))
            elif tool == "init":
                continue
            else:
                raise ValueError(f"Unsupported tool for replay: {tool!r}")

            was_replayed = bool(res.get("replayed", False))
            if was_replayed:
                cache_hits += 1
            else:
                re_executions += 1

            step_results.append(
                {
                    "original_node_id": step["node_id"],
                    "node_id": res["node_id"],
                    "tool_name": tool,
                    "replayed": was_replayed,
                    "duration_ms": res.get("duration_ms", 0),
                    "exit_code": res.get("exit_code", 0),
                }
            )

        return {
            "from_node_id": start_node["node_id"],
            "target_node_id": target_node_id,
            "branch_name": target_branch,
            "head_node_id": self.dag.get_head_id(),
            "total_steps": len(step_results),
            "cache_hits": cache_hits,
            "re_executions": re_executions,
            "steps": step_results,
        }

