"""Core execution engine wrapping filesystem & shell tools with DAG + 0ms replay."""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from waymark.cas import atomic_write_bytes, safe_unlink
from waymark.config import WaymarkConfig
from waymark.dag import ExecutionDAG
from waymark.merkle import (
    _HARD_IGNORED_NAMES,
    BUILTIN_DEFAULT_IGNORES,
    DEFAULT_MAX_FILE_SIZE_BYTES,
    WorkspaceMerkle,
    _glob_to_regex,
    format_tree_diff,
    sqlite_tx,
)
from waymark.policy import CapabilityPolicy, PolicyViolationError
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
        "build/",
        ".gradle/",
        "dist/",
        "out/",
        ".idea/",
        ".venv/",
        "venv/",
        "*.jar",
        "*.zip",
        "*.tar",
        "*.tar.gz",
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


def _summarize_tool_event(
    tool_name: str,
    args: dict[str, Any],
    payload: dict[str, Any],
    *,
    exit_code: int,
) -> str:
    """Build a concise, human-readable summary string for `event_log`."""
    if tool_name == "init":
        return f"Initialized workspace ({payload.get('total_files', 0)} tracked files)"
    if tool_name == "checkpoint":
        label = str(args.get("label", payload.get("label", "checkpoint")))
        return f"Saved checkpoint '{label}'"[:240]
    if tool_name == "fs_read":
        path = str(args.get("path", payload.get("path", "")))
        if exit_code != 0:
            return f"Failed to read {path}: {payload.get('error', 'error')}"[:240]
        if payload.get("spooled"):
            return f"Read {path} ({payload.get('total_lines', 0)} lines, spooled)"[:240]
        return f"Read {path}"[:240]
    if tool_name == "fs_write":
        path = str(args.get("path", payload.get("path", "")))
        if exit_code != 0:
            return f"Failed to write {path}: {payload.get('error', 'error')}"[:240]
        return f"Wrote {path} ({payload.get('bytes_written', 0)} B)"[:240]
    if tool_name == "fs_patch":
        path = str(args.get("path", payload.get("path", "")))
        if exit_code != 0:
            return f"Failed to patch {path}: {payload.get('error', 'error')}"[:240]
        return f"Patched {path} ({payload.get('replacements', 0)} replacements)"[:240]
    if tool_name == "waymark_batch_edit":
        count = len(args.get("edits") or [])
        if exit_code != 0:
            return f"Failed batch edit ({count} edits): {payload.get('error', 'error')}"[:240]
        return f"Batch edited {payload.get('files_modified', count)} file(s) ({count} ops)"[:240]
    if tool_name == "fs_delete":
        path = str(args.get("path", payload.get("path", "")))
        if exit_code != 0:
            return f"Failed to delete {path}: {payload.get('error', 'error')}"[:240]
        return f"Deleted {path}"[:240]
    if tool_name == "shell_exec":
        cmd = str(args.get("command", payload.get("command", ""))).strip()
        short_cmd = (cmd[:77] + "...") if len(cmd) > 80 else cmd
        if payload.get("timed_out"):
            return f'Timed out "{short_cmd}" (exit {exit_code})'[:240]
        return f'Ran "{short_cmd}" (exit {exit_code})'[:240]
    if tool_name == "waymark_read_slice":
        b_hash = str(payload.get("blob_hash", ""))[:12]
        return (
            f"Read CAS slice {b_hash} "
            f"lines {payload.get('start_line', 0)}-{payload.get('end_line', 0)}"
        )[:240]
    if tool_name == "waymark_diff_since":
        return f"Diffed workspace since #{payload.get('checkpoint_id', '?')}"[:240]
    return f"Executed {tool_name} (exit {exit_code})"[:240]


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
        self.merkle.set_policy_hash(self._compute_policy_hash())

    def _compute_policy_hash(self) -> str:
        serialized = json.dumps(
            self.policy.to_dict(), sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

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
        self.merkle.set_policy_hash(self._compute_policy_hash())
        return self.policy

    def get_config(self) -> WaymarkConfig:
        """Lazily load `.waymark/config.json`, falling back to defaults if missing."""
        return WaymarkConfig.from_workspace(self.workspace_root)

    def reload_config(self) -> WaymarkConfig:
        """Reload `.waymark/config.json` from disk."""
        return self.get_config()

    def _append_ndjson_event(
        self, event_obj: dict[str, Any], *, config: WaymarkConfig | None = None
    ) -> None:
        cfg = config if config is not None else self.get_config()
        if not cfg.enable_ndjson_log:
            return
        logs_dir = self.waymark_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        ndjson_path = logs_dir / "events.ndjson"
        line = json.dumps(event_obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        with ndjson_path.open("a", encoding="utf-8") as handle:
            handle.write(line)

    def _build_and_record_event(
        self,
        *,
        branch: str,
        checkpoint_id: str | None,
        tool_name: str,
        event_type: str,
        duration_ms: int = 0,
        exit_code: int | None = None,
        policy_verdict: str | None = None,
        blob_hash: str | None = None,
        summary: str,
    ) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        row_id = self.dag.record_event(
            branch=branch,
            checkpoint_id=checkpoint_id,
            tool_name=tool_name,
            event_type=event_type,
            duration_ms=duration_ms,
            exit_code=exit_code,
            policy_verdict=policy_verdict,
            blob_hash=blob_hash,
            summary=summary,
            ts=ts,
        )
        return {
            "id": row_id,
            "ts": ts,
            "branch": branch,
            "checkpoint_id": str(checkpoint_id) if checkpoint_id is not None else None,
            "tool_name": tool_name,
            "event_type": event_type,
            "duration_ms": max(0, int(duration_ms)),
            "exit_code": int(exit_code) if exit_code is not None else None,
            "policy_verdict": policy_verdict,
            "blob_hash": blob_hash,
            "summary": summary,
        }

    def _record_event(
        self,
        *,
        branch: str,
        checkpoint_id: str | None,
        tool_name: str,
        event_type: str,
        duration_ms: int = 0,
        exit_code: int | None = None,
        policy_verdict: str | None = None,
        blob_hash: str | None = None,
        summary: str,
        config: WaymarkConfig | None = None,
    ) -> dict[str, Any]:
        event_obj = self._build_and_record_event(
            branch=branch,
            checkpoint_id=checkpoint_id,
            tool_name=tool_name,
            event_type=event_type,
            duration_ms=duration_ms,
            exit_code=exit_code,
            policy_verdict=policy_verdict,
            blob_hash=blob_hash,
            summary=summary,
        )
        self._append_ndjson_event(event_obj, config=config)
        return event_obj

    def _check_policy_read(
        self, path: str, *, tool_name: str = "fs_read"
    ) -> tuple[Path, str]:
        try:
            return self.policy.check_read(path)
        except PolicyViolationError as exc:
            self._record_event(
                branch=self.dag.get_active_branch(),
                checkpoint_id=None,
                tool_name=tool_name,
                event_type="policy_block",
                duration_ms=0,
                exit_code=None,
                policy_verdict="deny",
                blob_hash=None,
                summary=f"Blocked {tool_name} ({exc.rule}): {exc.target}"[:240],
            )
            raise

    def _check_policy_write(
        self, path: str, *, tool_name: str
    ) -> tuple[Path, str]:
        try:
            return self.policy.check_write(path)
        except PolicyViolationError as exc:
            self._record_event(
                branch=self.dag.get_active_branch(),
                checkpoint_id=None,
                tool_name=tool_name,
                event_type="policy_block",
                duration_ms=0,
                exit_code=None,
                policy_verdict="deny",
                blob_hash=None,
                summary=f"Blocked {tool_name} ({exc.rule}): {exc.target}"[:240],
            )
            raise

    def _check_policy_exec(
        self, command: str, *, tool_name: str = "shell_exec"
    ) -> str:
        try:
            return self.policy.check_exec(command)
        except PolicyViolationError as exc:
            self._record_event(
                branch=self.dag.get_active_branch(),
                checkpoint_id=None,
                tool_name=tool_name,
                event_type="policy_block",
                duration_ms=0,
                exit_code=None,
                policy_verdict="deny",
                blob_hash=None,
                summary=f"Blocked {tool_name} ({exc.rule}): {exc.target}"[:240],
            )
            raise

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

    def _current_head_tree_hash(self) -> str | None:
        """Return the active HEAD node's `post_tree_hash`, or None if uninitialized."""
        head_node = self.dag.get_head_node()
        if head_node is None:
            return None
        tree_hash = head_node.get("post_tree_hash")
        return str(tree_hash) if tree_hash else None

    def _ensure_pre_tree_hash(self) -> str:
        """Return HEAD's `post_tree_hash`, falling back to a snapshot only when HEAD is unset."""
        head_tree = self._current_head_tree_hash()
        if head_tree is not None:
            return head_tree
        return self.merkle.snapshot()

    def _find_subpath_suggestions(
        self, rel_posix: str, *, limit: int = 3
    ) -> list[str]:
        """Check immediate subdirectories for a matching relative file suffix."""
        suggestions: list[str] = []
        clean_rel = rel_posix.lstrip("/")
        if not clean_rel:
            return suggestions
        try:
            with os.scandir(self.workspace_root) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return suggestions

        for entry in entries:
            if entry.name in _HARD_IGNORED_NAMES or entry.is_symlink():
                continue
            if not entry.is_dir(follow_symlinks=False):
                continue
            candidate_path = Path(entry.path) / clean_rel
            if not candidate_path.is_file():
                continue
            candidate_rel = f"{entry.name}/{clean_rel}"
            try:
                self.policy.check_read(candidate_rel)
            except PolicyViolationError:
                continue
            suggestions.append(candidate_rel)
            if len(suggestions) >= limit:
                break
        return suggestions

    @staticmethod
    def _closest_patch_match_snippet(
        original: str, search: str, *, max_lines: int = 12
    ) -> str | None:
        """Return a numbered closest-matching line window when `fs_patch` search fails."""
        orig_lines = original.replace("\r\n", "\n").splitlines()
        search_lines = search.replace("\r\n", "\n").splitlines()
        if not orig_lines or not search_lines:
            return None

        anchor = next((ln.strip() for ln in search_lines if ln.strip()), search_lines[0].strip())
        matcher = difflib.SequenceMatcher(None, anchor, "")
        scored: list[tuple[float, int]] = []
        for idx, line in enumerate(orig_lines):
            matcher.set_seq2(line.strip())
            scored.append((matcher.quick_ratio(), idx))

        scored.sort(key=lambda item: (-item[0], item[1]))
        best_idx = scored[0][1]

        if len(search_lines) > 1 and len(scored) > 1:
            search_block = "\n".join(ln.strip() for ln in search_lines[:8])
            block_matcher = difflib.SequenceMatcher(None, search_block, "")
            best_block_score = -1.0
            win_len = min(len(search_lines), 8)
            for _, cand_idx in scored[:10]:
                cand_block = "\n".join(
                    ln.strip() for ln in orig_lines[cand_idx : cand_idx + win_len]
                )
                block_matcher.set_seq2(cand_block)
                ratio = block_matcher.ratio()
                if ratio > best_block_score:
                    best_block_score = ratio
                    best_idx = cand_idx

        start = max(0, best_idx - 2)
        end = min(len(orig_lines), best_idx + max(len(search_lines), 1) + 2)
        if end - start > max_lines:
            end = start + max_lines

        return "\n".join(f"{ln_idx + 1}: {orig_lines[ln_idx]}" for ln_idx in range(start, end))

    @staticmethod
    def _decode_text_lines_for_diff(data: bytes | None) -> list[str] | None:
        """Decode raw bytes into lines for unified diff, returning None if binary."""
        if data is None:
            return []
        if b"\x00" in data:
            return None
        try:
            return data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            return None

    def _compute_single_file_delta(
        self,
        *,
        rel_posix: str,
        pre_tree_hash: str,
        post_tree_hash: str,
        pre_bytes: bytes | None,
        post_bytes: bytes | None,
        effective_spool_chars: int,
        config: WaymarkConfig,
    ) -> tuple[str | None, str | None, int, int]:
        """Compute spooled compact unified delta directly for a single changed file."""
        if pre_tree_hash == post_tree_hash:
            return None, None, 0, 0

        added = 1 if pre_bytes is None and post_bytes is not None else 0
        removed = 1 if pre_bytes is not None and post_bytes is None else 0
        modified = 1 if pre_bytes is not None and post_bytes is not None else 0
        header = f"[waymark:workspace_delta added={added} modified={modified} removed={removed}]"

        lines_a = self._decode_text_lines_for_diff(pre_bytes)
        lines_b = self._decode_text_lines_for_diff(post_bytes)
        if lines_a is None or lines_b is None:
            raw_delta = f"{header}\nBinary: {rel_posix}"
        else:
            fromfile = "/dev/null" if pre_bytes is None else f"a/{rel_posix}"
            tofile = "/dev/null" if post_bytes is None else f"b/{rel_posix}"
            patch = "\n".join(
                difflib.unified_diff(
                    lines_a,
                    lines_b,
                    fromfile=fromfile,
                    tofile=tofile,
                    n=1,
                    lineterm="",
                )
            )
            raw_delta = f"{header}\n{patch}" if patch else header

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

    def _finalize_single_file_mutation(
        self,
        *,
        tool_name: str,
        args_json: str,
        args_hash: str,
        rel_posix: str,
        pre_tree_hash: str,
        post_tree_hash: str,
        pre_bytes: bytes | None,
        post_bytes: bytes | None,
        payload: dict[str, Any],
        effective_spool_chars: int,
        config: WaymarkConfig,
        started_at: float,
    ) -> dict[str, Any]:
        """Attach compact single-file delta (spooled if large) and commit DAG + ledger."""
        delta_text, delta_blob_hash, d_raw, d_emit = self._compute_single_file_delta(
            rel_posix=rel_posix,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            pre_bytes=pre_bytes,
            post_bytes=post_bytes,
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

    def init(self, force: bool = False, *, verbose: bool = False) -> dict[str, Any]:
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
        stats = self.merkle.snapshot_with_stats(verbose=verbose)
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        args_json, args_hash = canonicalize_args({"action": "init", "force": force})
        output_payload = {
            "ok": True,
            "exit_code": 0,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
        }
        with sqlite_tx(self.dag.conn):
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
            active_branch = self.dag.get_active_branch()
            ev_obj = self._build_and_record_event(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name="init",
                event_type="tool_exec",
                duration_ms=duration_ms,
                exit_code=0,
                policy_verdict="allow",
                blob_hash=None,
                summary=f"Initialized workspace ({stats.total_files} tracked files)",
            )
        self._append_ndjson_event(ev_obj)
        return {
            "initialized": True,
            "already_initialized": False,
            "node_id": node_id,
            "branch_name": active_branch,
            "tree_hash": stats.tree_hash,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
            "policy_path": str(policy_path),
            "ignore_path": str(ignore_path),
        }

    def checkpoint(
        self, label: str = "checkpoint", *, verbose: bool = False
    ) -> dict[str, Any]:
        """Record an explicit labeled snapshot node in the execution DAG."""
        t0 = time.perf_counter()
        stats = self.merkle.snapshot_with_stats(verbose=verbose)
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        args_json, args_hash = canonicalize_args({"label": label})
        output_payload = {
            "ok": True,
            "label": label,
            "total_files": stats.total_files,
            "warnings": stats.warnings,
            "exit_code": 0,
        }
        with sqlite_tx(self.dag.conn):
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
            ev_obj = self._build_and_record_event(
                branch=self.dag.get_active_branch(),
                checkpoint_id=str(node_id),
                tool_name="checkpoint",
                event_type="tool_exec",
                duration_ms=duration_ms,
                exit_code=0,
                policy_verdict="allow",
                blob_hash=None,
                summary=f"Saved checkpoint '{label}'"[:240],
            )
        self._append_ndjson_event(ev_obj)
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
                len(str(delta_text))
                if delta_text is not None
                else len(json.dumps(hit_out, separators=(",", ":")))
            )

        bypass_replay_ref = False
        if (
            tool_name == "shell_exec"
            and already_on_branch
            and cfg.replay_dedup_mode == "reference"
            and not expand
        ):
            preview_pointer, _ = format_replay_hit_pointer(
                checkpoint_id=hit["node_id"],
                raw_chars=orig_raw_chars,
                status="unchanged",
            )
            pointer_bytes_len = len(preview_pointer.encode("utf-8"))
            if not hit_out.get("spooled"):
                raw_io_bytes = len(str(hit_out.get("stdout", "")).encode("utf-8")) + len(
                    str(hit_out.get("stderr", "")).encode("utf-8")
                )
                if raw_io_bytes < pointer_bytes_len:
                    bypass_replay_ref = True

        if (
            already_on_branch
            and cfg.replay_dedup_mode == "reference"
            and not expand
            and not bypass_replay_ref
        ):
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

            with sqlite_tx(self.dag.conn):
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
                ev_obj = self._build_and_record_event(
                    branch=active_branch,
                    checkpoint_id=str(node_id),
                    tool_name=tool_name,
                    event_type="replay_hit",
                    duration_ms=0,
                    exit_code=int(hit["exit_code"]),
                    policy_verdict="allow",
                    blob_hash=ref_payload.get("blob_hash"),
                    summary=f"Replay hit (ref) for {tool_name} from #{hit['node_id']}",
                )
            self._append_ndjson_event(ev_obj, config=cfg)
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

        if hit_out.get("spooled") or hit_out.get("delta_blob_hash"):
            mech = "cas_spool"
            emitted_chars = int(hit_out.get("emitted_chars", orig_raw_chars))
        elif pre_tree_hash != post_tree_hash:
            mech = "merkle_diff"
            emitted_chars = orig_raw_chars
        else:
            mech = "passthrough"
            emitted_chars = orig_raw_chars

        stored_json = json.dumps(hit_out, separators=(",", ":"))
        with sqlite_tx(self.dag.conn):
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
            self.dag.record_token_ledger(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name=tool_name,
                mechanism=mech,
                raw_chars=orig_raw_chars,
                emitted_chars=emitted_chars,
            )
            ev_obj = self._build_and_record_event(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name=tool_name,
                event_type="replay_hit",
                duration_ms=0,
                exit_code=int(hit["exit_code"]),
                policy_verdict="allow",
                blob_hash=hit_out.get("blob_hash") or hit_out.get("delta_blob_hash"),
                summary=f"Replay hit for {tool_name} from #{hit['node_id']}",
            )
        self._append_ndjson_event(ev_obj, config=cfg)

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
        config: WaymarkConfig | None = None,
    ) -> dict[str, Any]:
        duration_ms = int(round((time.perf_counter() - started_at) * 1000))
        output_json = json.dumps(output_payload, separators=(",", ":"))
        args_dict = json.loads(args_json) if args_json else {}
        raw_val = len(output_json) if ledger_raw_chars is None else ledger_raw_chars
        emitted_val = (
            raw_val if ledger_emitted_chars is None else ledger_emitted_chars
        )
        blob_hash = output_payload.get("blob_hash") or output_payload.get(
            "delta_blob_hash"
        )
        summary = _summarize_tool_event(
            tool_name, args_dict, output_payload, exit_code=exit_code
        )

        ndjson_events: list[dict[str, Any]] = []
        with sqlite_tx(self.dag.conn):
            active_branch = self.dag.get_active_branch()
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
            self.dag.record_token_ledger(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name=tool_name,
                mechanism=ledger_mechanism,
                raw_chars=raw_val,
                emitted_chars=emitted_val,
            )
            ndjson_events.append(
                self._build_and_record_event(
                    branch=active_branch,
                    checkpoint_id=str(node_id),
                    tool_name=tool_name,
                    event_type="tool_exec",
                    duration_ms=duration_ms,
                    exit_code=exit_code,
                    policy_verdict="allow",
                    blob_hash=blob_hash if isinstance(blob_hash, str) else None,
                    summary=summary,
                )
            )
            if output_payload.get("loop_guard"):
                lg_count = int(output_payload.get("loop_guard_count", 2))
                cmd_preview = str(args_dict.get("command", "")).strip()[:120]
                ndjson_events.append(
                    self._build_and_record_event(
                        branch=active_branch,
                        checkpoint_id=str(node_id),
                        tool_name=tool_name,
                        event_type="loop_guard",
                        duration_ms=0,
                        exit_code=exit_code,
                        policy_verdict="allow",
                        blob_hash=blob_hash if isinstance(blob_hash, str) else None,
                        summary=f"Loop guard ({lg_count}x consecutive failure): {cmd_preview}"[:240],
                    )
                )

        for ev_obj in ndjson_events:
            self._append_ndjson_event(ev_obj, config=config)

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
        resolved_path, rel_posix = self._check_policy_read(path, tool_name="fs_read")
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
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_read", path=rel_posix
        )

        t0 = time.perf_counter()
        if not resolved_path.is_file():
            head_tree = self._current_head_tree_hash()
            pre_tree_hash = (
                head_tree
                if head_tree is not None
                else self.merkle.snapshot_paths([], allow_empty_base=True)
            )
            err_msg = f"File not found: {rel_posix}"
            suggestions = self._find_subpath_suggestions(rel_posix)
            if suggestions:
                hint = suggestions[0] if len(suggestions) == 1 else ", ".join(suggestions)
                err_msg = f"{err_msg}. Did you mean {hint}?"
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

        head_tree = self._current_head_tree_hash()
        pre_tree_hash = self.merkle.snapshot_paths(
            [rel_posix],
            base_tree_hash=head_tree,
            allow_empty_base=(head_tree is None),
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
        resolved_path, rel_posix = self._check_policy_write(path, tool_name="fs_write")
        args_json, args_hash = canonicalize_args(
            {"content": content, "path": rel_posix}
        )
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_write", path=rel_posix
        )

        t0 = time.perf_counter()
        if resolved_path.is_dir():
            pre_tree_hash = self._ensure_pre_tree_hash()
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

        pre_tree_hash = self._ensure_pre_tree_hash()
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

        pre_bytes: bytes | None = None
        if resolved_path.is_file():
            pre_bytes = resolved_path.read_bytes()

        data = content.encode("utf-8")
        atomic_write_bytes(resolved_path, data)
        post_tree_hash = self.merkle.snapshot_paths(
            [rel_posix], base_tree_hash=pre_tree_hash
        )
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "bytes_written": len(data),
        }
        return self._finalize_single_file_mutation(
            tool_name="fs_write",
            args_json=args_json,
            args_hash=args_hash,
            rel_posix=rel_posix,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            pre_bytes=pre_bytes,
            post_bytes=data,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    @staticmethod
    def _apply_patch_text(
        original: str, search: str, replace: str
    ) -> tuple[str | None, int]:
        """Apply exact search-and-replace with LF fallback on CRLF files; return `(updated, count)`."""
        occurrences = original.count(search)
        if occurrences > 0:
            return original.replace(search, replace), occurrences

        orig_norm = original.replace("\r\n", "\n")
        search_norm = search.replace("\r\n", "\n")
        occurrences = orig_norm.count(search_norm)
        if occurrences > 0:
            crlf_count = original.count("\r\n")
            lf_only_count = original.count("\n") - crlf_count
            replace_norm = replace.replace("\r\n", "\n")
            updated_norm = orig_norm.replace(search_norm, replace_norm)
            if crlf_count > 0 and crlf_count >= lf_only_count:
                return updated_norm.replace("\n", "\r\n"), occurrences
            return updated_norm, occurrences
        return None, 0

    def fs_patch(
        self, path: str, search: str, replace: str, *, expand: bool = False
    ) -> dict[str, Any]:
        """Apply an exact deterministic single/multi-match replacement to *path*."""
        resolved_path, rel_posix = self._check_policy_write(path, tool_name="fs_patch")
        args_json, args_hash = canonicalize_args(
            {"path": rel_posix, "replace": replace, "search": search}
        )
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_patch", path=rel_posix
        )

        t0 = time.perf_counter()
        if not search:
            pre_tree_hash = self._ensure_pre_tree_hash()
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
            pre_tree_hash = self._ensure_pre_tree_hash()
            err_msg = f"File not found: {rel_posix}"
            suggestions = self._find_subpath_suggestions(rel_posix)
            if suggestions:
                hint = suggestions[0] if len(suggestions) == 1 else ", ".join(suggestions)
                err_msg = f"{err_msg}. Did you mean {hint}?"
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": err_msg,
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
            raw_bytes = resolved_path.read_bytes()
            if b"\x00" in raw_bytes:
                raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "NUL byte present")
            original = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            pre_tree_hash = self._ensure_pre_tree_hash()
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

        updated, occurrences = self._apply_patch_text(original, search, replace)
        if updated is None:
            pre_tree_hash = self._ensure_pre_tree_hash()
            snippet = self._closest_patch_match_snippet(original, search)
            err_msg = f"Search text not found in {rel_posix}"
            if snippet:
                err_msg = f"{err_msg}\nClosest match:\n{snippet}"
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "replacements": 0,
                "error": err_msg,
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

        pre_tree_hash = self._ensure_pre_tree_hash()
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

        updated_bytes = updated.encode("utf-8")
        atomic_write_bytes(resolved_path, updated_bytes)
        post_tree_hash = self.merkle.snapshot_paths(
            [rel_posix], base_tree_hash=pre_tree_hash
        )
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "replacements": occurrences,
        }
        return self._finalize_single_file_mutation(
            tool_name="fs_patch",
            args_json=args_json,
            args_hash=args_hash,
            rel_posix=rel_posix,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            pre_bytes=raw_bytes,
            post_bytes=updated_bytes,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    def batch_edit(
        self, edits: list[dict[str, Any]], *, expand: bool = False
    ) -> dict[str, Any]:
        """Atomically apply multiple `write`/`patch` edits after full in-memory pre-validation."""
        if not isinstance(edits, list) or not edits:
            raise ValueError("'edits' must be a non-empty list of edit operations")

        normalized_edits: list[dict[str, Any]] = []
        resolved_map: dict[str, Path] = {}
        for idx, raw_edit in enumerate(edits):
            if not isinstance(raw_edit, dict):
                raise ValueError(f"Edit at index {idx} must be an object")
            raw_path = raw_edit.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ValueError(f"Edit at index {idx} is missing a valid 'path'")

            op_raw = raw_edit.get("op", raw_edit.get("action", raw_edit.get("type")))
            if op_raw is None:
                if "content" in raw_edit and "search" not in raw_edit:
                    op = "write"
                elif "search" in raw_edit and "replace" in raw_edit and "content" not in raw_edit:
                    op = "patch"
                else:
                    raise ValueError(f"Edit at index {idx} must specify 'op' ('write' or 'patch')")
            elif isinstance(op_raw, str) and op_raw.strip().lower() in ("write", "patch"):
                op = op_raw.strip().lower()
            else:
                raise ValueError(
                    f"Edit at index {idx} has invalid op {op_raw!r}; expected 'write' or 'patch'"
                )

            resolved_path, rel_posix = self._check_policy_write(
                raw_path, tool_name="waymark_batch_edit"
            )
            resolved_map[rel_posix] = resolved_path

            if op == "write":
                content = raw_edit.get("content")
                if not isinstance(content, str):
                    raise ValueError(f"Write edit at index {idx} ({rel_posix}) requires string 'content'")
                normalized_edits.append({"op": "write", "path": rel_posix, "content": content})
            else:
                search = raw_edit.get("search")
                replace = raw_edit.get("replace")
                if not isinstance(search, str) or not isinstance(replace, str):
                    raise ValueError(
                        f"Patch edit at index {idx} ({rel_posix}) requires string 'search' and 'replace'"
                    )
                normalized_edits.append(
                    {"op": "patch", "path": rel_posix, "search": search, "replace": replace}
                )

        args_json, args_hash = canonicalize_args({"edits": normalized_edits})
        effective_spool_chars, cfg = self._effective_spool_chars(tool_name="waymark_batch_edit")
        t0 = time.perf_counter()
        pre_tree_hash = self._ensure_pre_tree_hash()

        def _fail_batch(err_msg: str, *, failed_path: str | None = None, edit_index: int | None = None) -> dict[str, Any]:
            err_payload: dict[str, Any] = {
                "ok": False,
                "exit_code": 1,
                "error": err_msg,
                "edits_applied": 0,
                "files_modified": 0,
                "rolled_back": True,
            }
            if failed_path is not None:
                err_payload["failed_path"] = failed_path
            if edit_index is not None:
                err_payload["failed_index"] = edit_index
            return self._record_result(
                tool_name="waymark_batch_edit",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                post_tree_hash=pre_tree_hash,
                output_payload=err_payload,
                exit_code=1,
                effect_kind="direct_write",
                is_deterministic=True,
                started_at=t0,
            )

        # Pre-validate all operations in memory before mutating any file on disk.
        virtual_texts: dict[str, str] = {}
        pre_bytes_map: dict[str, bytes | None] = {}
        touched_order: list[str] = []
        total_replacements = 0
        per_file_stats: dict[str, dict[str, Any]] = {}

        for idx, edit in enumerate(normalized_edits):
            rel_posix = edit["path"]
            resolved_path = resolved_map[rel_posix]
            if resolved_path.is_dir():
                return _fail_batch(
                    f"Target path is a directory: {rel_posix}",
                    failed_path=rel_posix,
                    edit_index=idx,
                )

            if rel_posix not in pre_bytes_map:
                if resolved_path.is_file():
                    pre_bytes_map[rel_posix] = resolved_path.read_bytes()
                else:
                    pre_bytes_map[rel_posix] = None
                touched_order.append(rel_posix)

            if edit["op"] == "write":
                virtual_texts[rel_posix] = edit["content"]
                st = per_file_stats.setdefault(rel_posix, {"path": rel_posix, "ops": []})
                st["ops"].append("write")
            else:
                if not edit["search"]:
                    return _fail_batch(
                        f"search text must not be empty in {rel_posix}",
                        failed_path=rel_posix,
                        edit_index=idx,
                    )
                if rel_posix not in virtual_texts:
                    raw_b = pre_bytes_map[rel_posix]
                    if raw_b is None:
                        err_msg = f"File not found: {rel_posix}"
                        suggestions = self._find_subpath_suggestions(rel_posix)
                        if suggestions:
                            hint = suggestions[0] if len(suggestions) == 1 else ", ".join(suggestions)
                            err_msg = f"{err_msg}. Did you mean {hint}?"
                        return _fail_batch(err_msg, failed_path=rel_posix, edit_index=idx)
                    try:
                        if b"\x00" in raw_b:
                            raise UnicodeDecodeError("utf-8", raw_b, 0, 1, "NUL byte present")
                        virtual_texts[rel_posix] = raw_b.decode("utf-8")
                    except UnicodeDecodeError:
                        return _fail_batch(
                            f"File is not valid UTF-8 text: {rel_posix}",
                            failed_path=rel_posix,
                            edit_index=idx,
                        )
                current_text = virtual_texts[rel_posix]
                updated_text, occ = self._apply_patch_text(
                    current_text, edit["search"], edit["replace"]
                )
                if updated_text is None:
                    snippet = self._closest_patch_match_snippet(current_text, edit["search"])
                    err_msg = f"Search text not found in {rel_posix}"
                    if snippet:
                        err_msg = f"{err_msg}\nClosest match:\n{snippet}"
                    return _fail_batch(err_msg, failed_path=rel_posix, edit_index=idx)
                virtual_texts[rel_posix] = updated_text
                total_replacements += occ
                st = per_file_stats.setdefault(rel_posix, {"path": rel_posix, "ops": []})
                st["ops"].append("patch")
                st["replacements"] = st.get("replacements", 0) + occ

        replayed = self._try_replay(
            tool_name="waymark_batch_edit",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
            expand=expand,
            config=cfg,
        )
        if replayed is not None:
            return replayed

        post_bytes_map: dict[str, bytes] = {
            rel_posix: virtual_texts[rel_posix].encode("utf-8")
            for rel_posix in touched_order
        }
        written_rollback: list[tuple[Path, bytes | None]] = []
        try:
            for rel_posix in touched_order:
                dest = resolved_map[rel_posix]
                written_rollback.append((dest, pre_bytes_map[rel_posix]))
                atomic_write_bytes(dest, post_bytes_map[rel_posix])
        except BaseException:
            for dest, orig_b in reversed(written_rollback):
                if orig_b is None:
                    safe_unlink(dest)
                else:
                    atomic_write_bytes(dest, orig_b)
            raise

        post_tree_hash = self.merkle.snapshot_paths(
            touched_order, base_tree_hash=pre_tree_hash
        )

        # Compute compact combined delta directly from in-memory pre/post bytes
        added_paths: list[str] = []
        modified_paths: list[str] = []
        diff_chunks: list[str] = []
        for rel_posix in touched_order:
            pre_b = pre_bytes_map[rel_posix]
            post_b = post_bytes_map[rel_posix]
            if pre_b == post_b:
                continue
            if pre_b is None:
                added_paths.append(rel_posix)
            else:
                modified_paths.append(rel_posix)
            lines_a = self._decode_text_lines_for_diff(pre_b)
            lines_b = self._decode_text_lines_for_diff(post_b)
            if lines_a is not None and lines_b is not None:
                patch_str = "\n".join(
                    difflib.unified_diff(
                        lines_a,
                        lines_b,
                        fromfile="/dev/null" if pre_b is None else f"a/{rel_posix}",
                        tofile=f"b/{rel_posix}",
                        n=1,
                        lineterm="",
                    )
                )
                if patch_str:
                    diff_chunks.append(patch_str)

        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "edits_applied": len(normalized_edits),
            "files_modified": len(touched_order),
            "paths": list(touched_order),
            "replacements": total_replacements,
            "bytes_written": sum(len(b) for b in post_bytes_map.values()),
        }
        mech = "passthrough"
        raw_chars: int | None = None
        emitted_chars: int | None = None
        if pre_tree_hash != post_tree_hash:
            header = (
                f"[waymark:workspace_delta added={len(added_paths)} "
                f"modified={len(modified_paths)} removed=0]"
            )
            raw_delta = "\n".join([header, *diff_chunks]) if diff_chunks else header
            spool_res = spool_output(
                raw_delta,
                self.merkle.cas,
                effective_spool_chars=effective_spool_chars,
                exit_code=0,
                config=cfg,
            )
            payload["workspace_delta"] = spool_res.text
            if spool_res.blob_hash is not None:
                payload["delta_blob_hash"] = spool_res.blob_hash
                payload["raw_chars"] = spool_res.raw_chars
                payload["emitted_chars"] = spool_res.emitted_chars
                mech = "cas_spool"
            else:
                mech = "merkle_diff"
            raw_chars = spool_res.raw_chars
            emitted_chars = spool_res.emitted_chars

        return self._record_result(
            tool_name="waymark_batch_edit",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            started_at=t0,
            ledger_mechanism=mech,
            ledger_raw_chars=raw_chars,
            ledger_emitted_chars=emitted_chars,
            config=cfg,
        )

    def get_runtime_config(self) -> dict[str, Any]:
        """Return safe read-only runtime configuration without exposing `.waymark/policy.json`."""
        cfg = self.get_config()
        effective_spool = (
            self.policy.max_output_chars
            if self.policy.max_output_chars is not None
            else cfg.output_spool_chars
        )
        payload: dict[str, Any] = {
            "ok": True,
            "effective_root": str(self.workspace_root.resolve()),
            "allow_exec_prefixes": list(self.policy.allow_exec),
            "default_ignores": list(BUILTIN_DEFAULT_IGNORES),
            "honor_gitignore": True,
            "max_file_bytes": int(self.merkle.max_file_size_bytes),
            "spool_threshold_chars": int(effective_spool),
        }
        if self.policy.auto_checkpoint_regex is not None or self.policy.rewind_on_nonzero:
            payload["auto_checkpoint_rules"] = {
                "auto_checkpoint_regex": self.policy.auto_checkpoint_regex,
                "rewind_on_nonzero": self.policy.rewind_on_nonzero,
            }
        return payload

    @staticmethod
    def _compile_path_glob_matcher(glob_pattern: str) -> Any:
        norm = glob_pattern.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        if not norm:
            raise ValueError("glob pattern must not be empty")
        if "/" not in norm and "**" not in norm:
            return lambda rel_posix: fnmatch.fnmatchcase(rel_posix.rsplit("/", 1)[-1], norm)
        compiled = _glob_to_regex(norm)
        return lambda rel_posix: compiled.match(rel_posix) is not None

    def find_files(self, glob_pattern: str, *, max_results: int = 100) -> dict[str, Any]:
        """Find non-ignored, policy-readable files matching *glob_pattern*."""
        max_res = int(max_results)
        if max_res < 1:
            raise ValueError("max_results must be >= 1")
        matches_glob = self._compile_path_glob_matcher(glob_pattern)
        t0 = time.perf_counter()

        all_matches: list[str] = []
        for rel_posix, _entry in self.merkle.iter_non_ignored_files():
            if not self.policy.is_read_allowed_rel(rel_posix):
                continue
            if matches_glob(rel_posix):
                all_matches.append(rel_posix)

        all_matches.sort()
        limited = all_matches[:max_res]
        truncated = len(all_matches) > max_res
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        self._record_event(
            branch=self.dag.get_active_branch(),
            checkpoint_id=None,
            tool_name="waymark_find",
            event_type="tool_exec",
            duration_ms=duration_ms,
            exit_code=0,
            policy_verdict="allow",
            summary=f"Found {len(all_matches)} match(es) for {glob_pattern}"[:240],
        )
        return {
            "ok": True,
            "glob_pattern": glob_pattern,
            "matches": limited,
            "count": len(limited),
            "total_matches": len(all_matches),
            "truncated": truncated,
        }

    def grep_files(
        self,
        pattern: str,
        *,
        glob_filter: str | None = None,
        max_matches: int = 50,
        context_lines: int = 0,
    ) -> dict[str, Any]:
        """Regex-search non-ignored UTF-8 text files and return `path:line_number:line_text`."""
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("pattern must be a non-empty string")
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc

        max_m = int(max_matches)
        ctx_n = int(context_lines)
        if max_m < 1:
            raise ValueError("max_matches must be >= 1")
        if ctx_n < 0:
            raise ValueError("context_lines must be >= 0")

        glob_matcher = (
            self._compile_path_glob_matcher(glob_filter)
            if glob_filter is not None and glob_filter.strip()
            else None
        )

        t0 = time.perf_counter()
        entries = self.merkle.iter_non_ignored_files()
        entries.sort(key=lambda item: item[0])

        match_lines: list[str] = []
        rendered_lines: list[str] = []
        files_searched = 0
        skipped_binary = 0
        skipped_oversized = 0
        truncated = False

        for rel_posix, entry in entries:
            if glob_matcher is not None and not glob_matcher(rel_posix):
                continue
            if not self.policy.is_read_allowed_rel(rel_posix):
                continue

            st = entry.stat(follow_symlinks=False)
            if int(st.st_size) > self.merkle.max_file_size_bytes:
                skipped_oversized += 1
                continue

            try:
                raw_bytes = Path(entry.path).read_bytes()
            except OSError:
                continue
            if b"\x00" in raw_bytes:
                skipped_binary += 1
                continue
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                skipped_binary += 1
                continue

            files_searched += 1
            lines = text.splitlines()
            file_match_indices: list[int] = []
            for idx, line_text in enumerate(lines):
                if regex.search(line_text):
                    if len(match_lines) >= max_m:
                        truncated = True
                        break
                    match_lines.append(f"{rel_posix}:{idx + 1}:{line_text}")
                    file_match_indices.append(idx)

            if file_match_indices and ctx_n > 0:
                total_l = len(lines)
                win_indices: set[int] = set()
                for m_idx in file_match_indices:
                    lo = max(0, m_idx - ctx_n)
                    hi = min(total_l, m_idx + ctx_n + 1)
                    win_indices.update(range(lo, hi))
                sorted_idx = sorted(win_indices)
                prev_idx: int | None = None
                for w_idx in sorted_idx:
                    if prev_idx is not None and w_idx > prev_idx + 1:
                        rendered_lines.append("--")
                    rendered_lines.append(f"{rel_posix}:{w_idx + 1}:{lines[w_idx]}")
                    prev_idx = w_idx

            if truncated:
                break

        output_text = (
            "\n".join(rendered_lines) if ctx_n > 0 else "\n".join(match_lines)
        )
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        self._record_event(
            branch=self.dag.get_active_branch(),
            checkpoint_id=None,
            tool_name="waymark_grep",
            event_type="tool_exec",
            duration_ms=duration_ms,
            exit_code=0,
            policy_verdict="allow",
            summary=f"Grep {pattern!r} matched {len(match_lines)} line(s) across {files_searched} file(s)"[:240],
        )
        return {
            "ok": True,
            "pattern": pattern,
            "glob_filter": glob_filter,
            "matches": match_lines,
            "output": output_text,
            "match_count": len(match_lines),
            "files_searched": files_searched,
            "skipped_binary": skipped_binary,
            "skipped_oversized": skipped_oversized,
            "truncated": truncated,
        }

    def fs_delete(self, path: str, *, expand: bool = False) -> dict[str, Any]:
        """Delete a single file inside the workspace and record the post-tree snapshot."""
        resolved_path, rel_posix = self._check_policy_write(path, tool_name="fs_delete")
        args_json, args_hash = canonicalize_args({"path": rel_posix})
        effective_spool_chars, cfg = self._effective_spool_chars(
            tool_name="fs_delete", path=rel_posix
        )

        t0 = time.perf_counter()
        if resolved_path.is_dir():
            pre_tree_hash = self._ensure_pre_tree_hash()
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

        if not resolved_path.exists() and not resolved_path.is_symlink():
            pre_tree_hash = self._ensure_pre_tree_hash()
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

        pre_tree_hash = self._ensure_pre_tree_hash()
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

        pre_bytes: bytes | None = None
        if resolved_path.is_file() and not resolved_path.is_symlink():
            pre_bytes = resolved_path.read_bytes()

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

        post_tree_hash = self.merkle.snapshot_paths(
            [rel_posix], base_tree_hash=pre_tree_hash
        )
        payload: dict[str, Any] = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
        }
        return self._finalize_single_file_mutation(
            tool_name="fs_delete",
            args_json=args_json,
            args_hash=args_hash,
            rel_posix=rel_posix,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            pre_bytes=pre_bytes,
            post_bytes=None,
            payload=payload,
            effective_spool_chars=effective_spool_chars,
            config=cfg,
            started_at=t0,
        )

    @staticmethod
    def _shape_exec_stream(
        raw_text: str,
        *,
        grep_regex: re.Pattern[str] | None,
        tail_lines: int | None,
    ) -> str:
        """Apply optional regex grep and tail-line shaping to an exec output stream."""
        if not raw_text:
            return raw_text
        had_trailing_nl = raw_text.endswith("\n")
        lines = raw_text.splitlines()
        if grep_regex is not None:
            lines = [ln for ln in lines if grep_regex.search(ln)]
        if tail_lines is not None and len(lines) > tail_lines:
            lines = lines[-tail_lines:]
        if not lines:
            return ""
        joined = "\n".join(lines)
        return f"{joined}\n" if had_trailing_nl else joined

    def shell_exec(
        self,
        command: str,
        timeout_sec: int = 30,
        deterministic: bool = False,
        *,
        expand: bool = False,
        tail_lines: int | None = None,
        grep_pattern: str | None = None,
    ) -> dict[str, Any]:
        """Run *command* under capability policy, capturing pre/post workspace tree deltas."""
        clean_command = self._check_policy_exec(command, tool_name="shell_exec")
        timeout_val = int(timeout_sec)
        if timeout_val <= 0:
            raise ValueError("timeout_sec must be > 0")

        tail_val: int | None = None
        if tail_lines is not None:
            tail_val = int(tail_lines)
            if tail_val < 1:
                raise ValueError("tail_lines must be >= 1")

        grep_regex: re.Pattern[str] | None = None
        grep_str: str | None = None
        if grep_pattern is not None:
            if not isinstance(grep_pattern, str) or not grep_pattern:
                raise ValueError("grep_pattern must be a non-empty string")
            try:
                grep_regex = re.compile(grep_pattern)
            except re.error as exc:
                raise ValueError(f"Invalid grep_pattern {grep_pattern!r}: {exc}") from exc
            grep_str = grep_pattern

        is_det = bool(deterministic)
        canon_dict: dict[str, Any] = {
            "command": clean_command,
            "deterministic": is_det,
            "timeout_sec": timeout_val,
        }
        if tail_val is not None:
            canon_dict["tail_lines"] = tail_val
        if grep_str is not None:
            canon_dict["grep_pattern"] = grep_str
        args_json, args_hash = canonicalize_args(canon_dict)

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

        auto_checkpoint_node_id: int | None = None
        if self.policy.should_auto_checkpoint(clean_command):
            auto_label = f"auto:{clean_command[:60]}"
            ckpt_args_json, ckpt_args_hash = canonicalize_args({"label": auto_label})
            ckpt_out = {
                "ok": True,
                "label": auto_label,
                "exit_code": 0,
            }
            with sqlite_tx(self.dag.conn):
                auto_checkpoint_node_id = self.dag.record_node(
                    tool_name="checkpoint",
                    args_json=ckpt_args_json,
                    args_hash=ckpt_args_hash,
                    pre_tree_hash=pre_tree_hash,
                    post_tree_hash=pre_tree_hash,
                    output_json=json.dumps(ckpt_out, separators=(",", ":")),
                    exit_code=0,
                    effect_kind="checkpoint",
                    is_deterministic=False,
                    duration_ms=0,
                )
                ev_ckpt = self._build_and_record_event(
                    branch=self.dag.get_active_branch(),
                    checkpoint_id=str(auto_checkpoint_node_id),
                    tool_name="checkpoint",
                    event_type="tool_exec",
                    duration_ms=0,
                    exit_code=0,
                    policy_verdict="allow",
                    blob_hash=None,
                    summary=f"Auto-checkpoint '{auto_label}'"[:240],
                )
            self._append_ndjson_event(ev_ckpt, config=cfg)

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

        # 1. Exec Output Shaping & CAS Output Spooling
        shaping_requested = (tail_val is not None) or (grep_regex is not None)
        shaped_stdout = (
            self._shape_exec_stream(raw_stdout, grep_regex=grep_regex, tail_lines=tail_val)
            if shaping_requested
            else raw_stdout
        )
        shaped_stderr = (
            self._shape_exec_stream(raw_stderr, grep_regex=grep_regex, tail_lines=tail_val)
            if shaping_requested
            else raw_stderr
        )
        shaping_omitted = shaping_requested and (
            shaped_stdout != raw_stdout or shaped_stderr != raw_stderr
        )

        emitted_stdout = shaped_stdout
        emitted_stderr = shaped_stderr
        spooled = False
        blob_hash: str | None = None
        spooled_stream: str | None = None
        out_raw_chars = len(raw_stdout) + len(raw_stderr)
        out_emitted_chars = len(emitted_stdout) + len(emitted_stderr)

        if not expand and shaping_omitted and out_raw_chars > 0:
            # Always keep full raw output in CAS when shaping filters out lines
            if not raw_stderr:
                blob_hash = self.merkle.cas.put_text(raw_stdout)
                spooled_stream = "stdout"
            elif not raw_stdout:
                blob_hash = self.merkle.cas.put_text(raw_stderr)
                spooled_stream = "stderr"
            else:
                combined_raw = f"--- stdout ---\n{raw_stdout}\n--- stderr ---\n{raw_stderr}"
                blob_hash = self.merkle.cas.put_text(combined_raw)
                spooled_stream = "combined"
                out_raw_chars = len(combined_raw)
            spooled = True
            if out_emitted_chars > effective_spool_chars:
                if len(shaped_stdout) > effective_spool_chars:
                    s_shaped = spool_output(
                        shaped_stdout,
                        self.merkle.cas,
                        effective_spool_chars=effective_spool_chars,
                        exit_code=exit_code,
                        config=cfg,
                    )
                    emitted_stdout = s_shaped.text
                if len(shaped_stderr) > effective_spool_chars:
                    s_shaped_err = spool_output(
                        shaped_stderr,
                        self.merkle.cas,
                        effective_spool_chars=effective_spool_chars,
                        exit_code=exit_code,
                        config=cfg,
                    )
                    emitted_stderr = s_shaped_err.text
                out_emitted_chars = len(emitted_stdout) + len(emitted_stderr)
        elif not expand and out_raw_chars > effective_spool_chars:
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
        if auto_checkpoint_node_id is not None:
            payload["auto_checkpoint_node_id"] = auto_checkpoint_node_id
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

        result = self._record_result(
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
            config=cfg,
        )

        if auto_checkpoint_node_id is not None:
            if exit_code != 0 and self.policy.rewind_on_nonzero:
                rewind_res = self.checkout(
                    auto_checkpoint_node_id, base_tree_hash=post_tree_hash
                )
                result["rewound"] = True
                result["rewound_to_node_id"] = auto_checkpoint_node_id
                result["rewind_restore"] = rewind_res["restore"]
            else:
                result["rewound"] = False

        return result

    def read_slice(
        self,
        blob_hash: str,
        start_line: int = 1,
        end_line: int = 100,
    ) -> dict[str, Any]:
        """Read a clamped 1-based inclusive line slice from CAS capped at `max_output_chars`."""
        t0 = time.perf_counter()
        effective_limit, cfg = self._effective_spool_chars(tool_name="waymark_read_slice")
        res = read_cas_slice(
            self.merkle.cas,
            blob_hash,
            start_line=int(start_line),
            end_line=int(end_line),
            max_output_chars=effective_limit,
        )
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        content_len = len(str(res.get("content", "")))
        active_branch = self.dag.get_active_branch()
        with sqlite_tx(self.dag.conn):
            self.dag.record_token_ledger(
                branch=active_branch,
                checkpoint_id=None,
                tool_name="waymark_read_slice",
                mechanism="passthrough",
                raw_chars=content_len,
                emitted_chars=content_len,
            )
            ev_obj = self._build_and_record_event(
                branch=active_branch,
                checkpoint_id=None,
                tool_name="waymark_read_slice",
                event_type="tool_exec",
                duration_ms=duration_ms,
                exit_code=0,
                policy_verdict="allow",
                blob_hash=str(res.get("blob_hash") or ""),
                summary=_summarize_tool_event("waymark_read_slice", {}, res, exit_code=0),
            )
        self._append_ndjson_event(ev_obj, config=cfg)
        return res

    def diff_since(
        self,
        checkpoint_id: str | int,
        path_prefix: str | None = None,
    ) -> dict[str, Any]:
        """Compute Merkle diff + unified hunks from *checkpoint_id* to current workspace."""
        t0 = time.perf_counter()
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
        duration_ms = int(round((time.perf_counter() - t0) * 1000))

        mech = "cas_spool" if spool_res.spooled else "merkle_diff"
        active_branch = self.dag.get_active_branch()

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

        with sqlite_tx(self.dag.conn):
            self.dag.record_token_ledger(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name="waymark_diff_since",
                mechanism=mech,
                raw_chars=spool_res.raw_chars,
                emitted_chars=spool_res.emitted_chars,
            )
            ev_obj = self._build_and_record_event(
                branch=active_branch,
                checkpoint_id=str(node_id),
                tool_name="waymark_diff_since",
                event_type="tool_exec",
                duration_ms=duration_ms,
                exit_code=0,
                policy_verdict="allow",
                blob_hash=spool_res.blob_hash,
                summary=_summarize_tool_event(
                    "waymark_diff_since", {}, payload, exit_code=0
                ),
            )
        self._append_ndjson_event(ev_obj, config=cfg)
        return payload

    def stats(self, branch: str | None = None) -> dict[str, Any]:
        """Return aggregated token-saving telemetry from `token_ledger`."""
        data = self.dag.get_token_stats(branch=branch)
        return {"ok": True, **data}

    def get_metrics(self, branch: str | None = None) -> dict[str, Any]:
        """Return combined token, latency, event, and storage metrics."""
        return {"ok": True, **self.dag.get_metrics(branch=branch)}

    def get_logs(
        self,
        *,
        branch: str | None = None,
        event_type: str | None = None,
        tool_name: str | None = None,
        query: str | None = None,
        limit: int = 150,
    ) -> list[dict[str, Any]]:
        """Query structured events from `event_log` newest-first."""
        return self.dag.get_events(
            branch=branch,
            event_type=event_type,
            tool_name=tool_name,
            query=query,
            limit=limit,
        )

    def checkout(
        self,
        checkpoint_id: str | int,
        branch_name: str | None = None,
        *,
        base_tree_hash: str | None = None,
    ) -> dict[str, Any]:
        """Check out *checkpoint_id* under a `BEGIN IMMEDIATE` transaction and record an event."""
        node_id = parse_checkpoint_id(checkpoint_id)
        t0 = time.perf_counter()
        with sqlite_tx(self.dag.conn, immediate=True):
            res = self.dag.checkout(
                node_id, branch_name=branch_name, base_tree_hash=base_tree_hash
            )
            duration_ms = int(round((time.perf_counter() - t0) * 1000))
            ev_obj = self._build_and_record_event(
                branch=res["branch_name"],
                checkpoint_id=str(res["node_id"]),
                tool_name="checkout",
                event_type="checkout",
                duration_ms=duration_ms,
                exit_code=None,
                policy_verdict="allow",
                blob_hash=None,
                summary=f"Checked out #{res['node_id']} on branch '{res['branch_name']}'",
            )
        self._append_ndjson_event(ev_obj)
        return res

    def create_branch(
        self, name: str, from_checkpoint_id: str | int | None = None
    ) -> dict[str, Any]:
        """Create/switch to branch *name* at *from_checkpoint_id* (or current HEAD) and log event."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("branch_name must not be empty")
        clean_name = name.strip()
        if "\x00" in clean_name or "\n" in clean_name or "\r" in clean_name:
            raise ValueError("Branch name contains invalid characters")

        t0 = time.perf_counter()
        with sqlite_tx(self.dag.conn, immediate=True):
            target_id = (
                parse_checkpoint_id(from_checkpoint_id)
                if from_checkpoint_id is not None and str(from_checkpoint_id).strip() != ""
                else self.dag.get_head_id()
            )
            if target_id is None:
                raise ValueError("Cannot create branch with no HEAD checkpoint")
            res = self.dag.checkout(target_id, branch_name=clean_name)
            duration_ms = int(round((time.perf_counter() - t0) * 1000))
            ev_obj = self._build_and_record_event(
                branch=res["branch_name"],
                checkpoint_id=str(res["node_id"]),
                tool_name="branch",
                event_type="branch_create",
                duration_ms=duration_ms,
                exit_code=None,
                policy_verdict="allow",
                blob_hash=None,
                summary=f"Created branch '{res['branch_name']}' from #{res['node_id']}",
            )
        self._append_ndjson_event(ev_obj)
        return res

    def delete_branch(self, name: str) -> int:
        """Delete branch *name* under `BEGIN IMMEDIATE` and record a `branch_delete` event."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("branch_name must not be empty")
        target = name.strip()
        t0 = time.perf_counter()
        with sqlite_tx(self.dag.conn, immediate=True):
            deleted_count = self.dag.delete_branch(target)
            duration_ms = int(round((time.perf_counter() - t0) * 1000))
            ev_obj = self._build_and_record_event(
                branch=target,
                checkpoint_id=None,
                tool_name="branch",
                event_type="branch_delete",
                duration_ms=duration_ms,
                exit_code=None,
                policy_verdict="allow",
                blob_hash=None,
                summary=f"Deleted branch '{target}' ({deleted_count} checkpoints)",
            )
        self._append_ndjson_event(ev_obj)
        return deleted_count

    def gc(self) -> dict[str, int]:
        """Run mark-and-sweep GC under `BEGIN IMMEDIATE` and record a `gc` event."""
        t0 = time.perf_counter()
        with sqlite_tx(self.dag.conn, immediate=True):
            gc_stats = self.dag.gc()
            duration_ms = int(round((time.perf_counter() - t0) * 1000))
            ev_obj = self._build_and_record_event(
                branch=self.dag.get_active_branch(),
                checkpoint_id=None,
                tool_name="gc",
                event_type="gc",
                duration_ms=duration_ms,
                exit_code=None,
                policy_verdict="allow",
                blob_hash=None,
                summary=(
                    f"GC reclaimed {gc_stats['removed_blobs']} blobs "
                    f"({gc_stats['reclaimed_bytes']} bytes), "
                    f"{gc_stats['removed_trees']} trees"
                ),
            )
        self._append_ndjson_event(ev_obj)
        return gc_stats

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
            elif tool == "waymark_batch_edit":
                res = self.batch_edit(args["edits"], expand=expand)
            elif tool == "shell_exec":
                res = self.shell_exec(
                    args["command"],
                    timeout_sec=args.get("timeout_sec", 30),
                    deterministic=args.get("deterministic", False),
                    expand=expand,
                    tail_lines=args.get("tail_lines"),
                    grep_pattern=args.get("grep_pattern"),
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

