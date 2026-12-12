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
from waymark.dag import ExecutionDAG
from waymark.merkle import DEFAULT_MAX_FILE_SIZE_BYTES, WorkspaceMerkle
from waymark.policy import CapabilityPolicy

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
    ) -> dict[str, Any] | None:
        if not self.replay_enabled:
            return None

        hit = self.dag.find_replay_hit(pre_tree_hash, tool_name, args_hash)
        if hit is None:
            return None

        post_tree_hash = hit["post_tree_hash"]
        if post_tree_hash != pre_tree_hash:
            self.merkle.restore_tree(post_tree_hash, base_tree_hash=pre_tree_hash)

        node_id = self.dag.record_node(
            tool_name=tool_name,
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_json=hit["output_json"],
            exit_code=hit["exit_code"],
            effect_kind=effect_kind,
            is_deterministic=True,
            duration_ms=0,
            replayed=True,
        )
        result = dict(hit["output"])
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
    ) -> dict[str, Any]:
        duration_ms = int(round((time.perf_counter() - started_at) * 1000))
        node_id = self.dag.record_node(
            tool_name=tool_name,
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_json=json.dumps(output_payload, separators=(",", ":")),
            exit_code=exit_code,
            effect_kind=effect_kind,
            is_deterministic=is_deterministic,
            duration_ms=duration_ms,
            replayed=False,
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
    ) -> dict[str, Any]:
        """Read a UTF-8 file inside the workspace with policy checks and deterministic replay."""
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

        replayed = self._try_replay(
            tool_name="fs_read",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="read",
        )
        if replayed is not None:
            return replayed

        t0 = time.perf_counter()
        if not resolved_path.is_file():
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": f"File not found: {rel_posix}",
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
            )

        try:
            raw_bytes = resolved_path.read_bytes()
            if b"\x00" in raw_bytes:
                raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "NUL byte present")
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            payload = {
                "ok": False,
                "exit_code": 1,
                "path": rel_posix,
                "error": f"File is not valid UTF-8 text: {rel_posix}",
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

        payload = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "content": selected,
            "total_lines": total_lines,
            "start_line": actual_start,
            "end_line": actual_end,
        }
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
        )

    def fs_write(self, path: str, content: str) -> dict[str, Any]:
        """Atomically write UTF-8 *content* to *path* inside the workspace."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args(
            {"content": content, "path": rel_posix}
        )
        pre_tree_hash = self.merkle.snapshot()

        replayed = self._try_replay(
            tool_name="fs_write",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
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
        payload = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "bytes_written": len(data),
        }
        return self._record_result(
            tool_name="fs_write",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            started_at=t0,
        )

    def fs_patch(self, path: str, search: str, replace: str) -> dict[str, Any]:
        """Apply an exact deterministic single/multi-match replacement to *path*."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args(
            {"path": rel_posix, "replace": replace, "search": search}
        )
        pre_tree_hash = self.merkle.snapshot()

        replayed = self._try_replay(
            tool_name="fs_patch",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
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
        payload = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
            "replacements": occurrences,
        }
        return self._record_result(
            tool_name="fs_patch",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            started_at=t0,
        )

    def fs_delete(self, path: str) -> dict[str, Any]:
        """Delete a single file inside the workspace and record the post-tree snapshot."""
        resolved_path, rel_posix = self.policy.check_write(path)
        args_json, args_hash = canonicalize_args({"path": rel_posix})
        pre_tree_hash = self.merkle.snapshot()

        replayed = self._try_replay(
            tool_name="fs_delete",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            effect_kind="direct_write",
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
        payload = {
            "ok": True,
            "exit_code": 0,
            "path": rel_posix,
        }
        return self._record_result(
            tool_name="fs_delete",
            args_json=args_json,
            args_hash=args_hash,
            pre_tree_hash=pre_tree_hash,
            post_tree_hash=post_tree_hash,
            output_payload=payload,
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            started_at=t0,
        )

    def shell_exec(
        self,
        command: str,
        timeout_sec: int = 30,
        deterministic: bool = False,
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

        if is_det:
            replayed = self._try_replay(
                tool_name="shell_exec",
                args_json=args_json,
                args_hash=args_hash,
                pre_tree_hash=pre_tree_hash,
                effect_kind="shell_delta",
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
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            stdout = _decode_subprocess_output(exc.stdout)
            stderr = _decode_subprocess_output(exc.stderr)

        post_tree_hash = self.merkle.snapshot()
        payload = {
            "ok": (exit_code == 0) and not timed_out,
            "exit_code": exit_code,
            "command": clean_command,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
        }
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
        )

    def replay_lineage(
        self,
        target_node_id: int,
        *,
        from_node_id: int | None = None,
        branch_name: str | None = None,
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
                )
            elif tool == "fs_write":
                res = self.fs_write(args["path"], args["content"])
            elif tool == "fs_patch":
                res = self.fs_patch(args["path"], args["search"], args["replace"])
            elif tool == "fs_delete":
                res = self.fs_delete(args["path"])
            elif tool == "shell_exec":
                res = self.shell_exec(
                    args["command"],
                    timeout_sec=args.get("timeout_sec", 30),
                    deterministic=args.get("deterministic", False),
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

