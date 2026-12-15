"""Cross-platform CLI for Waymark deterministic execution & time-travel sandbox."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

from waymark import __version__
from waymark.dag import ExecutionDAG, NodeNotFoundError
from waymark.merkle import TreeNotFoundError
from waymark.engine import WaymarkEngine
from waymark.policy import PolicyViolationError


def _ensure_utf8_stdio() -> None:
    """Reconfigure standard streams to UTF-8 on Windows without breaking custom pipes."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _summarize_args(tool_name: str, args: dict[str, Any]) -> str:
    if tool_name in ("fs_read", "fs_write", "fs_patch", "fs_delete"):
        path = str(args.get("path", ""))
        if tool_name == "fs_read" and (
            args.get("start_line") is not None or args.get("end_line") is not None
        ):
            s = args.get("start_line") or 1
            e = args.get("end_line") or "end"
            return f"{path}:{s}-{e}"
        return path
    if tool_name == "waymark_batch_edit":
        edits = args.get("edits") or []
        return f"{len(edits)} edits"
    if tool_name == "shell_exec":
        cmd = str(args.get("command", "")).strip()
        if len(cmd) > 48:
            cmd = cmd[:45] + "..."
        det = " [det]" if args.get("deterministic") else ""
        return f'"{cmd}"{det}'
    if tool_name == "checkpoint":
        return f"label={args.get('label', 'checkpoint')}"
    if tool_name == "init":
        return "workspace-root"
    return ""


def _count_changed_files(
    dag: ExecutionDAG,
    node: dict[str, Any],
    tree_cache: dict[str, dict[str, str]],
) -> str:
    pre_hash = node.get("pre_tree_hash")
    post_hash = node.get("post_tree_hash")

    def _get_entries(tree_hash: str | None) -> dict[str, str]:
        if not tree_hash:
            return {}
        if tree_hash not in tree_cache:
            try:
                tree_cache[tree_hash] = dag.merkle.get_tree_entries(tree_hash)
            except TreeNotFoundError:
                tree_cache[tree_hash] = {}
        return tree_cache[tree_hash]

    if node["tool_name"] == "init":
        total = len(_get_entries(post_hash))
        return f"{total} tracked"

    if not pre_hash or not post_hash or pre_hash == post_hash:
        return "0 changed"

    pre_entries = _get_entries(pre_hash)
    post_entries = _get_entries(post_hash)
    changed = 0
    for key in set(pre_entries) | set(post_entries):
        if pre_entries.get(key) != post_entries.get(key):
            changed += 1
    return f"{changed} changed"


def format_dag_log(
    dag: ExecutionDAG,
    *,
    show_all: bool = False,
    limit: int | None = None,
) -> str:
    """Render an ASCII DAG tree (or active lineage) with badges and latency."""
    nodes = dag.get_all_nodes() if show_all else dag.get_lineage()
    if not nodes:
        return "No execution nodes recorded yet. Run 'waymark init' to start."

    if limit is not None and limit > 0 and len(nodes) > limit and not show_all:
        nodes = nodes[-limit:]

    head_id = dag.get_head_id()
    tree_cache: dict[str, dict[str, str]] = {}

    def _format_line(node: dict[str, Any], prefix: str = "") -> str:
        branch = node.get("branch_name") or "main"
        summary = _summarize_args(node["tool_name"], node["args"])
        files_info = _count_changed_files(dag, node, tree_cache)
        head_tag = " [HEAD]" if node["node_id"] == head_id else ""
        replay_tag = " [replayed]" if node.get("replayed") else ""
        status_tag = f" [exit={node['exit_code']}]" if node["exit_code"] != 0 else ""
        arg_part = f" {summary}" if summary else ""
        return (
            f"{prefix}* #{node['node_id']} [{branch}] {node['tool_name']}"
            f"{arg_part} ({files_info}){head_tag}{replay_tag}{status_tag} "
            f"{node['duration_ms']}ms"
        )

    if not show_all:
        return "\n".join(_format_line(node) for node in nodes)

    node_by_id = {node["node_id"]: node for node in nodes}
    children_map: dict[int | None, list[dict[str, Any]]] = {}
    roots: list[dict[str, Any]] = []
    for node in nodes:
        pid = node["parent_id"]
        if pid is None or pid not in node_by_id:
            roots.append(node)
        else:
            children_map.setdefault(pid, []).append(node)

    lines: list[str] = []

    def _walk(node: dict[str, Any], indent: str) -> None:
        lines.append(_format_line(node, prefix=indent))
        children = children_map.get(node["node_id"], [])
        if not children:
            return

        parent_branch = node.get("branch_name")
        spine_idx = 0
        for idx, child in enumerate(children):
            if child.get("branch_name") == parent_branch:
                spine_idx = idx
                break

        spine_child = children[spine_idx]
        fork_children = [c for i, c in enumerate(children) if i != spine_idx]

        for fork_child in fork_children:
            fork_branch = fork_child.get("branch_name") or f"fork-{fork_child['node_id']}"
            lines.append(f"{indent}|-- [{fork_branch}]")
            _walk(fork_child, indent + "|   ")

        _walk(spine_child, indent)

    for root in roots:
        _walk(root, "")

    if limit is not None and limit > 0 and len(lines) > limit:
        return "\n".join(lines[-limit:])
    return "\n".join(lines)


def _require_initialized(workspace: Path) -> bool:
    db_path = workspace / ".waymark" / "waymark.db"
    if not db_path.is_file():
        print(
            f"Error: Waymark is not initialized in {workspace}. Run 'waymark init' first.",
            file=sys.stderr,
        )
        return False
    return True


def _cmd_init(args: argparse.Namespace, workspace: Path) -> int:
    with WaymarkEngine(workspace) as engine:
        res = engine.init(force=args.force)
        if res.get("already_initialized"):
            print(
                f"Waymark already initialized at {workspace / '.waymark'} "
                f"(branch={res['branch_name']}, HEAD=#{res['node_id']}, "
                f"tree={res['tree_hash'][:12]}). Use --force to refresh config."
            )
            return 0
        print(
            f"Initialized Waymark in {workspace / '.waymark'}\n"
            f"  branch:  {res['branch_name']}\n"
            f"  HEAD:    #{res['node_id']} (init)\n"
            f"  tree:    {res['tree_hash'][:12]}\n"
            f"  tracked: {res['total_files']} files\n"
            f"  policy:  {res['policy_path']}\n"
            f"  ignore:  {res['ignore_path']}"
        )
        for warning in res.get("warnings", []):
            print(f"  warning: {warning}", file=sys.stderr)
    return 0


def _cmd_status(_args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        branch = engine.dag.get_active_branch()
        head = engine.dag.get_head_node()
        stats = engine.merkle.snapshot_with_stats()
        pol = engine.policy

        head_str = (
            f"#{head['node_id']} ({head['tool_name']})" if head else "none"
        )
        head_tree = head["post_tree_hash"] if head else None
        dirty = head_tree is not None and head_tree != stats.tree_hash

        print(f"Workspace:     {workspace.resolve()}")
        print(f"Active branch: {branch}")
        print(f"HEAD node:     {head_str}")
        if head_tree:
            print(f"HEAD tree:     {head_tree}")
        print(
            f"Live tree:     {stats.tree_hash}"
            + (" (uncommitted changes)" if dirty else " (clean)")
        )
        print(
            f"Tracked files: {stats.total_files} "
            f"(stat_cache hits={stats.cache_hits}, misses={stats.cache_misses})"
        )
        print(
            f"Policy:        read={pol.allow_read}, write={pol.allow_write}, "
            f"deny_globs={len(pol.deny_globs)}, allow_exec={pol.allow_exec}, "
            f"deny_exec={len(pol.deny_exec_patterns)}"
        )
        for warning in stats.warnings:
            print(f"Warning:       {warning}", file=sys.stderr)
    return 0


def _cmd_log(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        print(format_dag_log(engine.dag, show_all=args.all, limit=args.limit))
    return 0


def _cmd_checkout(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        try:
            res = engine.checkout(args.node_id, branch_name=args.branch)
        except (NodeNotFoundError, TreeNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        restore = res["restore"]
        print(
            f"Checked out #{res['node_id']} on branch [{res['branch_name']}] "
            f"(tree={res['tree_hash'][:12]})\n"
            f"  written={len(restore['written'])}, deleted={len(restore['deleted'])}, "
            f"unchanged={restore['unchanged']}"
        )
    return 0


def _cmd_diff(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        try:
            node_a = engine.dag.get_node(args.node_a)
            node_b = engine.dag.get_node(args.node_b)
            diff = engine.merkle.diff_trees(
                node_a["post_tree_hash"], node_b["post_tree_hash"]
            )
        except (NodeNotFoundError, TreeNotFoundError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        print(
            f"Diff #{args.node_a} ({node_a['post_tree_hash'][:12]}) -> "
            f"#{args.node_b} ({node_b['post_tree_hash'][:12]})"
        )
        print(f"Added ({len(diff['added'])}): {', '.join(diff['added']) or 'none'}")
        print(
            f"Removed ({len(diff['removed'])}): {', '.join(diff['removed']) or 'none'}"
        )
        print(
            f"Modified ({len(diff['modified'])}): {', '.join(diff['modified']) or 'none'}"
        )
        if diff["binary"]:
            print(f"Binary ({len(diff['binary'])}): {', '.join(diff['binary'])}")
        for path, patch in diff["diffs"].items():
            if patch:
                print()
                print(patch)
    return 0


def _cmd_branch(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        if args.delete:
            if not args.name:
                print("Error: Branch name is required with -d/--delete.", file=sys.stderr)
                return 1
            if args.at is not None:
                print("Error: --at cannot be used with -d/--delete.", file=sys.stderr)
                return 1
            target_branch = args.name.strip()
            try:
                deleted_count = engine.delete_branch(target_branch)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            print(
                f'Deleted branch "{target_branch}" ({deleted_count} checkpoints). '
                "Run 'waymark gc' to reclaim unreferenced blobs."
            )
            return 0

        if not args.name:
            active = engine.dag.get_active_branch()
            branches = engine.dag.get_branches()
            if not branches:
                print(f"* {active} (no nodes)")
                return 0
            for name, tip_id in branches.items():
                marker = "*" if name == active else " "
                print(f"{marker} {name} -> #{tip_id}")
            return 0

        target_id = args.at if args.at is not None else engine.dag.get_head_id()
        if target_id is None:
            print("Error: Cannot create branch with no HEAD node.", file=sys.stderr)
            return 1
        try:
            res = engine.create_branch(args.name, from_checkpoint_id=target_id)
        except (NodeNotFoundError, TreeNotFoundError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Switched to branch [{res['branch_name']}] at #{res['node_id']} "
            f"(tree={res['tree_hash'][:12]})"
        )
    return 0


def _cmd_exec(args: argparse.Namespace, workspace: Path) -> int:
    tokens = list(args.command)
    if tokens and tokens[0] == "--":
        tokens = tokens[1:]
    if not tokens:
        print("Error: No command provided to 'waymark exec'.", file=sys.stderr)
        return 1

    if len(tokens) == 1:
        command_str = tokens[0]
    elif os.name == "nt":
        command_str = subprocess.list2cmdline(tokens)
    else:
        command_str = shlex.join(tokens)
    with WaymarkEngine(workspace) as engine:
        try:
            res = engine.shell_exec(
                command_str,
                timeout_sec=args.timeout,
                deterministic=args.deterministic,
            )
        except PolicyViolationError as exc:
            print(f"Policy blocked execution: {exc}", file=sys.stderr)
            return 2

        if res.get("stdout"):
            sys.stdout.write(res["stdout"])
            if not res["stdout"].endswith("\n"):
                sys.stdout.write("\n")
        if res.get("stderr"):
            sys.stderr.write(res["stderr"])
            if not res["stderr"].endswith("\n"):
                sys.stderr.write("\n")

        badge = " [replayed]" if res.get("replayed") else ""
        print(
            f"[waymark #{res['node_id']}{badge}] exit={res['exit_code']} "
            f"duration={res['duration_ms']}ms tree={res['post_tree_hash'][:12]}",
            file=sys.stderr,
        )
        return int(res["exit_code"])


def _cmd_replay(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        try:
            summary = engine.replay_lineage(
                args.target_node_id,
                from_node_id=args.from_node,
                branch_name=args.branch,
            )
        except (NodeNotFoundError, TreeNotFoundError, ValueError, PolicyViolationError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        print(
            f"Replayed #{summary['from_node_id']} -> #{summary['target_node_id']} "
            f"on branch [{summary['branch_name']}] (new HEAD=#{summary['head_node_id']})\n"
            f"  total_steps:   {summary['total_steps']}\n"
            f"  cache_hits:    {summary['cache_hits']}\n"
            f"  re_executions: {summary['re_executions']}"
        )
        for step in summary["steps"]:
            mode = "HIT 0ms" if step["replayed"] else f"RUN {step['duration_ms']}ms"
            print(
                f"  - orig #{step['original_node_id']} -> #{step['node_id']} "
                f"{step['tool_name']} [{mode}] exit={step['exit_code']}"
            )
    return 0


def _cmd_gc(_args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        stats = engine.gc()
        print(
            f"GC complete:\n"
            f"  live_nodes:      {stats['live_nodes']}\n"
            f"  live_trees:      {stats['live_trees']}\n"
            f"  live_blobs:      {stats['live_blobs']}\n"
            f"  removed_trees:   {stats['removed_trees']}\n"
            f"  removed_blobs:   {stats['removed_blobs']}\n"
            f"  reclaimed_space: {_format_bytes(stats['reclaimed_bytes'])} "
            f"({stats['reclaimed_bytes']} bytes)"
        )
    return 0


def _cmd_stats(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        stats = engine.stats(branch=args.branch)
        if args.json:
            print(json.dumps(stats, indent=2, ensure_ascii=False))
            return 0

        scope = f"branch [{args.branch}]" if args.branch else "all branches"
        mech = stats["by_mechanism"]
        print(
            f"Waymark Token Telemetry ({scope}):\n"
            f"  total_calls:            {stats['total_calls']}\n"
            f"  replay_hits:            {stats['replay_hits']} ({stats['replay_hit_rate'] * 100:.1f}%)\n"
            f"  mechanisms:\n"
            f"    cas_spool:            {mech.get('cas_spool', 0)}\n"
            f"    replay_ref:           {mech.get('replay_ref', 0)}\n"
            f"    merkle_diff:          {mech.get('merkle_diff', 0)}\n"
            f"    passthrough:          {mech.get('passthrough', 0)}\n"
            f"  total_raw_chars:        {stats['total_raw_chars']}\n"
            f"  total_emitted_chars:    {stats['total_emitted_chars']}\n"
            f"  total_est_tokens_saved: ~{stats['total_est_tokens_saved']}"
        )
    return 0


def _cmd_metrics(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    with WaymarkEngine(workspace) as engine:
        metrics = engine.get_metrics(branch=args.branch)
        if args.json:
            print(json.dumps(metrics, indent=2, ensure_ascii=False))
            return 0

        scope = f"branch [{args.branch}]" if args.branch else "all branches"
        ev = metrics["event_counts"]
        print(
            f"Waymark Metrics ({scope}):\n"
            f"  Tokens saved:     ~{metrics['total_est_tokens_saved']} "
            f"({metrics['compression_pct']}% compressed: "
            f"{metrics['total_raw_chars']} -> {metrics['total_emitted_chars']} chars)\n"
            f"  Cache replay:     {metrics['replay_hits']}/{metrics['total_calls']} "
            f"({metrics['replay_hit_rate'] * 100:.1f}% hits, "
            f"~{metrics['est_time_saved_ms']}ms saved)\n"
            f"  Latency:          avg={metrics['avg_duration_ms']}ms, "
            f"p50={metrics['p50_duration_ms']}ms, p95={metrics['p95_duration_ms']}ms\n"
            f"  Events & errors:  total={metrics['total_events']}, "
            f"exec={ev.get('tool_exec', 0)}, replay={ev.get('replay_hit', 0)}, "
            f"blocked={ev.get('policy_block', 0)}, loop_guard={ev.get('loop_guard', 0)}, "
            f"error_rate={metrics['error_rate'] * 100:.1f}%\n"
            f"  Storage:          CAS={_format_bytes(metrics['cas_total_bytes'])} "
            f"({metrics['cas_object_count']} blobs), DB={_format_bytes(metrics['db_bytes'])}, "
            f"branches={metrics['branch_count']}, nodes={metrics['node_count']} "
            f"(active={metrics['active_branch']})"
        )
    return 0


def _cmd_logs(args: argparse.Namespace, workspace: Path) -> int:
    if not _require_initialized(workspace):
        return 1
    if args.limit < 1:
        print("Error: --limit must be >= 1.", file=sys.stderr)
        return 1
    with WaymarkEngine(workspace) as engine:
        events = engine.get_logs(
            branch=args.branch,
            event_type=args.event_type,
            limit=args.limit,
        )
        if args.json:
            print(
                json.dumps(
                    {"ok": True, "events": events, "count": len(events)},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if not events:
            print("No structured events recorded yet.")
            return 0

        for ev in events:
            ckpt = f" #{ev['checkpoint_id']}" if ev.get("checkpoint_id") else ""
            verdict = f" [{ev['policy_verdict']}]" if ev.get("policy_verdict") == "deny" else ""
            exit_part = f" exit={ev['exit_code']}" if ev.get("exit_code") is not None else ""
            print(
                f"{ev['ts']} [{ev['event_type']}] [{ev['branch']}] "
                f"{ev['tool_name']}{ckpt}{verdict}{exit_part} "
                f"({ev['duration_ms']}ms) - {ev['summary']}"
            )
    return 0


def _cmd_ui(args: argparse.Namespace, workspace: Path) -> int:
    from waymark.ui_server import serve_ui

    return serve_ui(
        workspace,
        host=args.host,
        port=args.port,
        strict_port=args.strict_port,
        no_open=args.no_open,
    )


def _cmd_mcp(_args: argparse.Namespace, workspace: Path) -> int:
    from waymark.mcp_server import WaymarkMCPServer

    with WaymarkMCPServer(workspace) as server:
        server.run()
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for `waymark`."""
    parser = argparse.ArgumentParser(
        prog="waymark",
        description="Deterministic execution & time-travel sandbox for AI agents.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-C",
        "--workspace",
        default=".",
        help="Path to target workspace root (default: current directory).",
    )

    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    p_init = subparsers.add_parser(
        "init",
        help="Initialize .waymark/, policy.json, .waymarkignore, and root node.",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing policy.json/.waymarkignore and record new init node.",
    )
    p_init.set_defaults(func=_cmd_init)

    p_status = subparsers.add_parser(
        "status",
        help="Show active branch, HEAD node, tree hash, tracked files, and policy.",
    )
    p_status.set_defaults(func=_cmd_status)

    p_log = subparsers.add_parser(
        "log",
        help="Render an ASCII branching DAG tree of recorded executions.",
    )
    p_log.add_argument(
        "--all",
        action="store_true",
        help="Show all branches and nodes in the DAG instead of only HEAD lineage.",
    )
    p_log.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit output to the most recent N lines/nodes.",
    )
    p_log.set_defaults(func=_cmd_log)

    p_checkout = subparsers.add_parser(
        "checkout",
        help="Restore workspace to <node_id> and switch HEAD.",
    )
    p_checkout.add_argument("node_id", type=int, help="Target DAG node ID.")
    p_checkout.add_argument(
        "--branch",
        default=None,
        help="Optional branch name to create or switch to at <node_id>.",
    )
    p_checkout.set_defaults(func=_cmd_checkout)

    p_diff = subparsers.add_parser(
        "diff",
        help="Show file changes and unified diffs between two DAG nodes.",
    )
    p_diff.add_argument("node_a", type=int, help="Base node ID.")
    p_diff.add_argument("node_b", type=int, help="Target node ID.")
    p_diff.set_defaults(func=_cmd_diff)

    p_branch = subparsers.add_parser(
        "branch",
        help="List, create/switch, or delete (-d) named branches.",
    )
    p_branch.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Branch name to create/switch to or delete (omit to list branches).",
    )
    p_branch.add_argument(
        "-d",
        "--delete",
        action="store_true",
        help="Delete the named branch's DAG nodes (cannot delete 'main' or active branch).",
    )
    p_branch.add_argument(
        "--at",
        type=int,
        default=None,
        help="Node ID to branch from (defaults to current HEAD).",
    )
    p_branch.set_defaults(func=_cmd_branch)

    p_exec = subparsers.add_parser(
        "exec",
        help="Execute a shell command through WaymarkEngine.",
    )
    p_exec.add_argument(
        "--deterministic",
        action="store_true",
        help="Mark command deterministic so identical pre-state runs hit 0ms replay.",
    )
    p_exec.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Timeout in seconds (default: 30).",
    )
    p_exec.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to execute (prefix with '--').",
    )
    p_exec.set_defaults(func=_cmd_exec)

    p_replay = subparsers.add_parser(
        "replay",
        help="Replay recorded tool calls from --from (or root) to target_node_id.",
    )
    p_replay.add_argument(
        "target_node_id",
        type=int,
        help="Target node ID whose lineage should be replayed.",
    )
    p_replay.add_argument(
        "--from",
        dest="from_node",
        type=int,
        default=None,
        help="Optional ancestor node ID to start replay from (default: root).",
    )
    p_replay.add_argument(
        "--branch",
        default=None,
        help="Optional target branch name for the replayed nodes.",
    )
    p_replay.set_defaults(func=_cmd_replay)

    p_gc = subparsers.add_parser(
        "gc",
        help="Prune unreachable trees and CAS blobs and report reclaimed space.",
    )
    p_gc.set_defaults(func=_cmd_gc)

    p_stats = subparsers.add_parser(
        "stats",
        help="Show token-saving telemetry from token_ledger.",
    )
    p_stats.add_argument(
        "--branch",
        default=None,
        help="Filter telemetry to a single branch name.",
    )
    p_stats.add_argument(
        "--json",
        action="store_true",
        help="Emit telemetry summary as JSON.",
    )
    p_stats.set_defaults(func=_cmd_stats)

    p_metrics = subparsers.add_parser(
        "metrics",
        help="Show aggregated token savings, latency percentiles, event counts, and storage footprint.",
    )
    p_metrics.add_argument(
        "--branch",
        default=None,
        help="Filter telemetry and event metrics to a single branch name.",
    )
    p_metrics.add_argument(
        "--json",
        action="store_true",
        help="Emit metrics summary as JSON.",
    )
    p_metrics.set_defaults(func=_cmd_metrics)

    p_logs = subparsers.add_parser(
        "logs",
        help="Inspect structured observability events from event_log.",
    )
    p_logs.add_argument(
        "--branch",
        default=None,
        help="Filter logs to a single branch name.",
    )
    p_logs.add_argument(
        "--type",
        dest="event_type",
        default=None,
        help="Filter by event_type (e.g. tool_exec, replay_hit, policy_block, loop_guard, checkout, gc).",
    )
    p_logs.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum number of recent events to display (default: 50).",
    )
    p_logs.add_argument(
        "--json",
        action="store_true",
        help="Emit event log entries as JSON.",
    )
    p_logs.set_defaults(func=_cmd_logs)

    p_ui = subparsers.add_parser(
        "ui",
        help="Launch the GitUp-style localhost observability & time-travel web GUI.",
    )
    p_ui.add_argument(
        "--port",
        type=int,
        default=None,
        help="Localhost HTTP port (default: ui_port in .waymark/config.json or 8765).",
    )
    p_ui.add_argument(
        "--host",
        default=None,
        help="Bind host address (default: ui_host in .waymark/config.json or 127.0.0.1).",
    )
    p_ui.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the browser tab on startup.",
    )
    p_ui.add_argument(
        "--strict-port",
        action="store_true",
        help="Fail immediately if the requested port is in use instead of incrementing.",
    )
    p_ui.set_defaults(func=_cmd_ui)

    p_mcp = subparsers.add_parser(
        "mcp",
        help="Launch the zero-dependency JSON-RPC 2.0 stdio MCP server.",
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    _ensure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    workspace = Path(args.workspace)
    return int(args.func(args, workspace))


if __name__ == "__main__":
    sys.exit(main())
