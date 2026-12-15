"""SQLite WAL execution DAG, branching, checkout, O(log N) replay lookup, and GC."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from waymark.cas import WaymarkStorageError, validate_sha256
from waymark.merkle import WorkspaceMerkle, sqlite_tx

VALID_EFFECT_KINDS = frozenset({"read", "direct_write", "shell_delta", "checkpoint", "init"})
VALID_LEDGER_MECHANISMS = frozenset({"cas_spool", "replay_ref", "merkle_diff", "passthrough"})
VALID_EVENT_TYPES = frozenset(
    {
        "tool_exec",
        "replay_hit",
        "policy_block",
        "loop_guard",
        "checkout",
        "branch_create",
        "branch_delete",
        "gc",
    }
)

_NODE_COLUMNS = (
    "node_id",
    "parent_id",
    "branch_name",
    "created_at",
    "tool_name",
    "args_json",
    "args_hash",
    "pre_tree_hash",
    "post_tree_hash",
    "output_json",
    "exit_code",
    "effect_kind",
    "is_deterministic",
    "duration_ms",
    "replayed",
)
_NODE_SELECT_SQL = ", ".join(_NODE_COLUMNS)


class NodeNotFoundError(WaymarkStorageError, KeyError):
    """Raised when a requested execution node ID does not exist in the DAG."""


def _row_to_node(row: tuple[Any, ...]) -> dict[str, Any]:
    """Convert a SQLite row tuple into a structured node dictionary without duplicate *_json fields."""
    raw = dict(zip(_NODE_COLUMNS, row))
    raw["is_deterministic"] = bool(raw["is_deterministic"])
    raw["replayed"] = bool(raw["replayed"])
    raw_args_json = raw.pop("args_json", "")
    raw_output_json = raw.pop("output_json", "")
    raw["args"] = json.loads(raw_args_json) if raw_args_json else {}
    raw["output"] = json.loads(raw_output_json) if raw_output_json else {}
    return raw


def summarize_node_target(
    tool_name: str, args: dict[str, Any], output: dict[str, Any] | None = None
) -> str:
    """Extract a concise target path, command, or label summary for a DAG node."""
    out = output or {}
    if tool_name in ("fs_read", "fs_write", "fs_patch", "fs_delete"):
        path = str(args.get("path", out.get("path", "")))
        if tool_name == "fs_read" and (
            args.get("start_line") is not None or args.get("end_line") is not None
        ):
            s = args.get("start_line") or 1
            e = args.get("end_line") or "end"
            return f"{path}:{s}-{e}"
        return path
    if tool_name == "waymark_batch_edit":
        edits = args.get("edits") or []
        paths: list[str] = []
        for item in edits:
            if isinstance(item, dict) and item.get("path"):
                p = str(item["path"])
                if p not in paths:
                    paths.append(p)
        preview = ", ".join(paths[:3])
        if len(paths) > 3:
            preview += f", +{len(paths) - 3} more"
        return f"{len(edits)} edits ({preview})" if preview else f"{len(edits)} edits"
    if tool_name == "shell_exec":
        cmd = str(args.get("command", out.get("command", ""))).strip()
        if len(cmd) > 64:
            cmd = cmd[:61] + "..."
        return f'"{cmd}"'
    if tool_name == "checkpoint":
        return f"label={args.get('label', out.get('label', 'checkpoint'))}"
    if tool_name == "init":
        return "workspace-root"
    return ""


def format_compact_node_line(
    node: dict[str, Any], *, head_id: int | None = None
) -> str:
    """Format one compact summary line for a DAG node (`node_id`, `tool`, target, status/exit, duration)."""
    branch = node.get("branch_name") or "main"
    tool = str(node["tool_name"])
    target = summarize_node_target(tool, node.get("args") or {}, node.get("output") or {})
    exit_code = int(node["exit_code"])
    status = "ok" if exit_code == 0 else "err"
    head_tag = " [HEAD]" if head_id is not None and int(node["node_id"]) == int(head_id) else ""
    replay_tag = " [replayed]" if node.get("replayed") else ""
    target_part = f" {target}" if target else ""
    return (
        f"#{node['node_id']} [{branch}] {tool}{target_part} "
        f"{status} exit={exit_code} {node['duration_ms']}ms{head_tag}{replay_tag}"
    )


class ExecutionDAG:
    """SQLite-backed branching execution DAG with O(log N) deterministic replay lookup."""

    def __init__(
        self,
        merkle: WorkspaceMerkle,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Initialize the execution DAG sharing *merkle*'s SQLite WAL database."""
        self.merkle = merkle
        self.conn = conn if conn is not None else merkle.conn
        self._owns_conn = False
        self._init_schema()

    def _init_schema(self) -> None:
        existing = {
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('meta', 'nodes', 'token_ledger', 'event_log');"
            ).fetchall()
        }
        if len(existing) == 4:
            meta_row = self.conn.execute(
                "SELECT COUNT(*) FROM meta WHERE key IN ('head_node_id', 'active_branch');"
            ).fetchone()
            if meta_row and int(meta_row[0]) == 2:
                return
        with sqlite_tx(self.conn):
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
                """
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('head_node_id', NULL);"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('active_branch', 'main');"
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    node_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_id INTEGER REFERENCES nodes(node_id),
                    branch_name TEXT,
                    created_at REAL NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    pre_tree_hash TEXT REFERENCES trees(tree_hash),
                    post_tree_hash TEXT REFERENCES trees(tree_hash),
                    output_json TEXT NOT NULL,
                    exit_code INTEGER NOT NULL,
                    effect_kind TEXT NOT NULL,
                    is_deterministic INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    replayed INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_replay_lookup
                ON nodes(pre_tree_hash, tool_name, args_hash, is_deterministic);
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_nodes_parent
                ON nodes(parent_id);
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS token_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    checkpoint_id TEXT,
                    tool_name TEXT NOT NULL,
                    mechanism TEXT NOT NULL,
                    raw_chars INTEGER NOT NULL,
                    emitted_chars INTEGER NOT NULL,
                    est_tokens_saved INTEGER NOT NULL
                );
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_token_ledger_branch
                ON token_ledger(branch);
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    checkpoint_id TEXT,
                    tool_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    exit_code INTEGER,
                    policy_verdict TEXT,
                    blob_hash TEXT,
                    summary TEXT NOT NULL
                );
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_event_log_branch
                ON event_log(branch);
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_event_log_type
                ON event_log(event_type);
                """
            )

    def get_head_id(self) -> int | None:
        """Return the current HEAD `node_id`, or None if no nodes exist yet."""
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key = 'head_node_id';"
        ).fetchone()
        if row is None or row[0] is None:
            return None
        return int(row[0])

    def get_active_branch(self) -> str:
        """Return the active branch name (defaults to `'main'`)."""
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key = 'active_branch';"
        ).fetchone()
        if row is None or not row[0]:
            return "main"
        return str(row[0])

    def get_node(self, node_id: int) -> dict[str, Any]:
        """Fetch a single node by *node_id*, raising `NodeNotFoundError` if missing."""
        row = self.conn.execute(
            f"SELECT {_NODE_SELECT_SQL} FROM nodes WHERE node_id = ?;",
            (int(node_id),),
        ).fetchone()
        if row is None:
            raise NodeNotFoundError(f"Execution node not found: {node_id}")
        return _row_to_node(row)

    def get_head_node(self) -> dict[str, Any] | None:
        """Return the current HEAD node dict, or None if HEAD is unset."""
        head_id = self.get_head_id()
        if head_id is None:
            return None
        return self.get_node(head_id)

    def record_node(
        self,
        *,
        tool_name: str,
        args_json: str,
        args_hash: str,
        pre_tree_hash: str | None,
        post_tree_hash: str,
        output_json: str,
        exit_code: int,
        effect_kind: str,
        is_deterministic: bool | int,
        duration_ms: int,
        parent_id: int | None = None,
        branch_name: str | None = None,
        replayed: bool = False,
        use_current_head: bool = True,
    ) -> int:
        """Insert a new node under HEAD (or *parent_id*) and advance HEAD."""
        if effect_kind not in VALID_EFFECT_KINDS:
            raise ValueError(f"Invalid effect_kind: {effect_kind!r}")

        resolved_parent = (
            self.get_head_id() if (parent_id is None and use_current_head) else parent_id
        )
        resolved_branch = (
            branch_name if branch_name is not None else self.get_active_branch()
        )
        now = time.time()

        tc_before = self.conn.total_changes
        with sqlite_tx(self.conn):
            cursor = self.conn.execute(
                """
                INSERT INTO nodes (
                    parent_id,
                    branch_name,
                    created_at,
                    tool_name,
                    args_json,
                    args_hash,
                    pre_tree_hash,
                    post_tree_hash,
                    output_json,
                    exit_code,
                    effect_kind,
                    is_deterministic,
                    duration_ms,
                    replayed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    resolved_parent,
                    resolved_branch,
                    now,
                    tool_name,
                    args_json,
                    args_hash,
                    pre_tree_hash,
                    post_tree_hash,
                    output_json,
                    int(exit_code),
                    effect_kind,
                    1 if is_deterministic else 0,
                    int(duration_ms),
                    1 if replayed else 0,
                ),
            )
            new_node_id = int(cursor.lastrowid)
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('head_node_id', ?);",
                (str(new_node_id),),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('active_branch', ?);",
                (resolved_branch,),
            )
        self.merkle._note_external_db_writes(self.conn.total_changes - tc_before)
        return new_node_id

    def checkout(
        self,
        node_id: int,
        branch_name: str | None = None,
        *,
        base_tree_hash: str | None = None,
    ) -> dict[str, Any]:
        """Move HEAD to *node_id* (optionally switching/creating *branch_name*) and restore tree."""
        with sqlite_tx(self.conn, immediate=True):
            node = self.get_node(node_id)
            if branch_name is not None:
                clean_branch = branch_name.strip()
                if not clean_branch:
                    raise ValueError("branch_name must not be empty")
                target_branch = clean_branch
            else:
                target_branch = node["branch_name"] or self.get_active_branch()

            restore_summary = self.merkle.restore_tree(
                node["post_tree_hash"], base_tree_hash=base_tree_hash
            )

            tc_before = self.conn.total_changes
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('head_node_id', ?);",
                (str(node["node_id"]),),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('active_branch', ?);",
                (target_branch,),
            )
            self.merkle._note_external_db_writes(self.conn.total_changes - tc_before)

        return {
            "node_id": node["node_id"],
            "branch_name": target_branch,
            "tree_hash": node["post_tree_hash"],
            "restore": restore_summary,
        }

    def find_replay_hit(
        self, pre_tree_hash: str, tool_name: str, args_hash: str
    ) -> dict[str, Any] | None:
        """Query `idx_replay_lookup` for a deterministic, zero-exit-code cached node."""
        row = self.conn.execute(
            f"""
            SELECT {_NODE_SELECT_SQL}
            FROM nodes
            WHERE pre_tree_hash = ?
              AND tool_name = ?
              AND args_hash = ?
              AND is_deterministic = 1
              AND exit_code = 0
            ORDER BY replayed ASC, node_id ASC
            LIMIT 1;
            """,
            (pre_tree_hash, tool_name, args_hash),
        ).fetchone()
        if row is None:
            return None
        return _row_to_node(row)

    def has_branch_emitted_replay(
        self,
        branch_name: str,
        pre_tree_hash: str,
        tool_name: str,
        args_hash: str,
    ) -> bool:
        """Return True if an identical zero-exit call already emitted output on *branch_name*."""
        row = self.conn.execute(
            """
            SELECT 1
            FROM nodes
            WHERE branch_name = ?
              AND pre_tree_hash = ?
              AND tool_name = ?
              AND args_hash = ?
              AND exit_code = 0
            LIMIT 1;
            """,
            (branch_name, pre_tree_hash, tool_name, args_hash),
        ).fetchone()
        return row is not None

    def count_consecutive_failed_commands(
        self,
        branch_name: str,
        normalized_command: str,
        normalize_fn: Callable[[str], str],
    ) -> int:
        """Count prior consecutive identical normalized `shell_exec` failures in HEAD lineage."""
        current_id = self.get_head_id()
        seen: set[int] = set()
        streak = 0
        while current_id is not None and current_id not in seen:
            seen.add(current_id)
            node = self.get_node(current_id)
            if node.get("branch_name") != branch_name:
                break
            if node["tool_name"] == "shell_exec":
                if int(node["exit_code"]) == 0:
                    break
                prev_cmd = normalize_fn(str(node["args"].get("command", "")))
                if prev_cmd != normalized_command:
                    break
                streak += 1
            current_id = node["parent_id"]
        return streak

    def record_token_ledger(
        self,
        *,
        branch: str,
        checkpoint_id: str | None,
        tool_name: str,
        mechanism: str,
        raw_chars: int,
        emitted_chars: int,
        ts: str | None = None,
    ) -> int:
        """Insert a telemetry entry into `token_ledger` and return its row id."""
        if mechanism not in VALID_LEDGER_MECHANISMS:
            raise ValueError(f"Invalid token_ledger mechanism: {mechanism!r}")

        raw_val = max(0, int(raw_chars))
        emitted_val = max(0, int(emitted_chars))
        est_saved = max(0, (raw_val - emitted_val) // 4)
        timestamp = ts if ts is not None else datetime.now(timezone.utc).isoformat()

        tc_before = self.conn.total_changes
        with sqlite_tx(self.conn):
            cursor = self.conn.execute(
                """
                INSERT INTO token_ledger (
                    ts,
                    branch,
                    checkpoint_id,
                    tool_name,
                    mechanism,
                    raw_chars,
                    emitted_chars,
                    est_tokens_saved
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    timestamp,
                    branch,
                    checkpoint_id,
                    tool_name,
                    mechanism,
                    raw_val,
                    emitted_val,
                    est_saved,
                ),
            )
            row_id = int(cursor.lastrowid)
        self.merkle._note_external_db_writes(self.conn.total_changes - tc_before)
        return row_id

    def record_event(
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
        ts: str | None = None,
    ) -> int:
        """Insert a structured observability event into `event_log` and return its row id."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError(f"Invalid event_type: {event_type!r}")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError(f"Invalid tool_name: {tool_name!r}")

        timestamp = ts if ts is not None else datetime.now(timezone.utc).isoformat()
        clean_branch = branch.strip() if isinstance(branch, str) and branch.strip() else "main"
        clean_ckpt = str(checkpoint_id) if checkpoint_id is not None else None
        clean_exit = int(exit_code) if exit_code is not None else None
        clean_duration = max(0, int(duration_ms))

        tc_before = self.conn.total_changes
        with sqlite_tx(self.conn):
            cursor = self.conn.execute(
                """
                INSERT INTO event_log (
                    ts,
                    branch,
                    checkpoint_id,
                    tool_name,
                    event_type,
                    duration_ms,
                    exit_code,
                    policy_verdict,
                    blob_hash,
                    summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    timestamp,
                    clean_branch,
                    clean_ckpt,
                    tool_name,
                    event_type.strip(),
                    clean_duration,
                    clean_exit,
                    policy_verdict,
                    blob_hash,
                    summary,
                ),
            )
            row_id = int(cursor.lastrowid)
        self.merkle._note_external_db_writes(self.conn.total_changes - tc_before)
        return row_id

    def get_events(
        self,
        *,
        branch: str | None = None,
        event_type: str | None = None,
        tool_name: str | None = None,
        query: str | None = None,
        limit: int = 150,
    ) -> list[dict[str, Any]]:
        """Query `event_log` newest-first with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if branch is not None and branch.strip():
            clauses.append("branch = ?")
            params.append(branch.strip())

        if event_type is not None and event_type.strip():
            types = [t.strip() for t in event_type.split(",") if t.strip()]
            if len(types) == 1:
                clauses.append("event_type = ?")
                params.append(types[0])
            elif types:
                placeholders = ",".join("?" for _ in types)
                clauses.append(f"event_type IN ({placeholders})")
                params.extend(types)

        if tool_name is not None and tool_name.strip():
            clauses.append("tool_name = ?")
            params.append(tool_name.strip())

        if query is not None and query.strip():
            escaped = (
                query.strip()
                .lower()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            like_pat = f"%{escaped}%"
            clauses.append(
                "(LOWER(summary) LIKE ? ESCAPE '\\' "
                "OR LOWER(tool_name) LIKE ? ESCAPE '\\' "
                "OR LOWER(branch) LIKE ? ESCAPE '\\' "
                "OR LOWER(COALESCE(checkpoint_id, '')) LIKE ? ESCAPE '\\')"
            )
            params.extend([like_pat, like_pat, like_pat, like_pat])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_val = max(1, min(1000, int(limit)))
        params.append(limit_val)

        rows = self.conn.execute(
            f"""
            SELECT id, ts, branch, checkpoint_id, tool_name, event_type,
                   duration_ms, exit_code, policy_verdict, blob_hash, summary
            FROM event_log
            {where_sql}
            ORDER BY id DESC
            LIMIT ?;
            """,
            params,
        ).fetchall()

        return [
            {
                "id": int(row[0]),
                "ts": str(row[1]),
                "branch": str(row[2]),
                "checkpoint_id": str(row[3]) if row[3] is not None else None,
                "tool_name": str(row[4]),
                "event_type": str(row[5]),
                "duration_ms": int(row[6]),
                "exit_code": int(row[7]) if row[7] is not None else None,
                "policy_verdict": str(row[8]) if row[8] is not None else None,
                "blob_hash": str(row[9]) if row[9] is not None else None,
                "summary": str(row[10]),
            }
            for row in rows
        ]

    def get_token_stats(self, branch: str | None = None) -> dict[str, Any]:
        """Compute aggregated telemetry from `token_ledger` (optionally filtered by *branch*)."""
        where_sql = "WHERE branch = ?" if branch is not None else ""
        params: tuple[Any, ...] = (branch,) if branch is not None else ()

        rows = self.conn.execute(
            f"""
            SELECT mechanism,
                   COUNT(*) AS call_count,
                   COALESCE(SUM(raw_chars), 0) AS raw_sum,
                   COALESCE(SUM(emitted_chars), 0) AS emitted_sum,
                   COALESCE(SUM(est_tokens_saved), 0) AS saved_sum
            FROM token_ledger
            {where_sql}
            GROUP BY mechanism;
            """,
            params,
        ).fetchall()

        by_mechanism: dict[str, int] = {
            "cas_spool": 0,
            "replay_ref": 0,
            "merkle_diff": 0,
            "passthrough": 0,
        }
        mechanism_details: dict[str, dict[str, int]] = {
            mech: {
                "calls": 0,
                "raw_chars": 0,
                "emitted_chars": 0,
                "est_tokens_saved": 0,
            }
            for mech in by_mechanism
        }
        total_calls = 0
        total_raw_chars = 0
        total_emitted_chars = 0
        total_est_tokens_saved = 0

        for mech, count, raw_sum, emitted_sum, saved_sum in rows:
            mech_key = str(mech)
            c_int = int(count)
            r_int = int(raw_sum)
            e_int = int(emitted_sum)
            s_int = int(saved_sum)
            by_mechanism[mech_key] = c_int
            mechanism_details[mech_key] = {
                "calls": c_int,
                "raw_chars": r_int,
                "emitted_chars": e_int,
                "est_tokens_saved": s_int,
            }
            total_calls += c_int
            total_raw_chars += r_int
            total_emitted_chars += e_int
            total_est_tokens_saved += s_int

        node_where = "AND branch_name = ?" if branch is not None else ""
        dag_replay_row = self.conn.execute(
            f"SELECT COUNT(*) FROM nodes WHERE replayed = 1 {node_where};",
            params,
        ).fetchone()
        dag_replay_hits = int(dag_replay_row[0]) if dag_replay_row else 0
        replay_ref_hits = by_mechanism.get("replay_ref", 0)
        replay_hits = min(total_calls, max(replay_ref_hits, dag_replay_hits))
        replay_hit_rate = round(replay_hits / total_calls, 4) if total_calls > 0 else 0.0

        return {
            "branch": branch,
            "total_calls": total_calls,
            "by_mechanism": by_mechanism,
            "mechanism_details": mechanism_details,
            "replay_hits": replay_hits,
            "replay_ref_hits": replay_ref_hits,
            "replay_hit_rate": replay_hit_rate,
            "total_raw_chars": total_raw_chars,
            "total_emitted_chars": total_emitted_chars,
            "total_est_tokens_saved": total_est_tokens_saved,
        }

    def get_lineage(self, node_id: int | None = None) -> list[dict[str, Any]]:
        """Return the ancestor chain from root to *node_id* (defaults to HEAD)."""
        current_id = self.get_head_id() if node_id is None else int(node_id)
        if current_id is None:
            return []

        chain: list[dict[str, Any]] = []
        seen: set[int] = set()
        while current_id is not None:
            if current_id in seen:
                raise WaymarkStorageError(
                    f"Cycle detected in DAG lineage at node {current_id}"
                )
            seen.add(current_id)
            node = self.get_node(current_id)
            chain.append(node)
            current_id = node["parent_id"]

        chain.reverse()
        return chain

    def get_all_nodes(self) -> list[dict[str, Any]]:
        """Return all DAG nodes ordered by `node_id ASC`."""
        rows = self.conn.execute(
            f"SELECT {_NODE_SELECT_SQL} FROM nodes ORDER BY node_id ASC;"
        ).fetchall()
        return [_row_to_node(row) for row in rows]

    def get_branches(self) -> dict[str, int]:
        """Return `{branch_name: latest_node_id}` for every branch present in `nodes`."""
        rows = self.conn.execute(
            """
            SELECT branch_name, MAX(node_id)
            FROM nodes
            WHERE branch_name IS NOT NULL
            GROUP BY branch_name
            ORDER BY MAX(node_id) ASC;
            """
        ).fetchall()
        return {str(branch): int(tip_id) for branch, tip_id in rows}

    def get_branch_details(self) -> list[dict[str, Any]]:
        """Return branch metadata dicts (`name`, `tip_node_id`, `node_count`, `is_active`)."""
        active = self.get_active_branch()
        head_id = self.get_head_id()
        rows = self.conn.execute(
            """
            SELECT branch_name, MAX(node_id), COUNT(*)
            FROM nodes
            WHERE branch_name IS NOT NULL
            GROUP BY branch_name
            ORDER BY CASE WHEN branch_name = 'main' THEN 0 ELSE 1 END, MAX(node_id) ASC;
            """
        ).fetchall()
        details = [
            {
                "name": str(branch),
                "tip_node_id": int(tip_id),
                "node_count": int(cnt),
                "is_active": str(branch) == active,
            }
            for branch, tip_id, cnt in rows
        ]
        if head_id is not None and not any(d["name"] == active for d in details):
            details.append(
                {
                    "name": active,
                    "tip_node_id": int(head_id),
                    "node_count": 0,
                    "is_active": True,
                }
            )
        return details

    @staticmethod
    def _percentile(sorted_vals: list[int], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        if len(sorted_vals) == 1:
            return float(sorted_vals[0])
        pos = (len(sorted_vals) - 1) * (pct / 100.0)
        lo = math.floor(pos)
        hi = math.ceil(pos)
        if lo == hi:
            return float(sorted_vals[lo])
        frac = pos - lo
        return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 2)

    def _compute_db_bytes(self) -> int:
        try:
            db_rows = self.conn.execute("PRAGMA database_list;").fetchall()
        except sqlite3.Error:
            db_rows = []
        db_file = ""
        for _, name, file_path in db_rows:
            if name == "main":
                db_file = str(file_path or "")
                break
        if db_file:
            p = Path(db_file)
            total = 0
            for candidate in (p, Path(f"{db_file}-wal"), Path(f"{db_file}-shm")):
                try:
                    if candidate.is_file():
                        total += candidate.stat().st_size
                except OSError:
                    pass
            if total > 0:
                return total

        page_count_row = self.conn.execute("PRAGMA page_count;").fetchone()
        page_size_row = self.conn.execute("PRAGMA page_size;").fetchone()
        page_count = int(page_count_row[0]) if page_count_row else 0
        page_size = int(page_size_row[0]) if page_size_row else 0
        return page_count * page_size

    def get_metrics(self, branch: str | None = None) -> dict[str, Any]:
        """Aggregate token savings, latency percentiles, event counts, and storage footprint."""
        token_stats = self.get_token_stats(branch=branch)
        raw_chars = int(token_stats["total_raw_chars"])
        emitted_chars = int(token_stats["total_emitted_chars"])
        compression_pct = (
            round(max(0.0, (raw_chars - emitted_chars) / raw_chars * 100.0), 2)
            if raw_chars > 0
            else 0.0
        )

        where_sql = "WHERE branch = ?" if branch is not None else ""
        and_branch_sql = "AND branch = ?" if branch is not None else ""
        params: tuple[Any, ...] = (branch,) if branch is not None else ()

        event_counts: dict[str, int] = {etype: 0 for etype in sorted(VALID_EVENT_TYPES)}
        count_rows = self.conn.execute(
            f"SELECT event_type, COUNT(*) FROM event_log {where_sql} GROUP BY event_type;",
            params,
        ).fetchall()
        for etype, cnt in count_rows:
            event_counts[str(etype)] = int(cnt)
        total_events = sum(event_counts.values())

        exec_rows = self.conn.execute(
            f"""
            SELECT tool_name, event_type, duration_ms, exit_code
            FROM event_log
            WHERE event_type IN ('tool_exec', 'replay_hit') {and_branch_sql};
            """,
            params,
        ).fetchall()

        all_durations: list[int] = []
        error_count = 0
        tool_buckets: dict[str, dict[str, Any]] = {}

        def _ensure_tool(name: str) -> dict[str, Any]:
            if name not in tool_buckets:
                tool_buckets[name] = {
                    "calls": 0,
                    "tool_execs": 0,
                    "replay_hits": 0,
                    "policy_blocks": 0,
                    "errors": 0,
                    "durations": [],
                    "total_duration_ms": 0,
                    "raw_chars": 0,
                    "emitted_chars": 0,
                    "est_tokens_saved": 0,
                }
            return tool_buckets[name]

        for t_name, e_type, dur_ms, exit_code in exec_rows:
            tool = str(t_name)
            dur = max(0, int(dur_ms))
            all_durations.append(dur)
            bucket = _ensure_tool(tool)
            bucket["calls"] += 1
            if e_type == "replay_hit":
                bucket["replay_hits"] += 1
            else:
                bucket["tool_execs"] += 1
            bucket["durations"].append(dur)
            bucket["total_duration_ms"] += dur
            if exit_code is not None and int(exit_code) != 0:
                error_count += 1
                bucket["errors"] += 1

        block_rows = self.conn.execute(
            f"""
            SELECT tool_name, COUNT(*)
            FROM event_log
            WHERE event_type = 'policy_block' {and_branch_sql}
            GROUP BY tool_name;
            """,
            params,
        ).fetchall()
        for t_name, cnt in block_rows:
            _ensure_tool(str(t_name))["policy_blocks"] += int(cnt)

        ledger_tool_rows = self.conn.execute(
            f"""
            SELECT tool_name,
                   COALESCE(SUM(raw_chars), 0),
                   COALESCE(SUM(emitted_chars), 0),
                   COALESCE(SUM(est_tokens_saved), 0)
            FROM token_ledger
            {where_sql}
            GROUP BY tool_name;
            """,
            params,
        ).fetchall()
        for t_name, r_sum, e_sum, s_sum in ledger_tool_rows:
            bucket = _ensure_tool(str(t_name))
            bucket["raw_chars"] = int(r_sum)
            bucket["emitted_chars"] = int(e_sum)
            bucket["est_tokens_saved"] = int(s_sum)

        sorted_durations = sorted(all_durations)
        avg_duration_ms = (
            round(sum(sorted_durations) / len(sorted_durations), 2)
            if sorted_durations
            else 0.0
        )
        p50_duration_ms = self._percentile(sorted_durations, 50.0)
        p95_duration_ms = self._percentile(sorted_durations, 95.0)
        error_rate = (
            round(error_count / len(all_durations), 4) if all_durations else 0.0
        )

        by_tool: dict[str, dict[str, Any]] = {}
        for tool in sorted(tool_buckets):
            b = tool_buckets[tool]
            durs = sorted(b["durations"])
            by_tool[tool] = {
                "calls": b["calls"],
                "tool_execs": b["tool_execs"],
                "replay_hits": b["replay_hits"],
                "policy_blocks": b["policy_blocks"],
                "errors": b["errors"],
                "avg_duration_ms": round(sum(durs) / len(durs), 2) if durs else 0.0,
                "p50_duration_ms": self._percentile(durs, 50.0),
                "p95_duration_ms": self._percentile(durs, 95.0),
                "total_duration_ms": b["total_duration_ms"],
                "raw_chars": b["raw_chars"],
                "emitted_chars": b["emitted_chars"],
                "est_tokens_saved": b["est_tokens_saved"],
            }

        node_branch_clause = "AND rep.branch_name = ?" if branch is not None else ""
        saved_ms_row = self.conn.execute(
            f"""
            SELECT COALESCE(SUM(orig.duration_ms), 0)
            FROM nodes AS rep
            JOIN nodes AS orig
              ON orig.node_id = (
                  SELECT n2.node_id FROM nodes AS n2
                  WHERE n2.pre_tree_hash = rep.pre_tree_hash
                    AND n2.tool_name = rep.tool_name
                    AND n2.args_hash = rep.args_hash
                    AND n2.is_deterministic = 1
                    AND n2.exit_code = 0
                    AND n2.replayed = 0
                  ORDER BY n2.node_id ASC
                  LIMIT 1
              )
            WHERE rep.replayed = 1 {node_branch_clause};
            """,
            params,
        ).fetchone()
        est_time_saved_ms = int(saved_ms_row[0]) if saved_ms_row else 0

        cas_objects = self.merkle.cas.list_objects()
        cas_object_count = len(cas_objects)
        cas_total_bytes = sum(
            self.merkle.cas.object_disk_size(sha) for sha in cas_objects
        )
        db_bytes = self._compute_db_bytes()
        active_branch = self.get_active_branch()
        branches = self.get_branches()
        node_count_row = self.conn.execute("SELECT COUNT(*) FROM nodes;").fetchone()
        node_count = int(node_count_row[0]) if node_count_row else 0

        result: dict[str, Any] = {
            **token_stats,
            "compression_pct": compression_pct,
            "avg_duration_ms": avg_duration_ms,
            "p50_duration_ms": p50_duration_ms,
            "p95_duration_ms": p95_duration_ms,
            "est_time_saved_ms": est_time_saved_ms,
            "by_tool": by_tool,
            "event_counts": event_counts,
            "total_events": total_events,
            "error_count": error_count,
            "error_rate": error_rate,
            "cas_object_count": cas_object_count,
            "cas_total_bytes": cas_total_bytes,
            "db_bytes": db_bytes,
            "active_branch": active_branch,
            "branch_count": len(branches),
            "node_count": node_count,
        }
        if branch is not None:
            b_cnt_row = self.conn.execute(
                "SELECT COUNT(*) FROM nodes WHERE branch_name = ?;",
                (branch,),
            ).fetchone()
            result["branch_node_count"] = int(b_cnt_row[0]) if b_cnt_row else 0
        return result

    def delete_branch(self, branch_name: str) -> int:
        """Delete all `nodes` on *branch_name*, preserving `token_ledger` telemetry."""
        if not isinstance(branch_name, str) or not branch_name.strip():
            raise ValueError("branch_name must not be empty")
        target = branch_name.strip()
        if target == "main":
            raise ValueError("Cannot delete protected branch 'main'")

        with sqlite_tx(self.conn, immediate=True):
            active = self.get_active_branch()
            if target == active:
                raise ValueError(f"Cannot delete currently active branch '{target}'")

            rows = self.conn.execute(
                "SELECT node_id, parent_id FROM nodes WHERE branch_name = ? ORDER BY node_id DESC;",
                (target,),
            ).fetchall()
            if not rows:
                raise ValueError(f"Branch not found: '{target}'")

            deleted_ids = {int(row[0]) for row in rows}
            parent_map = {
                int(row[0]): (int(row[1]) if row[1] is not None else None)
                for row in rows
            }

            head_id = self.get_head_id()
            if head_id is not None and head_id in deleted_ids:
                raise ValueError(
                    f"Cannot delete branch '{target}' because HEAD (#{head_id}) belongs to it"
                )

            placeholders = ",".join("?" for _ in deleted_ids)
            ext_children = self.conn.execute(
                f"""
                SELECT node_id, parent_id
                FROM nodes
                WHERE (branch_name IS NULL OR branch_name != ?)
                  AND parent_id IN ({placeholders});
                """,
                (target, *sorted(deleted_ids)),
            ).fetchall()

            # Re-parent any child nodes on surviving branches to the nearest surviving ancestor.
            for ext_id, ext_pid in ext_children:
                anc: int | None = int(ext_pid)
                visited: set[int] = set()
                while anc is not None and anc in deleted_ids and anc not in visited:
                    visited.add(anc)
                    anc = parent_map.get(anc)
                self.conn.execute(
                    "UPDATE nodes SET parent_id = ? WHERE node_id = ?;",
                    (anc, int(ext_id)),
                )

            tc_before = self.conn.total_changes
            # Delete leaf-first within the branch to satisfy parent_id foreign keys.
            remaining = set(deleted_ids)
            while remaining:
                referenced_parents = {
                    parent_map[nid]
                    for nid in remaining
                    if parent_map.get(nid) in remaining
                }
                leaves = sorted(remaining - referenced_parents, reverse=True)
                if not leaves:
                    leaves = [max(remaining)]
                self.conn.executemany(
                    "DELETE FROM nodes WHERE node_id = ?;",
                    [(nid,) for nid in leaves],
                )
                remaining.difference_update(leaves)
            self.merkle._note_external_db_writes(self.conn.total_changes - tc_before)

        return len(deleted_ids)

    def gc(self) -> dict[str, int]:
        """Delete unreachable rows from `trees` and unreachable blob files from CAS."""
        with sqlite_tx(self.conn, immediate=True):
            node_rows = self.conn.execute(
                "SELECT pre_tree_hash, post_tree_hash, output_json FROM nodes;"
            ).fetchall()
            referenced_trees: set[str] = set()
            referenced_blobs: set[str] = set()
            for pre_hash, post_hash, output_json in node_rows:
                if pre_hash:
                    referenced_trees.add(str(pre_hash))
                if post_hash:
                    referenced_trees.add(str(post_hash))
                if output_json:
                    try:
                        output_obj = json.loads(output_json)
                    except json.JSONDecodeError:
                        output_obj = None
                    if isinstance(output_obj, dict):
                        for key in ("blob_hash", "delta_blob_hash"):
                            candidate = output_obj.get(key)
                            if isinstance(candidate, str):
                                try:
                                    referenced_blobs.add(validate_sha256(candidate))
                                except ValueError:
                                    pass

            tree_rows = self.conn.execute(
                "SELECT tree_hash, entries_json FROM trees;"
            ).fetchall()
            parsed_trees: dict[str, Any] = {
                str(tree_hash): json.loads(entries_json)
                for tree_hash, entries_json in tree_rows
            }

            def _resolve_tree_dict(target_hash: str) -> dict[str, str]:
                chain: list[dict[str, Any]] = []
                cur = target_hash
                seen: set[str] = set()
                base_entries: dict[str, str] = {}
                while cur in parsed_trees and cur not in seen:
                    seen.add(cur)
                    raw = parsed_trees[cur]
                    if isinstance(raw, list):
                        base_entries = {str(p): str(s) for p, s in raw}
                        break
                    if isinstance(raw, dict) and "base" in raw:
                        chain.append(raw)
                        cur = str(raw["base"])
                        continue
                    break
                for delta in reversed(chain):
                    for del_p in delta.get("deletes", ()):
                        base_entries.pop(str(del_p), None)
                    for up_p, up_s in delta.get("upserts", ()):
                        base_entries[str(up_p)] = str(up_s)
                return base_entries

            def _needs_materialization(target_hash: str) -> bool:
                cur = target_hash
                seen: set[str] = set()
                while cur in parsed_trees and cur not in seen:
                    seen.add(cur)
                    raw = parsed_trees[cur]
                    if isinstance(raw, list):
                        return False
                    if isinstance(raw, dict) and "base" in raw:
                        base_h = str(raw["base"])
                        if base_h not in referenced_trees:
                            return True
                        cur = base_h
                        continue
                    return False
                return False

            materialized_updates: list[tuple[str, str]] = []
            unreachable_trees: list[tuple[str,]] = []
            for t_hash in parsed_trees:
                if t_hash in referenced_trees:
                    resolved = _resolve_tree_dict(t_hash)
                    for blob_sha in resolved.values():
                        referenced_blobs.add(blob_sha)
                    if _needs_materialization(t_hash):
                        full_json = json.dumps(
                            sorted(resolved.items()), separators=(",", ":")
                        )
                        materialized_updates.append((full_json, t_hash))
                else:
                    unreachable_trees.append((t_hash,))

            all_blobs = set(self.merkle.cas.list_objects())
            unreachable_blobs = sorted(all_blobs - referenced_blobs)
            reclaimed_bytes = sum(
                self.merkle.cas.object_disk_size(sha) for sha in unreachable_blobs
            )

            if materialized_updates:
                self.conn.executemany(
                    "UPDATE trees SET entries_json = ? WHERE tree_hash = ?;",
                    materialized_updates,
                )
            if unreachable_trees:
                self.conn.executemany(
                    "DELETE FROM trees WHERE tree_hash = ?;",
                    unreachable_trees,
                )
            if unreachable_blobs:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE blob_hash = ?;",
                    [(sha,) for sha in unreachable_blobs],
                )

            for sha in unreachable_blobs:
                self.merkle.cas.delete(sha)

        self.merkle.invalidate_stat_cache()

        return {
            "live_nodes": len(node_rows),
            "live_trees": len(referenced_trees),
            "live_blobs": len(referenced_blobs),
            "removed_trees": len(unreachable_trees),
            "removed_blobs": len(unreachable_blobs),
            "reclaimed_bytes": reclaimed_bytes,
        }
