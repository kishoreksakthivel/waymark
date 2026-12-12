"""SQLite WAL execution DAG, branching, checkout, O(log N) replay lookup, and GC."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from waymark.cas import WaymarkStorageError
from waymark.merkle import WorkspaceMerkle

VALID_EFFECT_KINDS = frozenset({"read", "direct_write", "shell_delta", "checkpoint", "init"})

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
    """Convert a SQLite row tuple into a structured node dictionary."""
    raw = dict(zip(_NODE_COLUMNS, row))
    raw["is_deterministic"] = bool(raw["is_deterministic"])
    raw["replayed"] = bool(raw["replayed"])
    raw["args"] = json.loads(raw["args_json"]) if raw["args_json"] else {}
    raw["output"] = json.loads(raw["output_json"]) if raw["output_json"] else {}
    return raw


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
        with self.conn:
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

        with self.conn:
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
        return new_node_id

    def checkout(self, node_id: int, branch_name: str | None = None) -> dict[str, Any]:
        """Move HEAD to *node_id* (optionally switching/creating *branch_name*) and restore tree."""
        node = self.get_node(node_id)
        if branch_name is not None:
            clean_branch = branch_name.strip()
            if not clean_branch:
                raise ValueError("branch_name must not be empty")
            target_branch = clean_branch
        else:
            target_branch = node["branch_name"] or self.get_active_branch()

        restore_summary = self.merkle.restore_tree(node["post_tree_hash"])

        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('head_node_id', ?);",
                (str(node["node_id"]),),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('active_branch', ?);",
                (target_branch,),
            )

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

    def gc(self) -> dict[str, int]:
        """Delete unreachable rows from `trees` and unreachable blob files from CAS."""
        node_rows = self.conn.execute(
            "SELECT pre_tree_hash, post_tree_hash FROM nodes;"
        ).fetchall()
        referenced_trees: set[str] = set()
        for pre_hash, post_hash in node_rows:
            if pre_hash:
                referenced_trees.add(str(pre_hash))
            if post_hash:
                referenced_trees.add(str(post_hash))

        tree_rows = self.conn.execute(
            "SELECT tree_hash, entries_json FROM trees;"
        ).fetchall()

        unreachable_trees: list[tuple[str,]] = []
        referenced_blobs: set[str] = set()
        for tree_hash, entries_json in tree_rows:
            t_hash = str(tree_hash)
            if t_hash in referenced_trees:
                for _, blob_sha in json.loads(entries_json):
                    referenced_blobs.add(str(blob_sha))
            else:
                unreachable_trees.append((t_hash,))

        all_blobs = set(self.merkle.cas.list_objects())
        unreachable_blobs = sorted(all_blobs - referenced_blobs)
        reclaimed_bytes = sum(
            self.merkle.cas.object_disk_size(sha) for sha in unreachable_blobs
        )

        with self.conn:
            if unreachable_trees:
                self.conn.executemany(
                    "DELETE FROM trees WHERE tree_hash = ?;",
                    unreachable_trees,
                )
            if unreachable_blobs:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE blob_sha256 = ?;",
                    [(sha,) for sha in unreachable_blobs],
                )

        for sha in unreachable_blobs:
            self.merkle.cas.delete(sha)

        return {
            "live_nodes": len(node_rows),
            "live_trees": len(referenced_trees),
            "live_blobs": len(referenced_blobs),
            "removed_trees": len(unreachable_trees),
            "removed_blobs": len(unreachable_blobs),
            "reclaimed_bytes": reclaimed_bytes,
        }
