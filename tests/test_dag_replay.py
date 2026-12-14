"""Phase 2 tests for SQLite ExecutionDAG (`dag.py`), branching, GC, and 0ms replay."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from waymark.dag import NodeNotFoundError
from waymark.engine import WaymarkEngine


class TestExecutionDAGAndReplay(unittest.TestCase):
    """Tests for branching DAG history, checkout restoration, 0ms replay, and GC."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.engine = WaymarkEngine(self.workspace)
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def test_sqlite_wal_foreign_keys_and_replay_index(self) -> None:
        conn = self.engine.dag.conn
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        indexes = [
            row[1]
            for row in conn.execute("PRAGMA index_list('nodes');").fetchall()
        ]
        self.assertEqual(str(mode).lower(), "wal")
        self.assertEqual(int(fk), 1)
        self.assertIn("idx_replay_lookup", indexes)

    def test_branching_checkout_and_lineage(self) -> None:
        init_res = self.engine.init()
        self.assertTrue(init_res["initialized"])
        n1 = init_res["node_id"]
        self.assertEqual(n1, 1)

        w1 = self.engine.fs_write("app.py", "version = 1\n")
        n2 = w1["node_id"]
        p1 = self.engine.fs_patch("app.py", "version = 1", "version = 2")
        n3 = p1["node_id"]
        w2 = self.engine.fs_write("extra.txt", "temporary\n")
        n4 = w2["node_id"]

        self.assertEqual(self.engine.dag.get_head_id(), n4)
        self.assertEqual(self.engine.dag.get_active_branch(), "main")
        self.assertEqual(
            [n["node_id"] for n in self.engine.dag.get_lineage()],
            [n1, n2, n3, n4],
        )

        # Rewind & fork from node 2 onto a new branch
        checkout_res = self.engine.dag.checkout(n2, branch_name="fork-2")
        self.assertEqual(checkout_res["node_id"], n2)
        self.assertEqual(checkout_res["branch_name"], "fork-2")
        self.assertEqual(self.engine.dag.get_head_id(), n2)
        self.assertEqual(self.engine.dag.get_active_branch(), "fork-2")
        self.assertEqual(
            (self.workspace / "app.py").read_text(encoding="utf-8"),
            "version = 1\n",
        )
        self.assertFalse((self.workspace / "extra.txt").exists())

        # Continue executing on fork-2
        p_fork = self.engine.fs_patch("app.py", "version = 1", "version = 99")
        n5 = p_fork["node_id"]
        node5 = self.engine.dag.get_node(n5)
        self.assertEqual(node5["parent_id"], n2)
        self.assertEqual(node5["branch_name"], "fork-2")
        self.assertEqual(
            [n["node_id"] for n in self.engine.dag.get_lineage(n5)],
            [n1, n2, n5],
        )
        self.assertEqual(
            [n["node_id"] for n in self.engine.dag.get_lineage(n4)],
            [n1, n2, n3, n4],
        )

        branches = self.engine.dag.get_branches()
        self.assertEqual(branches["main"], n4)
        self.assertEqual(branches["fork-2"], n5)
        self.assertEqual(len(self.engine.dag.get_all_nodes()), 5)

        with self.assertRaises(NodeNotFoundError):
            self.engine.dag.checkout(9999)

    def test_deterministic_0ms_replay_hits_and_state_change_misses(self) -> None:
        init_res = self.engine.init()
        n1 = init_res["node_id"]

        r_write = self.engine.fs_write("main.py", "msg = 'alpha'\nprint(msg)\n")
        r_patch = self.engine.fs_patch("main.py", "alpha", "beta")
        r_read = self.engine.fs_read("main.py", start_line=1, end_line=1)

        cmd = f'"{sys.executable}" -c "open(\'artifact.txt\', \'w\', encoding=\'utf-8\').write(\'built\'); print(\'build-ok\')"'
        r_exec_det = self.engine.shell_exec(cmd, deterministic=True)
        self.assertFalse(r_write["replayed"])
        self.assertFalse(r_exec_det["replayed"])
        self.assertEqual(r_exec_det["stdout"].strip(), "build-ok")
        self.assertTrue((self.workspace / "artifact.txt").is_file())

        # Rewind to init root (node 1) on a new branch and replay same sequence
        self.engine.dag.checkout(n1, branch_name="replay-test")
        self.assertFalse((self.workspace / "main.py").exists())
        self.assertFalse((self.workspace / "artifact.txt").exists())

        # Ensure subprocess.run is NEVER invoked during deterministic replay hits!
        with mock.patch(
            "waymark.engine.subprocess.run",
            side_effect=AssertionError("subprocess.run must be skipped on replay hit"),
        ):
            hit_write = self.engine.fs_write("main.py", "msg = 'alpha'\nprint(msg)\n")
            hit_patch = self.engine.fs_patch("main.py", "alpha", "beta")
            hit_read = self.engine.fs_read("main.py", start_line=1, end_line=1)
            hit_exec = self.engine.shell_exec(cmd, deterministic=True)

        for hit, orig in (
            (hit_write, r_write),
            (hit_patch, r_patch),
            (hit_read, r_read),
            (hit_exec, r_exec_det),
        ):
            self.assertTrue(hit["replayed"])
            self.assertEqual(hit["duration_ms"], 0)
            self.assertEqual(hit["replayed_from_node_id"], orig["node_id"])
            self.assertEqual(hit["post_tree_hash"], orig["post_tree_hash"])

        self.assertEqual(hit_read["content"], "msg = 'beta'\n")
        self.assertEqual(hit_exec["stdout"].strip(), "build-ok")
        self.assertEqual(
            (self.workspace / "main.py").read_text(encoding="utf-8"),
            "msg = 'beta'\nprint(msg)\n",
        )
        self.assertEqual(
            (self.workspace / "artifact.txt").read_text(encoding="utf-8"),
            "built",
        )

        # Non-deterministic shell_exec must NEVER hit replay cache
        nondet_cmd = f'"{sys.executable}" -c "print(\'nondet\')"'
        nd1 = self.engine.shell_exec(nondet_cmd, deterministic=False)
        self.engine.dag.checkout(hit_exec["node_id"], branch_name="nondet-retry")
        nd2 = self.engine.shell_exec(nondet_cmd, deterministic=False)
        self.assertFalse(nd1["replayed"])
        self.assertFalse(nd2["replayed"])

        # Modified pre_tree_hash must cause a cache MISS even for deterministic commands
        self.engine.dag.checkout(hit_read["node_id"], branch_name="diverged")
        self.engine.fs_write("other.txt", "changed workspace state\n")
        with mock.patch(
            "waymark.engine.subprocess.run",
            wraps=subprocess.run,
        ) as spy_run:
            miss_exec = self.engine.shell_exec(cmd, deterministic=True)
            self.assertEqual(spy_run.call_count, 1)
        self.assertFalse(miss_exec["replayed"])

    def test_failed_deterministic_node_and_replay_disabled(self) -> None:
        self.engine.init()
        miss_read_1 = self.engine.fs_read("does_not_exist.txt")
        self.assertEqual(miss_read_1["exit_code"], 1)
        self.assertFalse(miss_read_1["replayed"])

        # Non-zero exit_code nodes must not satisfy find_replay_hit
        miss_read_2 = self.engine.fs_read("does_not_exist.txt")
        self.assertEqual(miss_read_2["exit_code"], 1)
        self.assertFalse(miss_read_2["replayed"])

        # replay_enabled=False must execute fresh even on matching pre_tree_hash
        self.engine.fs_write("a.txt", "hello\n")
        no_replay_engine = WaymarkEngine(
            self.workspace,
            merkle=self.engine.merkle,
            dag=self.engine.dag,
            policy=self.engine.policy,
            replay_enabled=False,
        )
        res = no_replay_engine.fs_read("a.txt")
        self.assertFalse(res["replayed"])

    def test_gc_reclaims_unreachable_trees_and_blobs_only(self) -> None:
        self.engine.init()
        n_live = self.engine.fs_write("live.txt", "keep me forever\n")["node_id"]
        live_tree = self.engine.dag.get_node(n_live)["post_tree_hash"]

        # Create an orphan snapshot directly via merkle without recording a DAG node
        orphan_path = self.workspace / "orphan.bin"
        orphan_path.write_bytes(b"orphan data " * 50)
        orphan_tree = self.engine.merkle.snapshot()
        orphan_entries = self.engine.merkle.get_tree_entries(orphan_tree)
        orphan_blob = orphan_entries["orphan.bin"]
        self.assertTrue(self.engine.merkle.cas.exists(orphan_blob))

        # Restore back to live node so orphan.bin is gone from disk
        self.engine.dag.checkout(n_live)
        self.assertFalse(orphan_path.exists())

        gc_stats = self.engine.dag.gc()
        self.assertEqual(gc_stats["removed_trees"], 1)
        self.assertEqual(gc_stats["removed_blobs"], 1)
        self.assertGreater(gc_stats["reclaimed_bytes"], 0)
        self.assertFalse(self.engine.merkle.cas.exists(orphan_blob))

        # Live node and its tree/blobs remain intact
        live_entries = self.engine.merkle.get_tree_entries(live_tree)
        self.assertTrue(self.engine.merkle.cas.exists(live_entries["live.txt"]))
        self.engine.dag.checkout(n_live)
        self.assertEqual(
            (self.workspace / "live.txt").read_text(encoding="utf-8"),
            "keep me forever\n",
        )

    def test_gc_materializes_live_delta_tree_before_deleting_unreachable_base(self) -> None:
        import json, hashlib, time

        self.engine.init()
        base_entries = {f"m_{i:04d}.txt": "b" * 64 for i in range(2100)}
        f = self.workspace / "keep.txt"
        f.write_text("v1\n", encoding="utf-8")
        base_entries["keep.txt"] = self.engine.merkle.cas.put_bytes(b"v1\n")
        base_json = json.dumps(sorted(base_entries.items()), separators=(",", ":"))
        base_hash = hashlib.sha256(base_json.encode("utf-8")).hexdigest()
        with self.engine.dag.conn:
            self.engine.dag.conn.execute(
                "INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at) VALUES (?, ?, ?);",
                (base_hash, base_json, time.time()),
            )

        # Chain n_temp (base_hash) -> n_mid (delta_1) -> n_leaf (delta_2), then delete n_temp & n_mid.
        n_temp = self.engine.dag.record_node(
            tool_name="checkpoint",
            args_json="{}",
            args_hash="0" * 64,
            pre_tree_hash=base_hash,
            post_tree_hash=base_hash,
            output_json="{}",
            exit_code=0,
            effect_kind="checkpoint",
            is_deterministic=False,
            duration_ms=0,
            branch_name="temp-branch",
        )
        self.engine.merkle.invalidate_tree_cache()
        f.write_bytes(b"v2\n")
        delta_1 = self.engine.merkle.snapshot_paths(["keep.txt"], base_tree_hash=base_hash)
        n_mid = self.engine.dag.record_node(
            tool_name="fs_write",
            args_json="{}",
            args_hash="1" * 64,
            pre_tree_hash=base_hash,
            post_tree_hash=delta_1,
            output_json="{}",
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            duration_ms=0,
            parent_id=n_temp,
            branch_name="temp-branch",
        )
        f.write_bytes(b"v3\n")
        delta_hash = self.engine.merkle.snapshot_paths(["keep.txt"], base_tree_hash=delta_1)
        self.engine.dag.record_node(
            tool_name="fs_write",
            args_json="{}",
            args_hash="2" * 64,
            pre_tree_hash=delta_1,
            post_tree_hash=delta_hash,
            output_json="{}",
            exit_code=0,
            effect_kind="direct_write",
            is_deterministic=True,
            duration_ms=0,
            parent_id=1,
            branch_name="survivor",
        )
        with self.engine.dag.conn:
            self.engine.dag.conn.execute("DELETE FROM nodes WHERE node_id IN (?, ?);", (n_temp, n_mid))

        gc_stats = self.engine.dag.gc()
        self.assertGreaterEqual(gc_stats["removed_trees"], 1)
        self.engine.merkle.invalidate_tree_cache()
        self.assertEqual(len(self.engine.merkle.get_tree_entries(delta_hash)), 2101)
        self.assertEqual(
            self.engine.merkle.get_tree_entries(delta_hash)["keep.txt"],
            hashlib.sha256(b"v3\n").hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
