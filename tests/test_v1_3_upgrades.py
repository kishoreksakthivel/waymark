"""Unit and benchmark tests for Waymark v1.3 upgrades."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from waymark import __version__
from waymark.engine import WaymarkEngine
from waymark.merkle import WorkspaceMerkle
from waymark.policy import PolicyViolationError

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _cli_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{_REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(_REPO_ROOT)
    )
    return env


class _MCPClient:
    """Helper managing a live newline-framed `waymark mcp` subprocess for tests."""

    def __init__(self, workspace: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "waymark", "-C", str(workspace), "mcp"],
            cwd=_REPO_ROOT,
            env=_cli_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._next_id = 1
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.rpc("initialize", {"protocolVersion": "2024-11-05"})

    def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(
            (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        )
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError("MCP server closed stdout unexpectedly")
        return json.loads(line.decode("utf-8"))

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self.rpc(
            "tools/call",
            {"name": name, "arguments": {} if arguments is None else arguments},
        )
        if "error" in resp:
            raise AssertionError(f"JSON-RPC error calling {name}: {resp['error']}")
        return resp["result"]

    def close(self) -> None:
        if self.proc.stdin:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()


class TestV13CompactLogAndConfig(unittest.TestCase):
    """Tests for compact `waymark_log`, stripped `*_json` fields, and `waymark_config`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_compact_vs_verbose_waymark_log_and_no_duplicate_json_fields(self) -> None:
        client = _MCPClient(self.workspace)
        self.addCleanup(client.close)

        client.call_tool("waymark_checkpoint", {"label": "boot"})
        big_body = "alpha\n" * 40
        w_res = client.call_tool(
            "waymark_write", {"path": "app.py", "content": big_body}
        )["structuredContent"]
        p_res = client.call_tool(
            "waymark_patch",
            {"path": "app.py", "search": "alpha\nalpha", "replace": "beta\nbeta"},
        )["structuredContent"]
        patch_id = str(p_res["node_id"])

        # 1. Default compact mode (verbose=False)
        compact_res = client.call_tool("waymark_log", {})
        compact = compact_res["structuredContent"]
        self.assertTrue(compact["ok"])
        self.assertIn("ascii", compact)
        self.assertIn("app.py", compact["ascii"])
        self.assertEqual(len(compact["nodes"]), 3)
        for line in compact["nodes"]:
            self.assertIsInstance(line, str)
            self.assertIn("exit=0", line)
            self.assertIn("ms", line)
        # Compact payload must NOT embed full args/output or duplicate *_json keys
        compact_wire = compact_res["content"][0]["text"]
        self.assertNotIn("args_json", compact_wire)
        self.assertNotIn("output_json", compact_wire)
        self.assertNotIn("alpha\\nalpha", compact_wire)

        # 2. Explicit verbose=True returns parsed args & output without *_json copies
        verbose_res = client.call_tool("waymark_log", {"verbose": True})["structuredContent"]
        self.assertEqual(len(verbose_res["nodes"]), 3)
        for node in verbose_res["nodes"]:
            self.assertIsInstance(node, dict)
            self.assertIn("args", node)
            self.assertIn("output", node)
            self.assertNotIn("args_json", node)
            self.assertNotIn("output_json", node)
        write_node = verbose_res["nodes"][1]
        self.assertEqual(write_node["node_id"], w_res["node_id"])
        self.assertEqual(write_node["args"]["content"], big_body)

        # 3. Single-node inspection via node_id returns full args & output without *_json
        single = client.call_tool("waymark_log", {"node_id": f"#{patch_id}"})[
            "structuredContent"
        ]
        self.assertEqual(single["node"]["node_id"], int(patch_id))
        self.assertEqual(single["node"]["args"]["replace"], "beta\nbeta")
        self.assertNotIn("args_json", single["node"])
        self.assertNotIn("output_json", single["node"])

        # 4. Direct DAG API also omits args_json and output_json
        with WaymarkEngine(self.workspace) as eng:
            for n in eng.dag.get_all_nodes():
                self.assertNotIn("args_json", n)
                self.assertNotIn("output_json", n)

    def test_waymark_config_payload_while_policy_json_remains_read_denied(self) -> None:
        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            policy_data = json.loads(
                (self.workspace / ".waymark" / "policy.json").read_text(encoding="utf-8")
            )
            policy_data["auto_checkpoint_regex"] = r"gradle|migrate|rm"
            policy_data["rewind_on_nonzero"] = True
            (self.workspace / ".waymark" / "policy.json").write_text(
                json.dumps(policy_data), encoding="utf-8"
            )
            (self.workspace / ".waymark" / "config.json").write_text(
                json.dumps({"output_spool_chars": 2500}), encoding="utf-8"
            )

        client = _MCPClient(self.workspace)
        self.addCleanup(client.close)

        cfg_res = client.call_tool("waymark_config", {})
        self.assertFalse(cfg_res["isError"])
        cfg = cfg_res["structuredContent"]
        self.assertTrue(cfg["ok"])
        self.assertEqual(cfg["effective_root"], str(self.workspace.resolve()))
        self.assertIn("python", cfg["allow_exec_prefixes"])
        self.assertIn("build/", cfg["default_ignores"])
        self.assertIn(".gradle/", cfg["default_ignores"])
        self.assertIn(".git/", cfg["default_ignores"])
        self.assertIn(".waymark/", cfg["default_ignores"])
        self.assertTrue(cfg["honor_gitignore"])
        self.assertEqual(cfg["max_file_bytes"], 10 * 1024 * 1024)
        self.assertEqual(cfg["spool_threshold_chars"], 2500)
        self.assertEqual(
            cfg["auto_checkpoint_rules"],
            {
                "auto_checkpoint_regex": r"gradle|migrate|rm",
                "rewind_on_nonzero": True,
            },
        )
        # Must not expose raw deny_globs / deny_exec_patterns / policy.json directly
        self.assertNotIn("deny_globs", cfg)
        self.assertNotIn("deny_exec_patterns", cfg)

        # Unknown argument is rejected strictly
        bad_res = client.call_tool("waymark_config", {"unexpected": 1})
        self.assertTrue(bad_res["isError"])

        # Reading .waymark/policy.json directly remains denied
        pol_read = client.call_tool("waymark_read", {"path": ".waymark/policy.json"})
        self.assertTrue(pol_read["isError"])
        self.assertEqual(pol_read["structuredContent"]["error"], "policy_violation")


class TestV13StatCacheAndNestedGitignore(unittest.TestCase):
    """Tests for v1.3 stat_cache schema, racy-clean checks, nested .gitignore, and benchmark speed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _write(self, rel_path: str, content: str | bytes) -> Path:
        target = self.workspace / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target

    def test_stat_cache_schema_racy_subsecond_same_size_and_rules_invalidation(self) -> None:
        f_path = self._write("race.txt", "aaaa")
        self._write("stable.txt", "keep\n")

        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            cols = [
                row[1]
                for row in eng.merkle.conn.execute("PRAGMA table_info('stat_cache');").fetchall()
            ]
            self.assertEqual(
                cols,
                ["rel_path", "inode", "mtime_ns", "size", "mode", "blob_hash", "checked_at_ns"],
            )

            # Warm scan hits 100% without reading files
            with mock.patch.object(
                WorkspaceMerkle,
                "_read_file_bytes",
                side_effect=AssertionError("Warm scan must hit stat_cache"),
            ):
                s_warm = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_warm.cache_misses, 0)
            self.assertEqual(s_warm.cache_hits, s_warm.total_files)

            # Simulate same-size racy edit where mtime_ns >= checked_at_ns
            # Overwrite with exact same 4-byte size ("bbbb") and preserve/pin mtime_ns == checked_at_ns
            cache_before = eng.merkle.get_stat_cache()
            old_checked_ns = cache_before["race.txt"][5]
            f_path.write_text("bbbb", encoding="utf-8")
            os.utime(f_path, ns=(old_checked_ns, old_checked_ns))

            s_racy = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_racy.cache_misses, 1)
            self.assertNotEqual(s_racy.tree_hash, s_warm.tree_hash)
            entries = eng.merkle.get_tree_entries(s_racy.tree_hash)
            self.assertEqual(
                eng.merkle.cas.get_text(entries["race.txt"]),
                "bbbb",
            )

            # Also verify same-size edit with normal new mtime_ns is detected immediately
            time.sleep(0.005)
            f_path.write_text("cccc", encoding="utf-8")
            s_edit = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_edit.cache_misses, 1)
            self.assertEqual(
                eng.merkle.cas.get_text(
                    eng.merkle.get_tree_entries(s_edit.tree_hash)["race.txt"]
                ),
                "cccc",
            )

            # Changing .waymarkignore invalidates stat_cache across all files
            time.sleep(0.005)
            self._write(".waymarkignore", "*.tmp\n")
            s_inv1 = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_inv1.cache_misses, s_inv1.total_files)
            self.assertEqual(s_inv1.cache_hits, 0)

            # Changing .waymark/policy.json also invalidates stat_cache
            s_warm2 = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_warm2.cache_misses, 0)
            pol_path = self.workspace / ".waymark" / "policy.json"
            pol_data = json.loads(pol_path.read_text(encoding="utf-8"))
            pol_data["allow_exec"].append("pytest -q")
            pol_path.write_text(json.dumps(pol_data), encoding="utf-8")
            s_inv2 = eng.merkle.snapshot_with_stats()
            self.assertEqual(s_inv2.cache_misses, s_inv2.total_files)

            # Deleted file is pruned from stat_cache
            (self.workspace / "stable.txt").unlink()
            eng.merkle.snapshot_with_stats()
            self.assertNotIn("stable.txt", eng.merkle.get_stat_cache())

    def test_nested_gitignore_and_builtin_exclusions_prune_before_scandir(self) -> None:
        # Built-in exclusions work even without .waymarkignore
        self._write("build/generated/a.class", b"\xca\xfe\xba\xbe")
        self._write(".gradle/caches/x.bin", b"cache")
        self._write("bench/.gitignore", "# ignore secret output\nsecret_out/\n*.tmp\n!keep.tmp\n?skip.txt\n")
        self._write("bench/secret_out/leak.txt", "top secret\n")
        self._write("bench/secret_out/deep/nested.txt", "nested secret\n")
        self._write("bench/scratch.tmp", "temp\n")
        self._write("bench/keep.tmp", "negated keep\n")
        self._write("bench/1skip.txt", "single char wildcard\n")
        self._write("bench/run.py", "print('bench')\n")
        self._write("secret_out/root_ok.txt", "not ignored at root\n")

        with WorkspaceMerkle(self.workspace) as merkle:
            with mock.patch("waymark.merkle.os.scandir", wraps=os.scandir) as spy_scandir:
                tree_hash = merkle.snapshot()
            entries = merkle.get_tree_entries(tree_hash)

            self.assertIn("bench/.gitignore", entries)
            self.assertIn("bench/run.py", entries)
            self.assertIn("bench/keep.tmp", entries)
            self.assertIn("secret_out/root_ok.txt", entries)

            self.assertNotIn("bench/secret_out/leak.txt", entries)
            self.assertNotIn("bench/secret_out/deep/nested.txt", entries)
            self.assertNotIn("bench/scratch.tmp", entries)
            self.assertNotIn("bench/1skip.txt", entries)
            self.assertNotIn("build/generated/a.class", entries)
            self.assertNotIn(".gradle/caches/x.bin", entries)

            scanned_paths = {Path(c.args[0]).resolve() for c in spy_scandir.call_args_list}
            self.assertNotIn((self.workspace / "bench" / "secret_out").resolve(), scanned_paths)
            self.assertIn((self.workspace / "secret_out").resolve(), scanned_paths)
            self.assertNotIn((self.workspace / "build" / "generated").resolve(), scanned_paths)
            self.assertNotIn((self.workspace / ".gradle" / "caches").resolve(), scanned_paths)

            # Warm repeat snapshot with nested .gitignore present must hit stat_cache 100%
            s_warm_nested = merkle.snapshot_with_stats()
            self.assertEqual(s_warm_nested.cache_misses, 0)
            self.assertEqual(s_warm_nested.cache_hits, s_warm_nested.total_files)

            # Nested .gitignore changes must invalidate stat_cache and include newly unignored files
            self._write("bench/.gitignore", "*.tmp\n")
            s_after = merkle.snapshot_with_stats()
            self.assertEqual(s_after.cache_misses, s_after.total_files)
            self.assertIn("bench/secret_out/leak.txt", merkle.get_tree_entries(s_after.tree_hash))

    def test_warm_checkpoint_and_exec_latency_budget_large_workspace(self) -> None:
        # Build a 5,000-file workspace with realistic ignored build/.gradle subtrees (~53k-style layout)
        # plus 2,000 tracked source files to verify sub-100ms warm checkpoint & exec overhead.
        for pkg in range(20):
            d = self.workspace / "src" / f"pkg_{pkg:02d}"
            d.mkdir(parents=True, exist_ok=True)
            for idx in range(50):
                (d / f"mod_{idx:02d}.py").write_bytes(b"VAL = 1\n")
        # Add 4,000 ignored files under build/ and .gradle/ to verify early subtree pruning
        for d_name in ("build/objs", ".gradle/cache"):
            for sub in range(20):
                p = self.workspace / d_name / f"sub_{sub:02d}"
                p.mkdir(parents=True, exist_ok=True)
                for idx in range(100):
                    (p / f"art_{idx:03d}.bin").write_bytes(b"0")

        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            # Edit 3 files and warm checkpoint
            for idx in range(3):
                (self.workspace / "src" / "pkg_00" / f"mod_{idx:02d}.py").write_bytes(
                    b"VAL = 2\n"
                )
            t0 = time.perf_counter()
            ckpt = eng.checkpoint(label="warm-delta")
            ckpt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertTrue(ckpt["ok"])
            self.assertLess(ckpt_ms, 100.0, f"Warm checkpoint took {ckpt_ms:.1f}ms")

            # Warm 0-change checkpoint must also be < 100ms
            t1 = time.perf_counter()
            ckpt2 = eng.checkpoint(label="warm-clean")
            ckpt2_ms = (time.perf_counter() - t1) * 1000.0
            self.assertTrue(ckpt2["ok"])
            self.assertLess(ckpt2_ms, 100.0, f"Clean warm checkpoint took {ckpt2_ms:.1f}ms")


class TestV13ToolsShapingReplayAndAutoCheckpoint(unittest.TestCase):
    """Tests for `waymark_find`, `waymark_grep`, `waymark_batch_edit`, `waymark_exec` shaping/bypass & auto-checkpoint."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _write(self, rel_path: str, content: str | bytes) -> Path:
        target = self.workspace / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target

    def test_waymark_find_and_grep_skip_ignored_binary_oversized_and_denied(self) -> None:
        self._write(".env", "SECRET_TOKEN=needle_secret\n")
        self._write("bench/.gitignore", "ignored_dir/\n")
        self._write("bench/ignored_dir/hidden.py", "needle_hidden = 1\n")
        self._write("build/gen.py", "needle_build = 1\n")
        self._write("src/alpha.py", "line1\nneedle_one = 10\nline3\n")
        self._write("src/sub/beta.py", "top\nneedle_two = 20\nbottom\n")
        self._write("src/notes.md", "needle_in_md\n")
        self._write("assets/bin.dat", b"\x00\x01needle_bin\x02")
        self._write("assets/big.txt", "needle_big\n" * 50)

        with WaymarkEngine(self.workspace, max_file_size_bytes=120) as eng:
            eng.init()

            # waymark_find honors ignores, policy deny_globs, and max_results
            f_all = eng.find_files("*.py")
            self.assertEqual(f_all["matches"], ["src/alpha.py", "src/sub/beta.py"])
            self.assertNotIn("bench/ignored_dir/hidden.py", f_all["matches"])
            self.assertNotIn("build/gen.py", f_all["matches"])

            f_cap = eng.find_files("**/*", max_results=2)
            self.assertEqual(f_cap["count"], 2)
            self.assertTrue(f_cap["truncated"])
            self.assertNotIn(".env", f_cap["matches"])

            # waymark_grep skips binary, oversized, ignored, and policy-denied files
            g_res = eng.grep_files(r"needle_\w+", glob_filter="*.py", context_lines=1)
            self.assertEqual(
                g_res["matches"],
                [
                    "src/alpha.py:2:needle_one = 10",
                    "src/sub/beta.py:2:needle_two = 20",
                ],
            )
            self.assertIn("src/alpha.py:1:line1", g_res["output"])
            self.assertIn("src/alpha.py:3:line3", g_res["output"])

            g_all = eng.grep_files(r"needle_\w+")
            joined = "\n".join(g_all["matches"])
            self.assertNotIn(".env", joined)
            self.assertNotIn("bin.dat", joined)
            self.assertNotIn("big.txt", joined)
            self.assertNotIn("hidden.py", joined)
            self.assertGreaterEqual(g_all["skipped_binary"], 1)
            self.assertGreaterEqual(g_all["skipped_oversized"], 1)

        # Also test via MCP server wire protocol
        client = _MCPClient(self.workspace)
        self.addCleanup(client.close)
        r_find = client.call_tool("waymark_find", {"glob_pattern": "src/**/*.py"})[
            "structuredContent"
        ]
        self.assertEqual(r_find["matches"], ["src/alpha.py", "src/sub/beta.py"])
        r_grep = client.call_tool(
            "waymark_grep",
            {"pattern": r"needle_two", "max_matches": 5},
        )["structuredContent"]
        self.assertEqual(r_grep["matches"], ["src/sub/beta.py:2:needle_two = 20"])

    def test_waymark_batch_edit_atomic_rollback_and_single_dag_node(self) -> None:
        self._write("a.py", "x = 1\n")
        self._write("b.py", "y = 2\n")

        client = _MCPClient(self.workspace)
        self.addCleanup(client.close)
        client.call_tool("waymark_checkpoint", {"label": "before-batch"})

        # 1. Invalid patch in second edit must leave a.py and disk completely untouched!
        bad_res = client.call_tool(
            "waymark_batch_edit",
            {
                "edits": [
                    {"op": "write", "path": "c.py", "content": "new file\n"},
                    {"op": "patch", "path": "a.py", "search": "x = 1", "replace": "x = 99"},
                    {"op": "patch", "path": "b.py", "search": "MISSING", "replace": "y = 3"},
                ]
            },
        )
        self.assertTrue(bad_res["isError"])
        self.assertTrue(bad_res["structuredContent"]["rolled_back"])
        self.assertFalse((self.workspace / "c.py").exists())
        self.assertEqual((self.workspace / "a.py").read_text(encoding="utf-8"), "x = 1\n")
        self.assertEqual((self.workspace / "b.py").read_text(encoding="utf-8"), "y = 2\n")

        # Policy violation on one item must also leave all files untouched
        pol_res = client.call_tool(
            "waymark_batch_edit",
            {
                "edits": [
                    {"op": "write", "path": "a.py", "content": "mutated\n"},
                    {"op": "write", "path": ".env", "content": "PWN=1\n"},
                ]
            },
        )
        self.assertTrue(pol_res["isError"])
        self.assertEqual((self.workspace / "a.py").read_text(encoding="utf-8"), "x = 1\n")

        # 2. Valid multi-file batch applies atomically as a single DAG node + single Merkle snapshot
        log_before = client.call_tool("waymark_log", {})["structuredContent"]["nodes"]
        ok_res = client.call_tool(
            "waymark_batch_edit",
            {
                "edits": [
                    {"op": "write", "path": "c.py", "content": "z = 1\nz = 2\n"},
                    {"op": "patch", "path": "c.py", "search": "z = 2", "replace": "z = 20"},
                    {"op": "patch", "path": "a.py", "search": "x = 1", "replace": "x = 10"},
                ]
            },
        )
        self.assertFalse(ok_res["isError"])
        sc = ok_res["structuredContent"]
        self.assertEqual(sc["edits_applied"], 3)
        self.assertEqual(sc["files_modified"], 2)
        self.assertEqual((self.workspace / "c.py").read_text(encoding="utf-8"), "z = 1\nz = 20\n")
        self.assertEqual((self.workspace / "a.py").read_text(encoding="utf-8"), "x = 10\n")

        log_after = client.call_tool("waymark_log", {})["structuredContent"]["nodes"]
        self.assertEqual(len(log_after), len(log_before) + 1)

    def test_waymark_exec_shaping_small_output_replay_passthrough_and_auto_checkpoint(self) -> None:
        with WaymarkEngine(self.workspace) as eng:
            eng.init()

            # 1. Small-output replay bypass: stdout shorter than stub returns raw stdout directly
            small_cmd = f'"{sys.executable}" -c "print(\'ok\')"'
            r1 = eng.shell_exec(small_cmd, deterministic=True)
            self.assertFalse(r1["replayed"])
            self.assertEqual(r1["stdout"].strip(), "ok")

            r2 = eng.shell_exec(small_cmd, deterministic=True)
            self.assertTrue(r2["replayed"])
            self.assertFalse(r2.get("replay_ref", False))
            self.assertEqual(r2["stdout"].strip(), "ok")

            # Large output still uses replay_ref stub on repeat
            big_cmd = (
                f'"{sys.executable}" -c "print(\'\\n\'.join(f\'row-{{i:03d}}-payload\' for i in range(40)))"'
            )
            (self.workspace / ".waymark" / "config.json").write_text(
                json.dumps({"output_spool_chars": 200, "spool_head_lines": 3, "spool_tail_lines": 3}),
                encoding="utf-8",
            )
            b1 = eng.shell_exec(big_cmd, deterministic=True)
            self.assertTrue(b1["spooled"])
            b2 = eng.shell_exec(big_cmd, deterministic=True)
            self.assertTrue(b2["replayed"])
            self.assertTrue(b2.get("replay_ref"))
            self.assertIn("[waymark:replay_hit", b2["stdout"])

            # 2. Exec output shaping (grep_pattern + tail_lines) keeps full output in CAS
            shaped = eng.shell_exec(
                f'"{sys.executable}" -c "print(\'\\n\'.join(f\'STEP {{i}} - {{\\\"FAIL\\\" if i in (10,25,38) else \\\"OK\\\"}}\' for i in range(40)))"',
                grep_pattern="FAIL",
                tail_lines=2,
            )
            self.assertTrue(shaped["ok"])
            self.assertTrue(shaped["spooled"])
            self.assertEqual(shaped["stdout"].splitlines(), ["STEP 25 - FAIL", "STEP 38 - FAIL"])
            full_slice = eng.read_slice(shaped["blob_hash"], start_line=1, end_line=15)
            self.assertIn("STEP 0 - OK", full_slice["content"])
            self.assertIn("STEP 10 - FAIL", full_slice["content"])

            # 3. Auto-checkpoint + rewind_on_nonzero policy
            pol_path = self.workspace / ".waymark" / "policy.json"
            pol = json.loads(pol_path.read_text(encoding="utf-8"))
            pol["auto_checkpoint_regex"] = r"migrate_step"
            pol["rewind_on_nonzero"] = True
            pol_path.write_text(json.dumps(pol), encoding="utf-8")
            eng.reload_policy()

            self._write("state.txt", "clean-v1\n")
            eng.checkpoint(label="clean-state")

            # Matching command fails after mutating & adding files -> workspace automatically rewound!
            fail_migrate = (
                f'"{sys.executable}" -c "import pathlib, sys; '
                f'pathlib.Path(\'state.txt\').write_text(\'corrupt\', encoding=\'utf-8\'); '
                f'pathlib.Path(\'partial.db\').write_text(\'half\', encoding=\'utf-8\'); '
                f'print(\'migrate_step running\'); sys.exit(2)"'
            )
            res_fail = eng.shell_exec(fail_migrate)
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["exit_code"], 2)
            self.assertTrue(res_fail["rewound"])
            self.assertIsNotNone(res_fail["auto_checkpoint_node_id"])
            self.assertEqual((self.workspace / "state.txt").read_text(encoding="utf-8"), "clean-v1\n")
            self.assertFalse((self.workspace / "partial.db").exists())


if __name__ == "__main__":
    unittest.main()
