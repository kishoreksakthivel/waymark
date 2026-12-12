"""Unit and integration tests for Waymark v1.1 (Token-Saving Layer & Telemetry)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from waymark import __version__
from waymark.cas import ContentAddressableStore
from waymark.config import WaymarkConfig
from waymark.dag import ExecutionDAG
from waymark.engine import WaymarkEngine
from waymark.merkle import WorkspaceMerkle, open_waymark_db
from waymark.policy import CapabilityPolicy, PolicyRule
from waymark.slicer import read_cas_slice, spool_output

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


def _run_cli(workspace: Path, *cli_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "waymark", "-C", str(workspace), *cli_args],
        cwd=_REPO_ROOT,
        env=_cli_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


class TestErrorWeightedSlicer(unittest.TestCase):
    """Tests for `waymark.slicer` error-weighted slicing and CAS spooling."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cas = ContentAddressableStore(self.root / ".waymark" / "objects")
        self.addCleanup(self._tmp.cleanup)

    def test_exit_zero_uses_pure_head_and_tail(self) -> None:
        lines = [f"INFO line {i:03d}: build step running smoothly" for i in range(1, 201)]
        # Inject an error-like word inside an exit_code=0 run; it must NOT trigger error window!
        lines[99] = "INFO line 100: mock ERROR string in fixture test"
        raw = "\n".join(lines)

        res = spool_output(
            raw,
            self.cas,
            effective_spool_chars=500,
            exit_code=0,
            config=WaymarkConfig(
                output_spool_chars=500,
                spool_head_lines=5,
                spool_tail_lines=7,
            ),
        )
        self.assertTrue(res.spooled)
        self.assertIsNotNone(res.blob_hash)
        assert res.blob_hash is not None
        self.assertEqual(self.cas.get_text(res.blob_hash), raw)
        self.assertIn("INFO line 001:", res.text)
        self.assertIn("INFO line 005:", res.text)
        self.assertNotIn("INFO line 006:", res.text)
        self.assertNotIn("INFO line 100:", res.text)
        self.assertIn("INFO line 194:", res.text)
        self.assertIn("INFO line 200:", res.text)
        self.assertIn("... [188 lines omitted] ...", res.text)
        self.assertIn('ranges="1-5,194-200/200"', res.text)
        self.assertIn("call waymark_read_slice(hash, start_line, end_line) to inspect", res.text)

    def test_maven_caused_by_100_lines_above_tail(self) -> None:
        lines = [f"[INFO] compiling module {i:03d} - ok" for i in range(1, 201)]
        # Place first "Caused by:" at line 65 (index 64), >100 lines above tail (166..200)
        lines[64] = "Caused by: java.lang.NullPointerException: missing config"
        # Place a second error later; only the FIRST matching line must get an error window
        lines[120] = "ERROR secondary cascade failure"
        raw = "\n".join(lines)

        res = spool_output(
            raw,
            self.cas,
            effective_spool_chars=1000,
            exit_code=1,
            config=WaymarkConfig(
                output_spool_chars=1000,
                spool_head_lines=25,
                spool_tail_lines=35,
                error_window_radius=5,
                max_error_window_lines=15,
            ),
        )
        self.assertTrue(res.spooled)
        self.assertIn("Caused by: java.lang.NullPointerException", res.text)
        # Window around index 64 (1-based line 65) with radius 5 -> 60..70
        self.assertIn("compiling module 060", res.text)
        self.assertIn("compiling module 070", res.text)
        self.assertNotIn("compiling module 059", res.text)
        self.assertNotIn("compiling module 071", res.text)
        self.assertNotIn("ERROR secondary cascade failure", res.text)
        self.assertIn('ranges="1-25,60-70,166-200/200"', res.text)
        self.assertIn("... [34 lines omitted] ...", res.text)
        self.assertIn("... [95 lines omitted] ...", res.text)

    def test_error_window_deduplicates_overlaps_and_caps_at_max_lines(self) -> None:
        # Case 1: Error window (18..28) overlaps head (1..25) while middle (29..65) is omitted
        lines = [f"L{i:03d} ok" for i in range(1, 101)]
        lines[22] = "Traceback (most recent call last):"
        raw_overlap = "\n".join(lines)
        res_overlap = spool_output(
            raw_overlap,
            self.cas,
            effective_spool_chars=100,
            exit_code=2,
            config=WaymarkConfig(
                output_spool_chars=100,
                spool_head_lines=25,
                spool_tail_lines=35,
                error_window_radius=5,
                max_error_window_lines=15,
            ),
        )
        self.assertTrue(res_overlap.spooled)
        body_lines = [
            ln
            for ln in res_overlap.text.splitlines()
            if not ln.startswith("[waymark:") and not ln.startswith("... [")
        ]
        # Head+error merged (1..28 = 28 lines) + Tail (66..100 = 35 lines) = 63 unique lines
        self.assertEqual(len(body_lines), 63)
        self.assertEqual(len(set(body_lines)), 63)
        self.assertIn('ranges="1-28,66-100/100"', res_overlap.text)
        self.assertIn("... [37 lines omitted] ...", res_overlap.text)

        # Case 2: Large radius capped by max_error_window_lines
        lines2 = [f"step {i:03d}" for i in range(1, 151)]
        lines2[74] = "fatal: catastrophic failure"  # case-insensitive match
        raw_cap = "\n".join(lines2)
        res_cap = spool_output(
            raw_cap,
            self.cas,
            effective_spool_chars=100,
            exit_code=1,
            config=WaymarkConfig(
                output_spool_chars=100,
                spool_head_lines=5,
                spool_tail_lines=5,
                error_window_radius=20,
                max_error_window_lines=15,
            ),
        )
        # Head (1-5) + 15 error lines (68..82 centered around 75) + Tail (146-150)
        self.assertIn('ranges="1-5,68-82,146-150/150"', res_cap.text)

    def test_single_long_line_truncation_with_marker(self) -> None:
        long_line = "X" * 1200
        raw = "\n".join(["header", long_line, "footer"])
        res = spool_output(
            raw,
            self.cas,
            effective_spool_chars=200,
            exit_code=0,
            config=WaymarkConfig(
                output_spool_chars=200,
                max_line_chars=120,
            ),
        )
        self.assertTrue(res.spooled)
        body_lines = [
            ln for ln in res.text.splitlines() if not ln.startswith("[waymark:")
        ]
        self.assertEqual(len(body_lines), 3)
        self.assertTrue(body_lines[1].endswith("... [truncated]"))
        self.assertLessEqual(len(body_lines[1]), 120)

    def test_zero_omission_zero_truncation_falls_back_to_passthrough(self) -> None:
        # 60 lines (~2940 chars) > output_spool_chars=2000, but 25+35=60 omits 0 lines and truncates 0 lines
        lines = [f"row_{i:03d}_" + ("A" * 40) for i in range(1, 61)]
        raw = "\n".join(lines)
        self.assertGreater(len(raw), 2000)

        res = spool_output(
            raw,
            self.cas,
            effective_spool_chars=2000,
            exit_code=0,
            config=WaymarkConfig(output_spool_chars=2000),
        )
        self.assertFalse(res.spooled)
        self.assertIsNone(res.blob_hash)
        self.assertEqual(res.text, raw)
        self.assertEqual(res.emitted_chars, len(raw))
        self.assertEqual(res.est_tokens_saved, 0)
        self.assertEqual(self.cas.list_objects(), [])

    def test_read_cas_slice_clamps_bounds_and_caps_at_max_output_chars(self) -> None:
        lines = [f"row-{i:03d}: " + ("Z" * 40) for i in range(1, 41)]
        blob_hash = self.cas.put_text("\n".join(lines))

        # Clamped end_line > total_lines
        full_clamped = read_cas_slice(
            self.cas, blob_hash, start_line=35, end_line=100, max_output_chars=5000
        )
        self.assertEqual(full_clamped["start_line"], 35)
        self.assertEqual(full_clamped["end_line"], 40)
        self.assertEqual(full_clamped["total_lines"], 40)
        self.assertFalse(full_clamped["truncated"])

        # Out-of-bounds start_line > total_lines clamps cleanly to empty
        past_eof = read_cas_slice(
            self.cas, blob_hash, start_line=200, end_line=300, max_output_chars=5000
        )
        self.assertEqual(past_eof["content"], "")
        self.assertEqual(past_eof["start_line"], 0)
        self.assertEqual(past_eof["end_line"], 0)

        # Capped strictly at max_output_chars
        capped = read_cas_slice(
            self.cas, blob_hash, start_line=1, end_line=40, max_output_chars=300
        )
        self.assertTrue(capped["truncated"])
        self.assertLessEqual(len(capped["content"]), 300)
        self.assertIn("[waymark:slice_capped", capped["content"])


class TestConfigPolicyPrecedenceAndEngine(unittest.TestCase):
    """Tests for config/policy precedence, deltas, replay refs, loop guard, and telemetry."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.engine = WaymarkEngine(self.workspace)
        self.engine.init()
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def test_version_bumped_to_1_1_0(self) -> None:
        parts = tuple(int(p) for p in __version__.split("."))
        self.assertGreaterEqual(parts, (1, 1, 0))
        pyproject_text = (_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject_text)

    def test_config_and_policy_max_output_chars_precedence(self) -> None:
        # 1. Default without config.json -> 4000
        cfg_default = self.engine.get_config()
        self.assertEqual(cfg_default.output_spool_chars, 4000)
        self.assertEqual(cfg_default.replay_dedup_mode, "reference")

        big_text = "\n".join(f"line-{i:03d}-" + ("a" * 30) for i in range(1, 70))  # ~2800 chars
        (self.workspace / "medium.txt").write_text(big_text, encoding="utf-8")
        res_default = self.engine.fs_read("medium.txt")
        self.assertFalse(res_default.get("spooled", False))

        # 2. .waymark/config.json output_spool_chars overrides 4000
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 500, "spool_head_lines": 5, "spool_tail_lines": 5}),
            encoding="utf-8",
        )
        # Re-read on a fresh file (different path so not replayed)
        (self.workspace / "medium2.txt").write_text(big_text, encoding="utf-8")
        res_cfg = self.engine.fs_read("medium2.txt")
        self.assertTrue(res_cfg.get("spooled"))
        self.assertIn("[waymark:cas_spool", res_cfg["content"])

        # 3. CapabilityPolicy rule max_output_chars overrides config.json
        policy_data = CapabilityPolicy.default_policy_dict()
        policy_data["allow_read"] = [
            "**/*",
            {"glob": "logs/*.log", "max_output_chars": 10000},
        ]
        policy_data["allow_exec"] = [
            {"command": "python", "max_output_chars": 200},
        ]
        (self.workspace / ".waymark" / "policy.json").write_text(
            json.dumps(policy_data), encoding="utf-8"
        )
        self.engine.reload_policy()

        (self.workspace / "logs").mkdir()
        (self.workspace / "logs" / "app.log").write_text(big_text, encoding="utf-8")
        res_pol_read = self.engine.fs_read("logs/app.log")
        # Policy rule allows 10000 chars for logs/*.log, overriding config.json=500!
        self.assertFalse(res_pol_read.get("spooled", False))

        # Policy rule caps python exec at 200 chars, overriding config.json=500!
        cmd = f'"{sys.executable}" -c "print(\'line\\n\' * 60)"'
        res_pol_exec = self.engine.shell_exec(cmd)
        self.assertTrue(res_pol_exec.get("spooled"))

        # Check PolicyRule programmatic construction too
        pol = CapabilityPolicy(
            self.workspace,
            {"allow_exec": [PolicyRule("pytest", max_output_chars=1234)]},
        )
        self.assertEqual(pol.get_max_output_chars(command="pytest -q"), 1234)

    def test_post_mutation_workspace_delta_and_diff_since(self) -> None:
        ckpt = self.engine.checkpoint(label="baseline")
        src_body = "\n".join(f"val_{i} = {i}" for i in range(1, 25)) + "\n"
        self.engine.fs_write("src/app.py", src_body)
        w2 = self.engine.fs_write("other/notes.txt", "note 1\n")
        self.assertIn("[waymark:workspace_delta", w2["workspace_delta"])
        self.assertIn("+note 1", w2["workspace_delta"])

        p1 = self.engine.fs_patch("src/app.py", "val_1 = 1", "val_1 = 999")
        self.assertIn("-val_1 = 1", p1["workspace_delta"])
        self.assertIn("+val_1 = 999", p1["workspace_delta"])

        # diff_since filtered by path_prefix="src" excludes "other/notes.txt"
        diff_src = self.engine.diff_since(str(ckpt["node_id"]), path_prefix="src")
        self.assertEqual(diff_src["added"], ["src/app.py"])
        self.assertNotIn("other/notes.txt", diff_src["added"])
        self.assertIn("+val_1 = 999", diff_src["diff_text"])

        # diff_since without prefix includes both and spools when threshold is small
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 250, "spool_head_lines": 2, "spool_tail_lines": 2}),
            encoding="utf-8",
        )
        diff_all = self.engine.diff_since(f"#{ckpt['node_id']}")
        self.assertTrue(diff_all["spooled"])
        self.assertIn("[waymark:cas_spool", diff_all["diff_text"])
        sliced = self.engine.read_slice(diff_all["blob_hash"], start_line=1, end_line=6)
        self.assertIn("other/notes.txt", sliced["content"])

    def test_replay_reference_pointer_expand_and_token_ledger_math(self) -> None:
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 400, "spool_head_lines": 5, "spool_tail_lines": 5}),
            encoding="utf-8",
        )
        raw_lines = "\n".join(f"data line {i:03d} " + ("x" * 20) for i in range(1, 51))
        self.engine.fs_write("big.txt", raw_lines + "\n")

        # 1st read on main: spooled via CAS
        r1 = self.engine.fs_read("big.txt")
        self.assertTrue(r1["spooled"])
        self.assertFalse(r1["replayed"])
        self.assertIn("[waymark:cas_spool", r1["content"])
        blob_hash = r1["blob_hash"]

        # 2nd read on main (expand=False): emits lightweight replay_hit pointer!
        r2 = self.engine.fs_read("big.txt")
        self.assertTrue(r2["replayed"])
        self.assertTrue(r2["replay_ref"])
        self.assertIn(f'[waymark:replay_hit checkpoint="{r1["node_id"]}" status="unchanged"', r2["content"])
        self.assertIn("pass expand=true if full output is needed", r2["content"])

        # 3rd read on main (expand=True): returns full raw content!
        r3 = self.engine.fs_read("big.txt", expand=True)
        self.assertTrue(r3["replayed"])
        self.assertFalse(r3.get("replay_ref", False))
        self.assertEqual(r3["content"], raw_lines + "\n")

        # Check token_ledger math via stats()
        # Both fs_write's large workspace_delta and r1's fs_read spooled via cas_spool
        stats = self.engine.stats()
        self.assertTrue(stats["ok"])
        self.assertGreater(stats["total_est_tokens_saved"], 0)
        self.assertEqual(stats["by_mechanism"]["cas_spool"], 2)
        self.assertEqual(stats["by_mechanism"]["replay_ref"], 1)
        self.assertEqual(stats["by_mechanism"]["passthrough"], 1)

        # Verify exact est_tokens_saved formula across all rows in token_ledger
        rows = self.engine.dag.conn.execute(
            "SELECT raw_chars, emitted_chars, est_tokens_saved FROM token_ledger;"
        ).fetchall()
        for raw_c, emit_c, saved_t in rows:
            self.assertEqual(saved_t, max(0, (raw_c - emit_c) // 4))

        # GC must retain CAS blob referenced by live node r1!
        gc_res = self.engine.dag.gc()
        self.assertTrue(self.engine.merkle.cas.exists(blob_hash))
        self.assertGreaterEqual(gc_res["live_blobs"], 1)

        # Switching replay_dedup_mode to "full" disables replay_ref pointers
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 400, "replay_dedup_mode": "full"}),
            encoding="utf-8",
        )
        r4 = self.engine.fs_read("big.txt")
        self.assertTrue(r4["replayed"])
        self.assertFalse(r4.get("replay_ref", False))
        self.assertIn("[waymark:cas_spool", r4["content"])

    def test_loop_guard_triggers_on_consecutive_failures_and_resets_on_checkout(self) -> None:
        fail_cmd_1 = f'"{sys.executable}" -c "import sys; sys.stderr.write(\'boom\\n\'); sys.exit(1)"'
        fail_cmd_2 = f'"{sys.executable}"   -c "import sys; sys.stderr.write(\'boom\\n\'); sys.exit(1)"'

        # 1st failure: no loop guard
        f1 = self.engine.shell_exec(fail_cmd_1)
        self.assertEqual(f1["exit_code"], 1)
        self.assertNotIn("[waymark:loop_guard]", f1["stderr"])
        n_before = f1["node_id"]

        # 2nd consecutive identical normalized failure -> 2x warning
        f2 = self.engine.shell_exec(fail_cmd_2)
        self.assertEqual(f2["exit_code"], 1)
        self.assertIn(
            '[waymark:loop_guard] Identical command failed 2x consecutively on branch "main"; consider waymark_checkout to branch or roll back.',
            f2["stderr"],
        )

        # 3rd consecutive failure -> 3x warning
        f3 = self.engine.shell_exec(fail_cmd_1)
        self.assertIn("failed 3x consecutively", f3["stderr"])

        # Checkout onto a new branch from root resets streak to 1
        self.engine.dag.checkout(1, branch_name="clean-branch")
        f_new_branch = self.engine.shell_exec(fail_cmd_1)
        self.assertNotIn("[waymark:loop_guard]", f_new_branch["stderr"])

        # Passing command on main resets streak
        self.engine.dag.checkout(n_before, branch_name="main")
        ok_res = self.engine.shell_exec(f'"{sys.executable}" -c "print(\'ok\')"')
        self.assertEqual(ok_res["exit_code"], 0)
        f_after_ok = self.engine.shell_exec(fail_cmd_1)
        self.assertNotIn("[waymark:loop_guard]", f_after_ok["stderr"])

    def test_idempotent_v1_0_to_v1_1_schema_migration(self) -> None:
        # Simulate a v1.0 DB without token_ledger
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            db_path = ws / ".waymark" / "waymark.db"
            conn = open_waymark_db(db_path)
            with conn:
                conn.execute(
                    "CREATE TABLE stat_cache (rel_path TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL, size_bytes INTEGER NOT NULL, blob_sha256 TEXT NOT NULL);"
                )
                conn.execute(
                    "CREATE TABLE trees (tree_hash TEXT PRIMARY KEY, entries_json TEXT NOT NULL, created_at REAL NOT NULL);"
                )
            conn.close()

            with WaymarkEngine(ws) as eng:
                eng.init()
                tables = {
                    row[0]
                    for row in eng.dag.conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                }
                self.assertIn("token_ledger", tables)
                stats = eng.stats()
                self.assertEqual(stats["total_calls"], 0)

    def test_engine_zero_omission_records_passthrough_in_token_ledger(self) -> None:
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 2000}),
            encoding="utf-8",
        )
        text_3k = "\n".join(f"row_{i:03d}_" + ("B" * 40) for i in range(1, 61))
        (self.workspace / "short_lines.txt").write_text(
            text_3k, encoding="utf-8", newline="\n"
        )

        r_read = self.engine.fs_read("short_lines.txt")
        self.assertFalse(r_read.get("spooled", False))
        self.assertNotIn("[waymark:cas_spool", r_read["content"])
        self.assertEqual(r_read["content"], text_3k)

        r_exec = self.engine.shell_exec(
            f'"{sys.executable}" -c "print(open(\'short_lines.txt\').read(), end=\'\')"'
        )
        self.assertFalse(r_exec.get("spooled", False))
        self.assertNotIn("[waymark:cas_spool", r_exec["stdout"])
        self.assertEqual(len(r_exec["stdout"]), len(text_3k))

        rows = self.engine.dag.conn.execute(
            "SELECT tool_name, mechanism, raw_chars, emitted_chars, est_tokens_saved FROM token_ledger ORDER BY id ASC;"
        ).fetchall()
        self.assertEqual(len(rows), 2)
        for _, mech, raw_c, emit_c, saved_t in rows:
            self.assertEqual(mech, "passthrough")
            self.assertEqual(raw_c, emit_c)
            self.assertEqual(saved_t, 0)

    def test_delete_branch_protects_main_active_and_preserves_telemetry(self) -> None:
        with self.assertRaises(ValueError):
            self.engine.dag.delete_branch("main")
        with self.assertRaises(ValueError):
            self.engine.dag.delete_branch("nonexistent")

        base_head = self.engine.dag.get_head_id()
        assert base_head is not None
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 200, "spool_head_lines": 3, "spool_tail_lines": 3}),
            encoding="utf-8",
        )
        main_cmd = f'"{sys.executable}" -c "print(\'\\n\'.join(f\'main-{{i:03d}}-abcdef\' for i in range(30)))"'
        r_main = self.engine.shell_exec(main_cmd)
        main_blob = r_main["blob_hash"]
        main_tip = r_main["node_id"]

        # Fork temp branch and create spooled output + child branch edge case
        self.engine.dag.checkout(main_tip, branch_name="temp-exp")
        with self.assertRaises(ValueError):
            self.engine.dag.delete_branch("temp-exp")  # currently active
        temp_cmd = f'"{sys.executable}" -c "print(\'\\n\'.join(f\'temp-{{i:03d}}-abcdef\' for i in range(30)))"'
        r_temp1 = self.engine.shell_exec(temp_cmd)
        r_temp2 = self.engine.fs_write("temp_only.txt", "ephemeral\n")
        temp_blob = r_temp1["blob_hash"]

        # Fork a surviving child branch off temp-exp to verify FK re-parenting
        self.engine.dag.checkout(r_temp2["node_id"], branch_name="survivor-child")
        r_child = self.engine.fs_write("keep_child.txt", "survives\n")

        # Switch back to main and delete temp-exp
        self.engine.dag.checkout(main_tip, branch_name="main")
        deleted_count = self.engine.dag.delete_branch("temp-exp")
        self.assertEqual(deleted_count, 2)
        self.assertNotIn("temp-exp", self.engine.dag.get_branches())
        self.assertIn("main", self.engine.dag.get_branches())
        self.assertIn("survivor-child", self.engine.dag.get_branches())
        # Lineage of survivor-child remains unbroken
        lineage_ids = [n["node_id"] for n in self.engine.dag.get_lineage(r_child["node_id"])]
        self.assertIn(main_tip, lineage_ids)
        self.assertIn(r_child["node_id"], lineage_ids)

        # token_ledger rows from temp-exp are preserved
        temp_ledger_count = self.engine.dag.conn.execute(
            "SELECT COUNT(*) FROM token_ledger WHERE branch = 'temp-exp';"
        ).fetchone()[0]
        self.assertEqual(temp_ledger_count, 2)

        # GC sweeps temp-exp's spooled blob while keeping main's spooled blob
        gc_stats = self.engine.dag.gc()
        self.assertGreaterEqual(gc_stats["removed_blobs"], 1)
        self.assertFalse(self.engine.merkle.cas.exists(temp_blob))
        self.assertTrue(self.engine.merkle.cas.exists(main_blob))


class TestV11MCPAndCLIStats(unittest.TestCase):
    """End-to-end tests for new v1.1 MCP tools and `waymark stats` CLI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _start_mcp(self) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [sys.executable, "-m", "waymark", "-C", str(self.workspace), "mcp"],
            cwd=_REPO_ROOT,
            env=_cli_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_mcp_v1_1_tools_and_strict_validation(self) -> None:
        (self.workspace / ".waymark").mkdir(parents=True)
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 300, "spool_head_lines": 4, "spool_tail_lines": 4}),
            encoding="utf-8",
        )
        big_file = "\n".join(f"line {i:03d}: payload" for i in range(1, 81))
        (self.workspace / "src").mkdir()
        (self.workspace / "src" / "long.py").write_text(
            big_file + "\n", encoding="utf-8", newline="\n"
        )

        proc = self._start_mcp()
        assert proc.stdin is not None and proc.stdout is not None

        def rpc(req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params is not None:
                msg["params"] = params
            proc.stdin.write(
                (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
            )
            proc.stdin.flush()
            line = proc.stdout.readline()
            return json.loads(line.decode("utf-8"))

        try:
            rpc(1, "initialize", {"protocolVersion": "2024-11-05"})
            r_ckpt = rpc(
                2,
                "tools/call",
                {"name": "waymark_checkpoint", "arguments": {"label": "base"}},
            )["result"]
            ckpt_id = str(r_ckpt["structuredContent"]["node_id"])

            # Spooled read
            r1 = rpc(
                3,
                "tools/call",
                {"name": "waymark_read", "arguments": {"path": "src/long.py"}},
            )["result"]["structuredContent"]
            self.assertTrue(r1["spooled"])
            blob_hash = r1["blob_hash"]

            # waymark_read_slice retrieves middle lines
            r_slice = rpc(
                4,
                "tools/call",
                {
                    "name": "waymark_read_slice",
                    "arguments": {"blob_hash": blob_hash, "start_line": 20, "end_line": 25},
                },
            )["result"]["structuredContent"]
            self.assertIn("line 020: payload", r_slice["content"])
            self.assertIn("line 025: payload", r_slice["content"])

            # Second waymark_read hits replay_ref; third with expand=True restores full
            r2 = rpc(
                5,
                "tools/call",
                {"name": "waymark_read", "arguments": {"path": "src/long.py"}},
            )["result"]["structuredContent"]
            self.assertTrue(r2["replay_ref"])

            r3 = rpc(
                6,
                "tools/call",
                {
                    "name": "waymark_read",
                    "arguments": {"path": "src/long.py", "expand": True},
                },
            )["result"]["structuredContent"]
            self.assertEqual(r3["content"], big_file + "\n")

            # Mutate file & inspect via waymark_diff_since
            rpc(
                7,
                "tools/call",
                {
                    "name": "waymark_patch",
                    "arguments": {
                        "path": "src/long.py",
                        "search": "line 001: payload",
                        "replace": "line 001: UPDATED",
                    },
                },
            )
            r_diff_since = rpc(
                8,
                "tools/call",
                {
                    "name": "waymark_diff_since",
                    "arguments": {"checkpoint_id": ckpt_id, "path_prefix": "src"},
                },
            )["result"]["structuredContent"]
            self.assertEqual(r_diff_since["modified"], ["src/long.py"])
            self.assertIn("+line 001: UPDATED", r_diff_since["diff_text"])

            # waymark_stats returns telemetry summary
            r_stats = rpc(
                9,
                "tools/call",
                {"name": "waymark_stats", "arguments": {}},
            )["result"]["structuredContent"]
            self.assertTrue(r_stats["ok"])
            self.assertGreater(r_stats["total_calls"], 0)
            self.assertGreater(r_stats["total_est_tokens_saved"], 0)

            # Strict schema validation rejects unknown properties and invalid blob_hash
            r_bad_extra = rpc(
                10,
                "tools/call",
                {"name": "waymark_stats", "arguments": {"unexpected": True}},
            )["result"]
            self.assertTrue(r_bad_extra["isError"])

            r_bad_hash = rpc(
                11,
                "tools/call",
                {"name": "waymark_read_slice", "arguments": {"blob_hash": "not-a-sha"}},
            )["result"]
            self.assertTrue(r_bad_hash["isError"])

            r_missing_blob = rpc(
                12,
                "tools/call",
                {"name": "waymark_read_slice", "arguments": {"blob_hash": "0" * 64}},
            )["result"]
            self.assertTrue(r_missing_blob["isError"])

            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_cli_waymark_stats_json_and_human_readable(self) -> None:
        # Uninitialized fails cleanly
        r_uninit = _run_cli(self.workspace, "stats")
        self.assertEqual(r_uninit.returncode, 1)

        _run_cli(self.workspace, "init")
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 200, "spool_head_lines": 3, "spool_tail_lines": 3}),
            encoding="utf-8",
        )
        # Execute a deterministic command with >200 chars output twice to trigger spool + replay_ref
        cmd_script = "print('\\n'.join(f'line-{i:03d}-abcdef' for i in range(40)))"
        r1 = _run_cli(
            self.workspace,
            "exec",
            "--deterministic",
            "--",
            sys.executable,
            "-c",
            cmd_script,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn("[waymark:cas_spool", r1.stdout)

        r2 = _run_cli(
            self.workspace,
            "exec",
            "--deterministic",
            "--",
            sys.executable,
            "-c",
            cmd_script,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("[waymark:replay_hit", r2.stdout)

        # Human-readable stats
        r_human = _run_cli(self.workspace, "stats")
        self.assertEqual(r_human.returncode, 0, r_human.stderr)
        self.assertIn("Waymark Token Telemetry (all branches):", r_human.stdout)
        self.assertIn("cas_spool:", r_human.stdout)
        self.assertIn("replay_ref:", r_human.stdout)
        self.assertIn("total_est_tokens_saved:", r_human.stdout)

        # JSON stats filtered by branch
        r_json = _run_cli(self.workspace, "stats", "--branch", "main", "--json")
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        parsed = json.loads(r_json.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["branch"], "main")
        self.assertEqual(parsed["total_calls"], 2)
        self.assertEqual(parsed["by_mechanism"]["cas_spool"], 1)
        self.assertEqual(parsed["by_mechanism"]["replay_ref"], 1)
        self.assertEqual(parsed["replay_hit_rate"], 0.5)
        self.assertGreater(parsed["total_est_tokens_saved"], 0)

    def test_cli_waymark_branch_delete_and_gc(self) -> None:
        _run_cli(self.workspace, "init")
        (self.workspace / ".waymark" / "config.json").write_text(
            json.dumps({"output_spool_chars": 200, "spool_head_lines": 3, "spool_tail_lines": 3}),
            encoding="utf-8",
        )
        # Spooled node on main
        main_res = _run_cli(
            self.workspace,
            "exec",
            "--",
            sys.executable,
            "-c",
            "print('\\n'.join(f'main-{i:03d}-payload' for i in range(40)))",
        )
        self.assertEqual(main_res.returncode, 0, main_res.stderr)

        # Protected branch errors
        r_del_main = _run_cli(self.workspace, "branch", "-d", "main")
        self.assertEqual(r_del_main.returncode, 1)
        self.assertIn("main", r_del_main.stderr.lower())

        r_del_missing_arg = _run_cli(self.workspace, "branch", "-d")
        self.assertEqual(r_del_missing_arg.returncode, 1)

        # Create temp branch, run spooled exec, switch back to main, delete temp branch, and GC
        _run_cli(self.workspace, "branch", "temp-branch")
        _run_cli(
            self.workspace,
            "exec",
            "--",
            sys.executable,
            "-c",
            "print('\\n'.join(f'temp-{i:03d}-payload' for i in range(40)))",
        )
        r_del_active = _run_cli(self.workspace, "branch", "-d", "temp-branch")
        self.assertEqual(r_del_active.returncode, 1)

        _run_cli(self.workspace, "checkout", "2", "--branch", "main")
        r_del = _run_cli(self.workspace, "branch", "-d", "temp-branch")
        self.assertEqual(r_del.returncode, 0, r_del.stderr)
        self.assertIn('Deleted branch "temp-branch" (1 checkpoints).', r_del.stdout)
        self.assertIn("waymark gc", r_del.stdout)

        r_gc = _run_cli(self.workspace, "gc")
        self.assertEqual(r_gc.returncode, 0, r_gc.stderr)
        self.assertIn("removed_blobs:   1", r_gc.stdout)

        # Stats still reflect all historical calls across main and temp-branch
        r_stats = _run_cli(self.workspace, "stats", "--json")
        self.assertEqual(r_stats.returncode, 0, r_stats.stderr)
        self.assertEqual(json.loads(r_stats.stdout)["total_calls"], 2)


if __name__ == "__main__":
    unittest.main()
