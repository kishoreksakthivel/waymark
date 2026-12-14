"""Phase 2 tests for CapabilityPolicy (`policy.py`) and WaymarkEngine (`engine.py`)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from waymark.engine import WaymarkEngine
from waymark.policy import CapabilityPolicy, PolicyViolationError


class TestCapabilityPolicyAndEngine(unittest.TestCase):
    """Tests for pre-execution policy firewall and sandboxed tool execution."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "ws"
        self.workspace.mkdir()
        self.outside_file = self.root / "outside_secret.txt"
        self.outside_file.write_text("top-secret-outside", encoding="utf-8")

        self.engine = WaymarkEngine(self.workspace)
        self.engine.init()
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def test_init_creates_default_policy_and_waymarkignore(self) -> None:
        policy_file = self.workspace / ".waymark" / "policy.json"
        ignore_file = self.workspace / ".waymarkignore"
        self.assertTrue(policy_file.is_file())
        self.assertTrue(ignore_file.is_file())

        loaded = json.loads(policy_file.read_text(encoding="utf-8"))
        self.assertIn("allow_read", loaded)
        self.assertIn("allow_write", loaded)
        self.assertIn("deny_globs", loaded)
        self.assertIn("allow_exec", loaded)
        self.assertIn("deny_exec_patterns", loaded)

    def test_blocks_path_traversal_and_outside_absolute_paths(self) -> None:
        traversal_targets = [
            "../outside_secret.txt",
            "sub/../../outside_secret.txt",
            str(self.outside_file),
            ".",
            "",
            "bad\x00path.txt",
        ]
        for target in traversal_targets:
            with self.assertRaises(PolicyViolationError) as ctx_r:
                self.engine.fs_read(target)
            self.assertEqual(ctx_r.exception.action, "read")

            with self.assertRaises(PolicyViolationError) as ctx_w:
                self.engine.fs_write(target, "pwned")
            self.assertEqual(ctx_w.exception.action, "write")

            with self.assertRaises(PolicyViolationError):
                self.engine.fs_delete(target)

        # Outside file must remain untouched
        self.assertEqual(
            self.outside_file.read_text(encoding="utf-8"),
            "top-secret-outside",
        )

    def test_blocks_symlink_escapes_and_internal_denied_symlinks(self) -> None:
        escape_link = self.workspace / "escape_link.txt"
        symlink_created = False
        try:
            os.symlink(self.outside_file, escape_link)
            symlink_created = True
        except (OSError, NotImplementedError):
            symlink_created = False

        if symlink_created:
            with self.assertRaises(PolicyViolationError) as ctx:
                self.engine.fs_read("escape_link.txt")
            self.assertEqual(ctx.exception.rule, "workspace_confinement")

            env_file = self.workspace / ".env"
            env_file.write_text("SECRET=123\n", encoding="utf-8")
            internal_link = self.workspace / "alias.txt"
            os.symlink(env_file, internal_link)
            with self.assertRaises(PolicyViolationError) as ctx_int:
                self.engine.fs_read("alias.txt")
            self.assertTrue(ctx_int.exception.rule.startswith("deny_globs:"))
        else:
            # On Windows without Developer Mode symlink privileges, verify resolution guard directly.
            with mock.patch.object(
                Path,
                "resolve",
                return_value=self.outside_file.resolve(),
            ):
                with self.assertRaises(PolicyViolationError) as ctx:
                    self.engine.fs_read("simulated_symlink.txt")
                self.assertEqual(ctx.exception.rule, "workspace_confinement")

    def test_deny_globs_and_custom_allow_globs(self) -> None:
        (self.workspace / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
        (self.workspace / ".env.local").write_text("LOCAL=1\n", encoding="utf-8")
        (self.workspace / "certs").mkdir()
        (self.workspace / "certs" / "tls.pem").write_text("PEM", encoding="utf-8")

        for denied in (
            ".env",
            ".env.local",
            "certs/tls.pem",
            ".git/config",
            ".waymark/policy.json",
        ):
            with self.assertRaises(PolicyViolationError) as ctx_r:
                self.engine.fs_read(denied)
            self.assertTrue(ctx_r.exception.rule.startswith("deny_globs:"))

            with self.assertRaises(PolicyViolationError) as ctx_w:
                self.engine.fs_write(denied, "overwrite")
            self.assertTrue(ctx_w.exception.rule.startswith("deny_globs:"))

        # Custom narrow policy: read only docs/**, write only src/*.py
        custom_policy = {
            "allow_read": ["docs/**"],
            "allow_write": ["src/*.py"],
            "deny_globs": [".env*", "*.pem", ".git/**", ".waymark/**"],
            "allow_exec": ["python"],
            "deny_exec_patterns": ["rm -rf", "curl"],
        }
        (self.workspace / ".waymark" / "policy.json").write_text(
            json.dumps(custom_policy), encoding="utf-8"
        )
        self.engine.reload_policy()

        (self.workspace / "docs").mkdir()
        (self.workspace / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        (self.workspace / "README.md").write_text("# Root\n", encoding="utf-8")

        ok_read = self.engine.fs_read("docs/guide.md")
        self.assertTrue(ok_read["ok"])
        with self.assertRaises(PolicyViolationError) as ctx_ar:
            self.engine.fs_read("README.md")
        self.assertEqual(ctx_ar.exception.rule, "allow_read")

        ok_write = self.engine.fs_write("src/main.py", "print('ok')\n")
        self.assertTrue(ok_write["ok"])
        with self.assertRaises(PolicyViolationError) as ctx_aw_deep:
            self.engine.fs_write("src/sub/deep.py", "print('no')\n")
        self.assertEqual(ctx_aw_deep.exception.rule, "allow_write")
        with self.assertRaises(PolicyViolationError) as ctx_aw_other:
            self.engine.fs_write("notes.txt", "no")
        self.assertEqual(ctx_aw_other.exception.rule, "allow_write")

        # Deny globs still override allow_write even inside src/
        custom_policy["allow_write"] = ["src/**"]
        pol = CapabilityPolicy(self.workspace, custom_policy)
        with self.assertRaises(PolicyViolationError):
            pol.check_write("src/.env.prod")

    def test_command_firewall_blocks_dangerous_and_unlisted_commands(self) -> None:
        blocked = [
            "rm -rf .",
            "git push origin main",
            "curl https://example.com",
            "Invoke-WebRequest https://example.com",
            "python -c \"print('ok')\" && curl https://evil.test",
            "python -V && whoami",
            "bash -c 'echo hi'",
            "",
        ]
        with mock.patch(
            "waymark.engine.subprocess.run",
            side_effect=AssertionError("Blocked command must never execute"),
        ):
            for cmd in blocked:
                with self.assertRaises(PolicyViolationError):
                    self.engine.shell_exec(cmd)

        # Allowed command with semicolon inside quotes must pass policy check
        res = self.engine.shell_exec(
            f'"{sys.executable}" -c "a = 1; b = 2; print(a + b)"'
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["stdout"].strip(), "3")

    def test_fs_read_write_patch_delete_and_checkpoint_behaviors(self) -> None:
        # Write preserves exact LF bytes and Unicode even on Windows
        w = self.engine.fs_write("greet.txt", "line1 café\nline2 🚀\nline3\n")
        self.assertTrue(w["ok"])
        self.assertEqual(
            (self.workspace / "greet.txt").read_bytes(),
            "line1 café\nline2 🚀\nline3\n".encode("utf-8"),
        )

        # Read with line range
        r = self.engine.fs_read("greet.txt", start_line=2, end_line=3)
        self.assertTrue(r["ok"])
        self.assertEqual(r["content"], "line2 🚀\nline3\n")
        self.assertEqual(r["total_lines"], 3)
        self.assertEqual(r["start_line"], 2)
        self.assertEqual(r["end_line"], 3)

        # Multi-match patch
        self.engine.fs_write("code.py", "x = VAL\ny = VAL\n")
        p = self.engine.fs_patch("code.py", "VAL", "42")
        self.assertTrue(p["ok"])
        self.assertEqual(p["replacements"], 2)
        self.assertEqual(
            (self.workspace / "code.py").read_text(encoding="utf-8"),
            "x = 42\ny = 42\n",
        )

        # Non-matching patch returns exit_code=1 cleanly
        p_miss = self.engine.fs_patch("code.py", "NONEXISTENT", "0")
        self.assertFalse(p_miss["ok"])
        self.assertEqual(p_miss["exit_code"], 1)

        # Checkpoint & Delete
        cp = self.engine.checkpoint(label="before-delete")
        self.assertTrue(cp["ok"])
        d = self.engine.fs_delete("code.py")
        self.assertTrue(d["ok"])
        self.assertFalse((self.workspace / "code.py").exists())

        # Rewind to checkpoint restores deleted file
        self.engine.dag.checkout(cp["node_id"])
        self.assertTrue((self.workspace / "code.py").is_file())

    def test_shell_exec_captures_indirect_delta_and_timeout(self) -> None:
        self.engine.fs_write("mutate.txt", "before\n")
        self.engine.fs_write("drop.txt", "remove me\n")

        script = (
            "import pathlib; "
            "pathlib.Path('created.txt').write_text('new ✅\\n', encoding='utf-8'); "
            "pathlib.Path('mutate.txt').write_text('after\\n', encoding='utf-8'); "
            "pathlib.Path('drop.txt').unlink(); "
            "print('café 🚀')"
        )
        res = self.engine.shell_exec(f'"{sys.executable}" -c "{script}"')
        self.assertTrue(res["ok"])
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["stdout"].strip(), "café 🚀")
        self.assertNotEqual(res["pre_tree_hash"], res["post_tree_hash"])

        diff = self.engine.merkle.diff_trees(
            res["pre_tree_hash"], res["post_tree_hash"]
        )
        self.assertEqual(diff["added"], ["created.txt"])
        self.assertEqual(diff["modified"], ["mutate.txt"])
        self.assertEqual(diff["removed"], ["drop.txt"])

        # Checkout back to pre_tree_hash (parent node) reverts shell side-effects
        node = self.engine.dag.get_node(res["node_id"])
        self.engine.dag.checkout(node["parent_id"])
        self.assertFalse((self.workspace / "created.txt").exists())
        self.assertEqual(
            (self.workspace / "mutate.txt").read_text(encoding="utf-8"),
            "before\n",
        )
        self.assertTrue((self.workspace / "drop.txt").is_file())

        # Timeout captures exit_code=124 and partial file mutations
        timeout_script = (
            "import pathlib, time; "
            "pathlib.Path('partial.txt').write_text('partial', encoding='utf-8'); "
            "time.sleep(3)"
        )
        t_res = self.engine.shell_exec(
            f'"{sys.executable}" -c "{timeout_script}"',
            timeout_sec=1,
        )
        self.assertFalse(t_res["ok"])
        self.assertTrue(t_res["timed_out"])
        self.assertEqual(t_res["exit_code"], 124)
        self.assertTrue((self.workspace / "partial.txt").is_file())

    def test_default_waymarkignore_and_scoped_patch_read_ergonomics(self) -> None:
        ignore_text = (self.workspace / ".waymarkignore").read_text(encoding="utf-8")
        for pat in (
            "build/",
            ".gradle/",
            "dist/",
            "out/",
            "target/",
            ".idea/",
            "*.jar",
            "*.zip",
            "*.tar",
            "*.tar.gz",
        ):
            self.assertIn(pat, ignore_text)

        # fs_read skips full workspace snapshots and suggests matching subdirectory files
        sub_file = self.workspace / "einvoice" / "src" / "app.py"
        sub_file.parent.mkdir(parents=True, exist_ok=True)
        sub_file.write_bytes(b"alpha = 1\r\nbeta = 2\r\ngamma = 3\r\n")

        with mock.patch.object(
            self.engine.merkle,
            "snapshot",
            side_effect=AssertionError("fs_read must not trigger a full workspace snapshot"),
        ):
            miss_read = self.engine.fs_read("src/app.py")
            self.assertFalse(miss_read["ok"])
            self.assertIn("Did you mean einvoice/src/app.py?", miss_read["error"])

            ok_read = self.engine.fs_read("einvoice/src/app.py")
            self.assertTrue(ok_read["ok"])

        # fs_patch pre-validates before snapshotting, handles CRLF fallback, and shows closest lines on miss
        with mock.patch.object(
            self.engine.merkle,
            "snapshot",
            side_effect=AssertionError("fs_patch must not trigger a full workspace snapshot"),
        ):
            miss_patch = self.engine.fs_patch("einvoice/src/app.py", "beta = 999", "beta = 20")
            self.assertFalse(miss_patch["ok"])
            self.assertIn("Search text not found in einvoice/src/app.py", miss_patch["error"])
            self.assertIn("Closest match:", miss_patch["error"])
            self.assertIn("2: beta = 2", miss_patch["error"])

            # Search with LF against a CRLF file succeeds and preserves CRLF endings on disk
            crlf_patch = self.engine.fs_patch(
                "einvoice/src/app.py",
                "alpha = 1\nbeta = 2",
                "alpha = 10\nbeta = 20",
            )
            self.assertTrue(crlf_patch["ok"])
            self.assertEqual(crlf_patch["replacements"], 1)
            self.assertEqual(
                sub_file.read_bytes(),
                b"alpha = 10\r\nbeta = 20\r\ngamma = 3\r\n",
            )


if __name__ == "__main__":
    unittest.main()
