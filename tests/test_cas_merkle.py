"""Phase 1 unit tests for ContentAddressableStore (`cas.py`) and WorkspaceMerkle (`merkle.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from waymark.cas import (
    ContentAddressableStore,
    CorruptObjectError,
    ObjectNotFoundError,
)
from waymark.merkle import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    IgnoreMatcher,
    TreeNotFoundError,
    WorkspaceMerkle,
)


class TestContentAddressableStore(unittest.TestCase):
    """Tests for `waymark.cas.ContentAddressableStore`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cas = ContentAddressableStore(self.root / ".waymark" / "objects")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_put_get_roundtrip_and_sharding_zlib(self) -> None:
        payloads = [
            b"",
            b"hello waymark\n",
            "café 🚀 unicode line\n".encode("utf-8"),
            bytes(range(256)) * 20,
        ]
        for data in payloads:
            expected_sha = hashlib.sha256(data).hexdigest()
            sha = self.cas.put_bytes(data)
            self.assertEqual(sha, expected_sha)
            self.assertTrue(self.cas.exists(sha))

            obj_path = self.root / ".waymark" / "objects" / sha[:2] / sha[2:]
            self.assertTrue(obj_path.is_file())
            self.assertEqual(zlib.decompress(obj_path.read_bytes()), data)
            self.assertEqual(self.cas.get_bytes(sha), data)

    def test_deduplication_skips_disk_write_on_repeat_put(self) -> None:
        data = b"deterministic blob content" * 100
        sha1 = self.cas.put_bytes(data)

        with mock.patch("waymark.cas.atomic_write_bytes") as mock_write:
            sha2 = self.cas.put_bytes(data)
            self.assertEqual(sha1, sha2)
            mock_write.assert_not_called()

    def test_tamper_detection_raises_corrupt_object_error(self) -> None:
        sha = self.cas.put_bytes(b"original trusted payload")
        obj_path = self.cas.object_path(sha)

        # Case 1: valid zlib stream, wrong SHA-256 content
        obj_path.write_bytes(zlib.compress(b"tampered payload", level=3))
        with self.assertRaises(CorruptObjectError):
            self.cas.get_bytes(sha)

        # Case 2: corrupted zlib stream
        obj_path.write_bytes(b"not-a-valid-zlib-stream")
        with self.assertRaises(CorruptObjectError):
            self.cas.get_bytes(sha)

    def test_missing_and_invalid_hash_handling(self) -> None:
        fake_sha = "0" * 64
        self.assertFalse(self.cas.exists(fake_sha))
        with self.assertRaises(ObjectNotFoundError):
            self.cas.get_bytes(fake_sha)

        for bad_hash in ("", "abc", "../etc/passwd", "g" * 64, "a" * 63):
            with self.assertRaises(ValueError):
                self.cas.exists(bad_hash)
            with self.assertRaises(ValueError):
                self.cas.get_bytes(bad_hash)

    def test_delete_handles_readonly_and_prunes_empty_prefix_dir(self) -> None:
        sha = self.cas.put_bytes(b"ephemeral object")
        obj_path = self.cas.object_path(sha)
        os.chmod(obj_path, 0o444)

        self.cas.delete(sha)
        self.assertFalse(self.cas.exists(sha))
        self.assertFalse(obj_path.parent.exists())

        # Deleting a non-existent object is a safe no-op
        self.cas.delete(sha)

    def test_list_objects_and_disk_size(self) -> None:
        s1 = self.cas.put_bytes(b"alpha")
        s2 = self.cas.put_bytes(b"beta")
        self.assertEqual(self.cas.list_objects(), sorted([s1, s2]))
        self.assertGreater(self.cas.object_disk_size(s1), 0)
        self.assertEqual(self.cas.object_disk_size("f" * 64), 0)


class TestIgnoreMatcher(unittest.TestCase):
    """Tests for `.waymarkignore` matching rules."""

    def test_hard_ignores_and_glob_rules(self) -> None:
        matcher = IgnoreMatcher(
            [
                "# comment",
                "__pycache__/",
                "*.pyc",
                "/root_only.txt",
                "logs/**/*.log",
                "!logs/keep.log",
                "node_modules",
            ]
        )
        self.assertTrue(matcher.is_ignored(".git", is_dir=True))
        self.assertTrue(matcher.is_ignored(".git/HEAD", is_dir=False))
        self.assertTrue(matcher.is_ignored(".waymark/waymark.db", is_dir=False))
        self.assertTrue(matcher.is_ignored("pkg/__pycache__", is_dir=True))
        self.assertTrue(matcher.is_ignored("pkg/__pycache__/mod.cpython-311.pyc"))
        self.assertTrue(matcher.is_ignored("deep/mod.pyc"))
        self.assertTrue(matcher.is_ignored("root_only.txt"))
        self.assertFalse(matcher.is_ignored("nested/root_only.txt"))
        self.assertTrue(matcher.is_ignored("logs/app.log"))
        self.assertTrue(matcher.is_ignored("logs/2026/12/app.log"))
        self.assertFalse(matcher.is_ignored("logs/keep.log"))
        self.assertTrue(matcher.is_ignored("node_modules/pkg/index.js"))


class TestWorkspaceMerkle(unittest.TestCase):
    """Tests for `waymark.merkle.WorkspaceMerkle`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.merkle = WorkspaceMerkle(self.workspace)
        self.addCleanup(self._cleanup_merkle)

    def _cleanup_merkle(self) -> None:
        self.merkle.close()
        self._tmp.cleanup()

    def _write(self, rel_path: str, content: str | bytes) -> Path:
        target = self.workspace / Path(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target

    def test_ignores_and_max_file_size_warning(self) -> None:
        self._write(".waymarkignore", "__pycache__/\n*.tmp\n.venv/\n")
        self._write(".git/config", "[core]\n")
        self._write(".waymark/extra.txt", "internal")
        self._write("src/__pycache__/mod.cpython-311.pyc", b"\x00\x01")
        self._write(".venv/pyvenv.cfg", "home = /usr/bin")
        self._write("scratch.tmp", "ignored")
        self._write("src/app.py", "print('hello')\n")

        small_merkle = WorkspaceMerkle(
            self.workspace,
            cas=self.merkle.cas,
            conn=self.merkle.conn,
            max_file_size_bytes=64,
        )
        self._write("assets/huge.bin", b"X" * 128)

        stats = small_merkle.snapshot_with_stats(verbose=True)
        entries = small_merkle.get_tree_entries(stats.tree_hash)

        self.assertEqual(sorted(entries.keys()), [".waymarkignore", "src/app.py"])
        self.assertEqual(stats.skipped_files, 1)
        self.assertEqual(len(stats.warnings), 1)
        self.assertIn("assets/huge.bin", stats.warnings[0])
        self.assertEqual(small_merkle.max_file_size_bytes, 64)
        self.assertEqual(self.merkle.max_file_size_bytes, DEFAULT_MAX_FILE_SIZE_BYTES)

        summary_stats = small_merkle.snapshot_with_stats()
        self.assertEqual(summary_stats.skipped_files, 1)
        self.assertEqual(summary_stats.warnings, ["Skipped 1 oversized file(s) (>64B)"])

    def test_gitignore_loaded_and_globstar_prunes_dir_before_scandir(self) -> None:
        self._write(".gitignore", "build/**\n*.jar\n")
        self._write("build/out/artifact.txt", "ignored artifact")
        self._write("lib/dep.jar", b"jarbytes")
        self._write("src/main.py", "print('ok')\n")

        with mock.patch("waymark.merkle.os.scandir", wraps=os.scandir) as spy_scandir:
            tree_hash = self.merkle.snapshot()

        entries = self.merkle.get_tree_entries(tree_hash)
        self.assertEqual(sorted(entries.keys()), [".gitignore", "src/main.py"])
        scanned_dirs = {Path(call.args[0]).name for call in spy_scandir.call_args_list}
        self.assertNotIn("build", scanned_dirs)
        self.assertNotIn("out", scanned_dirs)

    def test_snapshot_paths_incremental_matches_full_snapshot_and_avoids_scandir(self) -> None:
        self._write("keep.txt", "unchanged\n")
        self._write("edit.txt", "v1\n")
        base_hash = self.merkle.snapshot()

        self._write("edit.txt", "v2\n")
        self._write("added.txt", "new\n")
        with (
            mock.patch(
                "waymark.merkle.os.scandir",
                side_effect=AssertionError("snapshot_paths must not scan workspace"),
            ),
            mock.patch.object(
                ContentAddressableStore,
                "exists",
                side_effect=AssertionError("snapshot_paths must not probe cas.exists()"),
            ),
        ):
            inc_hash = self.merkle.snapshot_paths(["edit.txt", "added.txt"])

        full_hash = self.merkle.snapshot()
        self.assertEqual(inc_hash, full_hash)
        self.assertNotEqual(inc_hash, base_hash)
        self.assertEqual(
            sorted(self.merkle.get_tree_entries(inc_hash).keys()),
            ["added.txt", "edit.txt", "keep.txt"],
        )

        # Restoring base_hash refreshes the in-memory cache cleanly.
        self.merkle.restore_tree(base_hash)
        self.assertEqual(
            sorted(self.merkle.get_tree_entries(base_hash).keys()),
            ["edit.txt", "keep.txt"],
        )

    def test_stat_cache_fast_path_and_purge_and_missing_blob_repair(self) -> None:
        self._write("a.txt", "alpha\n")
        self._write("sub/b.txt", "beta\n")

        s1 = self.merkle.snapshot_with_stats()
        self.assertEqual(s1.total_files, 2)
        self.assertEqual(s1.cache_misses, 2)
        self.assertEqual(s1.cache_hits, 0)

        # Warm scan must hit stat_cache and not read file bytes at all.
        with mock.patch.object(
            WorkspaceMerkle,
            "_read_file_bytes",
            side_effect=AssertionError("stat_cache fast-path should skip reading bytes"),
        ):
            s2 = self.merkle.snapshot_with_stats()

        self.assertEqual(s2.tree_hash, s1.tree_hash)
        self.assertEqual(s2.cache_hits, 2)
        self.assertEqual(s2.cache_misses, 0)

        # Remove one CAS blob directly: stat_cache must verify cas.exists() and re-read that file.
        entries = self.merkle.get_tree_entries(s1.tree_hash)
        self.merkle.cas.delete(entries["a.txt"])
        s3 = self.merkle.snapshot_with_stats()
        self.assertEqual(s3.tree_hash, s1.tree_hash)
        self.assertEqual(s3.cache_hits, 1)
        self.assertEqual(s3.cache_misses, 1)
        self.assertTrue(self.merkle.cas.exists(entries["a.txt"]))

        # Delete sub/b.txt on disk: must be purged from stat_cache on next snapshot.
        (self.workspace / "sub" / "b.txt").unlink()
        self.merkle.snapshot()
        cache = self.merkle.get_stat_cache()
        self.assertIn("a.txt", cache)
        self.assertNotIn("sub/b.txt", cache)

    def test_posix_path_normalization_and_cross_workspace_determinism(self) -> None:
        self._write("dir1/dir2/unicode_café.txt", "hello 🌍\n")
        self._write("root.py", "x = 1\n")

        tree_hash = self.merkle.snapshot()
        entries = self.merkle.get_tree_entries(tree_hash)

        for rel_path in entries:
            self.assertNotIn("\\", rel_path)
        self.assertIn("dir1/dir2/unicode_café.txt", entries)

        # Verify canonical JSON serialization matches specification exactly.
        expected_pairs = sorted([list(item) for item in entries.items()])
        expected_json = json.dumps(expected_pairs, separators=(",", ":"))
        expected_hash = hashlib.sha256(expected_json.encode("utf-8")).hexdigest()
        self.assertEqual(tree_hash, expected_hash)

        # Second independent workspace with identical files must yield exact same tree_hash.
        with tempfile.TemporaryDirectory() as tmp2:
            ws2 = Path(tmp2)
            (ws2 / "dir1" / "dir2").mkdir(parents=True)
            (ws2 / "dir1" / "dir2" / "unicode_café.txt").write_text(
                "hello 🌍\n", encoding="utf-8"
            )
            (ws2 / "root.py").write_text("x = 1\n", encoding="utf-8")
            with WorkspaceMerkle(ws2) as merkle2:
                self.assertEqual(merkle2.snapshot(), tree_hash)

    def test_restore_tree_adds_modifies_deletes_and_handles_type_swaps(self) -> None:
        self._write(".waymarkignore", "ignored_dir/\n")
        self._write("ignored_dir/keep.txt", "do not delete ignored files")
        keep_path = self._write("unchanged.txt", "same forever\n")
        self._write("edit_me.txt", "version 1\n")
        self._write("remove_later.txt", "bye\n")
        self._write("swap_name", "i was a file\n")

        tree_v1 = self.merkle.snapshot()
        keep_mtime_before = keep_path.stat().st_mtime_ns

        # Mutate workspace heavily for v2:
        self._write("edit_me.txt", "version 2\n")
        (self.workspace / "remove_later.txt").unlink()
        self._write("deep/nested/new_file.txt", "new\n")
        (self.workspace / "swap_name").unlink()
        self._write("swap_name/inside.txt", "now inside a directory\n")

        tree_v2 = self.merkle.snapshot()
        self.assertNotEqual(tree_v1, tree_v2)

        # Make edit_me.txt read-only (Windows 0o444 check) before restoring v1.
        os.chmod(self.workspace / "edit_me.txt", 0o444)

        # Restore back to v1: unchanged.txt must NOT be rewritten!
        result = self.merkle.restore_tree(tree_v1)
        self.assertEqual(result["unchanged"], 2)  # .waymarkignore and unchanged.txt
        self.assertEqual(keep_path.stat().st_mtime_ns, keep_mtime_before)
        self.assertEqual(
            (self.workspace / "edit_me.txt").read_text(encoding="utf-8"),
            "version 1\n",
        )
        self.assertEqual(
            (self.workspace / "remove_later.txt").read_text(encoding="utf-8"),
            "bye\n",
        )
        self.assertEqual(
            (self.workspace / "swap_name").read_text(encoding="utf-8"),
            "i was a file\n",
        )
        self.assertFalse((self.workspace / "deep").exists())
        self.assertTrue((self.workspace / "ignored_dir" / "keep.txt").is_file())

        # stat_cache must be warm immediately after restore_tree!
        warm_stats = self.merkle.snapshot_with_stats()
        self.assertEqual(warm_stats.tree_hash, tree_v1)
        self.assertEqual(warm_stats.cache_misses, 0)

        # Restore forward to v2:
        self.merkle.restore_tree(tree_v2)
        self.assertEqual(
            (self.workspace / "swap_name" / "inside.txt").read_text(encoding="utf-8"),
            "now inside a directory\n",
        )
        self.assertEqual(self.merkle.snapshot(), tree_v2)

    def test_restore_unknown_tree_raises(self) -> None:
        with self.assertRaises(TreeNotFoundError):
            self.merkle.restore_tree("a" * 64)

    def test_diff_trees_unified_text_and_binary(self) -> None:
        self._write("unchanged.txt", "same\n")
        self._write("removed.txt", "old line\n")
        self._write("modified.txt", "line 1\nline 2\n")
        self._write("image.bin", b"\x89PNG\r\n\x1a\n\x00\x01")
        tree_a = self.merkle.snapshot()

        (self.workspace / "removed.txt").unlink()
        self._write("modified.txt", "line 1\nline TWO\nline 3\n")
        self._write("added.txt", "fresh file\n")
        self._write("image.bin", b"\x89PNG\r\n\x1a\n\x00\x02")
        tree_b = self.merkle.snapshot()

        diff = self.merkle.diff_trees(tree_a, tree_b)
        self.assertEqual(diff["added"], ["added.txt"])
        self.assertEqual(diff["removed"], ["removed.txt"])
        self.assertEqual(diff["modified"], ["image.bin", "modified.txt"])
        self.assertEqual(diff["binary"], ["image.bin"])

        self.assertIn("-line 2", diff["diffs"]["modified.txt"])
        self.assertIn("+line TWO", diff["diffs"]["modified.txt"])
        self.assertIn("+fresh file", diff["diffs"]["added.txt"])
        self.assertIn("-old line", diff["diffs"]["removed.txt"])
        self.assertNotIn("image.bin", diff["diffs"])

    def test_bucketed_index_delta_tree_canonical_hash_large_workspace(self) -> None:
        # Build a >2048-entry base tree directly to exercise delta tree storage & bucketed SHA-256.
        base_entries = {
            f"pkg_{i // 100:02d}/file_{i:04d}.py": ("a" * 64) for i in range(2200)
        }
        edit_path = self._write("pkg_05/file_0550.py", b"before\n")
        base_entries["pkg_05/file_0550.py"] = self.merkle.cas.put_bytes(b"before\n")
        base_json = json.dumps(sorted(base_entries.items()), separators=(",", ":"))
        base_hash = hashlib.sha256(base_json.encode("utf-8")).hexdigest()
        with self.merkle.conn:
            self.merkle.conn.execute(
                "INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at) VALUES (?, ?, 0.0);",
                (base_hash, base_json),
            )

        edit_path.write_bytes(b"after\n")
        new_path = self._write("pkg_05/unicode_café_new.py", b"new\n")
        new_hash = self.merkle.snapshot_paths(
            ["pkg_05/file_0550.py", "pkg_05/unicode_café_new.py"],
            base_tree_hash=base_hash,
        )

        # Verify delta row is compact JSON dict and reconstructs to exact canonical hash.
        stored_raw = json.loads(
            self.merkle.conn.execute(
                "SELECT entries_json FROM trees WHERE tree_hash = ?;", (new_hash,)
            ).fetchone()[0]
        )
        self.assertIsInstance(stored_raw, dict)
        self.assertEqual(stored_raw["base"], base_hash)

        self.merkle.invalidate_tree_cache()
        reconstructed = self.merkle.get_tree_entries(new_hash)
        expected_entries = dict(base_entries)
        expected_entries["pkg_05/file_0550.py"] = hashlib.sha256(b"after\n").hexdigest()
        expected_entries["pkg_05/unicode_café_new.py"] = hashlib.sha256(b"new\n").hexdigest()
        self.assertEqual(reconstructed, expected_entries)

        expected_hash = hashlib.sha256(
            json.dumps(sorted(expected_entries.items()), separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(new_hash, expected_hash)
        self.assertTrue(new_path.is_file())


if __name__ == "__main__":
    unittest.main()
