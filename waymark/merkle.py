"""Stat-cached workspace Merkle tree snapshot, diff, and atomic restore engine."""

from __future__ import annotations

import bisect
import contextlib
import difflib
import hashlib
import itertools
import json
import os
import re
import sqlite3
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from waymark.cas import (
    ContentAddressableStore,
    ObjectNotFoundError,
    WaymarkStorageError,
    atomic_write_bytes,
    safe_unlink,
)

DEFAULT_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
_HARD_IGNORED_NAMES = frozenset({".git", ".waymark"})


class _BucketedTreeIndex:
    """In-memory sorted bucket index for O(B) incremental canonical SHA-256 hashing."""

    _BUCKET_SIZE = 512
    _MAX_BUCKET = 1024

    def __init__(self, entries: dict[str, str]) -> None:
        self.entries = dict(entries)
        self.bucket_heads: list[str] = []
        self.buckets_keys: list[list[str]] = []
        self.buckets_items: list[list[tuple[str, str]]] = []
        self.bucket_bytes: list[bytes] = []

        sorted_items = sorted(self.entries.items())
        for start in range(0, len(sorted_items), self._BUCKET_SIZE):
            chunk = sorted_items[start : start + self._BUCKET_SIZE]
            self.bucket_heads.append(chunk[0][0])
            self.buckets_keys.append([k for k, _ in chunk])
            self.buckets_items.append(list(chunk))
            self.bucket_bytes.append(self._encode_chunk(chunk))

    @staticmethod
    def _encode_chunk(chunk: Sequence[tuple[str, str]]) -> bytes:
        return json.dumps(chunk, separators=(",", ":")).encode("utf-8")[1:-1]

    def upsert(self, rel_posix: str, blob_sha256: str) -> None:
        self.entries[rel_posix] = blob_sha256
        pair = (rel_posix, blob_sha256)
        if not self.buckets_keys:
            self.bucket_heads.append(rel_posix)
            self.buckets_keys.append([rel_posix])
            self.buckets_items.append([pair])
            self.bucket_bytes.append(self._encode_chunk([pair]))
            return

        bi = bisect.bisect_right(self.bucket_heads, rel_posix) - 1
        if bi < 0:
            bi = 0
        keys = self.buckets_keys[bi]
        items = self.buckets_items[bi]
        pos = bisect.bisect_left(keys, rel_posix)

        if pos < len(keys) and keys[pos] == rel_posix:
            items[pos] = pair
            self.bucket_bytes[bi] = self._encode_chunk(items)
            return

        keys.insert(pos, rel_posix)
        items.insert(pos, pair)
        self.bucket_heads[bi] = keys[0]

        if len(keys) > self._MAX_BUCKET:
            mid = len(keys) // 2
            left_keys, right_keys = keys[:mid], keys[mid:]
            left_items, right_items = items[:mid], items[mid:]
            self.buckets_keys[bi] = left_keys
            self.buckets_items[bi] = left_items
            self.bucket_heads[bi] = left_keys[0]
            self.bucket_bytes[bi] = self._encode_chunk(left_items)

            self.buckets_keys.insert(bi + 1, right_keys)
            self.buckets_items.insert(bi + 1, right_items)
            self.bucket_heads.insert(bi + 1, right_keys[0])
            self.bucket_bytes.insert(bi + 1, self._encode_chunk(right_items))
        else:
            self.bucket_bytes[bi] = self._encode_chunk(items)

    def delete(self, rel_posix: str) -> None:
        if rel_posix not in self.entries:
            return
        del self.entries[rel_posix]
        bi = bisect.bisect_right(self.bucket_heads, rel_posix) - 1
        if bi < 0:
            return
        keys = self.buckets_keys[bi]
        items = self.buckets_items[bi]
        pos = bisect.bisect_left(keys, rel_posix)
        if pos >= len(keys) or keys[pos] != rel_posix:
            return
        del keys[pos]
        del items[pos]
        if not keys:
            del self.bucket_heads[bi]
            del self.buckets_keys[bi]
            del self.buckets_items[bi]
            del self.bucket_bytes[bi]
        else:
            self.bucket_heads[bi] = keys[0]
            self.bucket_bytes[bi] = self._encode_chunk(items)

    def compute_hash(self) -> str:
        hasher = hashlib.sha256(b"[")
        for idx, chunk_bytes in enumerate(self.bucket_bytes):
            if idx > 0:
                hasher.update(b",")
            hasher.update(chunk_bytes)
        hasher.update(b"]")
        return hasher.hexdigest()


class TreeNotFoundError(WaymarkStorageError, KeyError):
    """Raised when a requested tree hash does not exist in the trees table."""


@dataclass(frozen=True)
class SnapshotStats:
    """Telemetry captured during a workspace Merkle snapshot."""

    tree_hash: str
    total_files: int
    cache_hits: int
    cache_misses: int
    skipped_files: int
    warnings: list[str] = field(default_factory=list)
    duration_ms: int = 0


@dataclass(frozen=True)
class _IgnoreRule:
    """Compiled ignore rule parsed from `.waymarkignore` / `.gitignore`."""

    raw: str
    negated: bool
    dir_only: bool
    anchored: bool
    regex: re.Pattern[str]
    dir_all_regex: re.Pattern[str] | None = None


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX gitignore-style glob pattern into a compiled anchored regex."""
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # Handle `**/`, `/**`, or standalone `**`
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                    continue
                if i > 0 and pattern[i - 1] == "/":
                    out.append(".*")
                    i += 2
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                elif body.startswith("^"):
                    body = r"\^" + body[1:]
                body = body.replace("\\", "\\\\")
                out.append(f"[{body}]")
                i = j + 1
        elif ch == "\\":
            if i + 1 < n:
                out.append(re.escape(pattern[i + 1]))
                i += 2
            else:
                out.append(r"\\")
                i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _parse_ignore_line(line: str) -> _IgnoreRule | None:
    """Parse one line from `.waymarkignore` into an `_IgnoreRule`, or None if blank/comment."""
    stripped = line.rstrip("\r\n")
    if not stripped or stripped.lstrip().startswith("#"):
        return None

    # Strip unescaped trailing whitespace
    while stripped.endswith(" ") and not stripped.endswith("\\ "):
        stripped = stripped[:-1]
    if not stripped:
        return None

    negated = False
    if stripped.startswith("!"):
        negated = True
        stripped = stripped[1:]
    elif stripped.startswith(r"\!"):
        stripped = stripped[1:]
    elif stripped.startswith(r"\#"):
        stripped = stripped[1:]

    stripped = stripped.replace("\\", "/")
    if not stripped:
        return None

    dir_only = stripped.endswith("/")
    if dir_only:
        stripped = stripped.rstrip("/")
    if not stripped:
        return None

    anchored = stripped.startswith("/")
    if anchored:
        stripped = stripped.lstrip("/")
    elif "/" in stripped:
        anchored = True

    dir_all_regex: re.Pattern[str] | None = None
    if not dir_only and stripped.endswith("/**"):
        prefix_pat = stripped[:-3]
        if prefix_pat:
            dir_all_regex = _glob_to_regex(prefix_pat)

    return _IgnoreRule(
        raw=line.strip(),
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
        regex=_glob_to_regex(stripped),
        dir_all_regex=dir_all_regex,
    )


class IgnoreMatcher:
    """Cross-platform `.waymarkignore` matcher with hard-enforced `.git` and `.waymark` ignores."""

    def __init__(self, patterns: Sequence[str] = ()) -> None:
        """Compile ignore rules from *patterns*."""
        self.rules: list[_IgnoreRule] = []
        for line in patterns:
            rule = _parse_ignore_line(line)
            if rule is not None:
                self.rules.append(rule)

    @classmethod
    def from_file(
        cls,
        ignore_file: Path | None,
        extra_patterns: Sequence[str] = (),
    ) -> IgnoreMatcher:
        """Load rules from *ignore_file* if it exists, appending *extra_patterns*."""
        lines: list[str] = []
        if ignore_file is not None and ignore_file.is_file():
            text = ignore_file.read_text(encoding="utf-8")
            lines.extend(text.splitlines())
        lines.extend(extra_patterns)
        return cls(lines)

    @staticmethod
    def _is_hard_ignored(rel_posix: str) -> bool:
        parts = rel_posix.split("/")
        return any(part in _HARD_IGNORED_NAMES for part in parts if part)

    @staticmethod
    def _rule_matches_path(rule: _IgnoreRule, rel_posix: str, is_dir: bool) -> bool:
        parts = rel_posix.split("/")
        if rule.dir_only:
            # A dir-only rule matches the directory itself or any file inside a matching dir.
            candidate_dirs = parts if is_dir else parts[:-1]
            if not candidate_dirs:
                return False
            if rule.anchored:
                prefix = ""
                for segment in candidate_dirs:
                    prefix = f"{prefix}/{segment}" if prefix else segment
                    if rule.regex.match(prefix):
                        return True
                return False
            return any(rule.regex.match(segment) for segment in candidate_dirs)

        if rule.anchored:
            if (
                is_dir
                and rule.dir_all_regex is not None
                and rule.dir_all_regex.match(rel_posix)
            ):
                return True
            if rule.regex.match(rel_posix):
                return True
            # If rule matched an ancestor directory (e.g. `build/out`), files inside are ignored.
            prefix = ""
            for segment in parts[:-1]:
                prefix = f"{prefix}/{segment}" if prefix else segment
                if rule.regex.match(prefix):
                    return True
            return False

        # Unanchored pattern: match basename or any ancestor directory name
        return any(rule.regex.match(segment) for segment in parts)

    def is_ignored(self, rel_posix: str, is_dir: bool = False) -> bool:
        """Return True if *rel_posix* (POSIX relative path) should be ignored."""
        normalized = rel_posix.strip("/")
        if not normalized:
            return False
        if self._is_hard_ignored(normalized):
            return True

        ignored = False
        for rule in self.rules:
            if self._rule_matches_path(rule, normalized, is_dir=is_dir):
                ignored = not rule.negated
        return ignored


_SAVEPOINT_COUNTER = itertools.count(1)


@contextlib.contextmanager
def sqlite_tx(
    conn: sqlite3.Connection, *, immediate: bool = False
) -> Iterator[None]:
    """Run a SQLite transaction (using `BEGIN IMMEDIATE` when requested) or nested savepoint."""
    if conn.in_transaction:
        sp_name = f"waymark_sp_{next(_SAVEPOINT_COUNTER)}"
        conn.execute(f"SAVEPOINT {sp_name};")
        try:
            yield
        except BaseException:
            conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name};")
            conn.execute(f"RELEASE SAVEPOINT {sp_name};")
            raise
        conn.execute(f"RELEASE SAVEPOINT {sp_name};")
        return

    conn.execute("BEGIN IMMEDIATE;" if immediate else "BEGIN;")
    try:
        yield
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    if conn.in_transaction:
        conn.commit()


def open_waymark_db(
    db_path: Path | str,
    *,
    timeout: float = 5.0,
    check_same_thread: bool = True,
) -> sqlite3.Connection:
    """Open the Waymark SQLite database configured with WAL mode, busy_timeout, and foreign keys."""
    db_str = str(db_path)
    if db_str != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    busy_ms = max(0, int(round(float(timeout) * 1000)))
    conn = sqlite3.connect(
        db_str,
        timeout=float(timeout),
        check_same_thread=check_same_thread,
    )
    conn.execute(f"PRAGMA busy_timeout={busy_ms};")
    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
    if mode_row is None or str(mode_row[0]).lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


class WorkspaceMerkle:
    """Content-addressed workspace Merkle snapshot, diff, and atomic restore engine."""

    def __init__(
        self,
        workspace_root: Path | str,
        cas: ContentAddressableStore | None = None,
        db_path: Path | str | None = None,
        conn: sqlite3.Connection | None = None,
        max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
        ignore_file: Path | str | None = None,
        extra_ignore_patterns: Sequence[str] = (),
    ) -> None:
        """Initialize the workspace Merkle engine."""
        self.workspace_root = Path(workspace_root)
        self._workspace_resolved = self.workspace_root.resolve()
        self.waymark_dir = self.workspace_root / ".waymark"

        self.cas = (
            cas
            if cas is not None
            else ContentAddressableStore.from_waymark_dir(self.waymark_dir)
        )
        self.max_file_size_bytes = max_file_size_bytes
        self.ignore_file = (
            Path(ignore_file)
            if ignore_file is not None
            else self.workspace_root / ".waymarkignore"
        )
        self.extra_ignore_patterns = tuple(extra_ignore_patterns)

        self._owns_conn = conn is None
        if conn is not None:
            self.conn = conn
        else:
            target_db = (
                Path(db_path) if db_path is not None else self.waymark_dir / "waymark.db"
            )
            self.conn = open_waymark_db(target_db)

        self._init_schema()
        self.last_stats: SnapshotStats | None = None
        self.last_warnings: list[str] = []
        self._active_tree_hash: str | None = None
        self._active_tree_entries: dict[str, str] | None = None
        self._active_tree_index: _BucketedTreeIndex | None = None

    def _init_schema(self) -> None:
        existing = {
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('stat_cache', 'trees');"
            ).fetchall()
        }
        if len(existing) == 2:
            return
        with sqlite_tx(self.conn):
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stat_cache (
                    rel_path TEXT PRIMARY KEY,
                    mtime_ns INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    blob_sha256 TEXT NOT NULL
                );
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trees (
                    tree_hash TEXT PRIMARY KEY,
                    entries_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        """Close the underlying SQLite connection if owned by this instance."""
        if self._owns_conn and self.conn is not None:
            self.conn.close()
            self._owns_conn = False

    def __enter__(self) -> WorkspaceMerkle:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _load_ignore_matcher(self) -> IgnoreMatcher:
        lines: list[str] = []
        gitignore_file = self.workspace_root / ".gitignore"
        if gitignore_file.is_file() and gitignore_file != self.ignore_file:
            lines.extend(
                gitignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
            )
        if self.ignore_file is not None and self.ignore_file.is_file():
            lines.extend(
                self.ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
            )
        lines.extend(self.extra_ignore_patterns)
        return IgnoreMatcher(lines)

    def invalidate_tree_cache(self) -> None:
        """Clear the in-memory cached HEAD tree mapping."""
        self._active_tree_hash = None
        self._active_tree_entries = None
        self._active_tree_index = None

    def _set_tree_cache(
        self,
        tree_hash: str,
        entries: dict[str, str],
        *,
        index: _BucketedTreeIndex | None = None,
    ) -> None:
        """Store the active tree mapping (and optional incremental index) in memory."""
        self._active_tree_hash = tree_hash
        self._active_tree_entries = dict(entries) if index is None else index.entries
        self._active_tree_index = index

    def _get_head_tree_hash(self) -> str | None:
        """Return HEAD's `post_tree_hash` from SQLite if recorded, else None."""
        try:
            row = self.conn.execute(
                """
                SELECT n.post_tree_hash
                FROM meta m
                JOIN nodes n ON n.node_id = CAST(m.value AS INTEGER)
                WHERE m.key = 'head_node_id' AND m.value IS NOT NULL;
                """
            ).fetchone()
        except sqlite3.OperationalError:
            return None
        if row is None or not row[0]:
            return None
        return str(row[0])

    @staticmethod
    def _format_size_limit(limit_bytes: int) -> str:
        """Format a byte threshold compactly (e.g. `10MB`, `512KB`, `64B`)."""
        if limit_bytes >= 1024 * 1024 and limit_bytes % (1024 * 1024) == 0:
            return f"{limit_bytes // (1024 * 1024)}MB"
        if limit_bytes >= 1024 and limit_bytes % 1024 == 0:
            return f"{limit_bytes // 1024}KB"
        return f"{limit_bytes}B"

    @staticmethod
    def _read_file_bytes(path: Path) -> bytes:
        """Read raw bytes from *path*."""
        return path.read_bytes()

    def _resolve_workspace_relpath(
        self, rel_posix: str, resolved_parent_cache: dict[Path, bool] | None = None
    ) -> Path:
        """Validate and resolve a POSIX relative path strictly inside `workspace_root`."""
        if (
            not rel_posix
            or rel_posix.startswith("/")
            or "\\" in rel_posix
            or ":" in rel_posix
        ):
            raise ValueError(f"Invalid relative tree path: {rel_posix!r}")
        parts = rel_posix.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"Unsafe relative tree path: {rel_posix!r}")

        candidate = self.workspace_root.joinpath(*parts)
        parent = candidate.parent
        if resolved_parent_cache is not None and parent in resolved_parent_cache:
            is_safe = resolved_parent_cache[parent]
        else:
            is_safe = parent.resolve().is_relative_to(self._workspace_resolved)
            if resolved_parent_cache is not None:
                resolved_parent_cache[parent] = is_safe
        if not is_safe:
            raise WaymarkStorageError(
                f"Tree path escapes workspace root: {rel_posix!r}"
            )
        return candidate

    def _load_stat_cache_map(self) -> dict[str, tuple[int, int, str]]:
        rows = self.conn.execute(
            "SELECT rel_path, mtime_ns, size_bytes, blob_sha256 FROM stat_cache;"
        ).fetchall()
        return {
            str(rel_path): (int(mtime_ns), int(size_bytes), str(blob_sha256))
            for rel_path, mtime_ns, size_bytes, blob_sha256 in rows
        }

    def get_stat_cache(self) -> dict[str, tuple[int, int, str]]:
        """Return a copy of the current `stat_cache` table keyed by POSIX relative path."""
        return self._load_stat_cache_map()

    def _iter_tracked_disk_files(
        self,
        matcher: IgnoreMatcher,
        warnings: list[str] | None = None,
        *,
        verbose: bool = False,
    ) -> list[tuple[str, os.DirEntry[str]]]:
        """Walk `workspace_root` with `os.scandir` without following symlinks."""
        results: list[tuple[str, os.DirEntry[str]]] = []
        skipped_count = 0
        stack: list[tuple[Path, str]] = [(self.workspace_root, "")]

        while stack:
            current_dir, prefix = stack.pop()
            with os.scandir(current_dir) as it:
                for entry in it:
                    rel_posix = f"{prefix}/{entry.name}" if prefix else entry.name
                    if entry.is_symlink():
                        if not matcher.is_ignored(rel_posix, is_dir=False):
                            skipped_count += 1
                            if warnings is not None and verbose:
                                warnings.append(f"Skipped symlink: {rel_posix}")
                        continue

                    if entry.is_dir(follow_symlinks=False):
                        if matcher.is_ignored(rel_posix, is_dir=True):
                            continue
                        stack.append((Path(entry.path), rel_posix))
                        continue

                    if entry.is_file(follow_symlinks=False):
                        if matcher.is_ignored(rel_posix, is_dir=False):
                            continue
                        results.append((rel_posix, entry))

        self._last_symlink_skips = skipped_count
        return results

    def snapshot_with_stats(self, *, verbose: bool = False) -> SnapshotStats:
        """Scan the workspace, update CAS + `stat_cache`, persist tree, and return stats."""
        t0 = time.perf_counter()
        matcher = self._load_ignore_matcher()
        cached_rows = self._load_stat_cache_map()
        existing_objects = set(self.cas.list_objects())
        warnings: list[str] = []

        self._last_symlink_skips = 0
        disk_entries = self._iter_tracked_disk_files(
            matcher, warnings=warnings, verbose=verbose
        )
        symlink_skips = self._last_symlink_skips
        skipped_files = symlink_skips
        oversized_skips = 0

        entries: list[list[str]] = []
        entries_map: dict[str, str] = {}
        seen_paths: set[str] = set()
        upserts: list[tuple[str, int, int, str]] = []
        cache_hits = 0
        cache_misses = 0

        for rel_posix, entry in disk_entries:
            st = entry.stat(follow_symlinks=False)
            mtime_ns = int(st.st_mtime_ns)
            size_bytes = int(st.st_size)

            if size_bytes > self.max_file_size_bytes:
                skipped_files += 1
                oversized_skips += 1
                if verbose:
                    warnings.append(
                        f"Skipped oversized file ({size_bytes} > {self.max_file_size_bytes} bytes): {rel_posix}"
                    )
                continue

            seen_paths.add(rel_posix)
            cached = cached_rows.get(rel_posix)
            if (
                cached is not None
                and cached[0] == mtime_ns
                and cached[1] == size_bytes
                and cached[2] in existing_objects
            ):
                blob_sha256 = cached[2]
                cache_hits += 1
            else:
                data = self._read_file_bytes(Path(entry.path))
                blob_sha256 = self.cas.put_bytes(data)
                existing_objects.add(blob_sha256)
                upserts.append((rel_posix, mtime_ns, size_bytes, blob_sha256))
                cache_misses += 1

            entries.append([rel_posix, blob_sha256])
            entries_map[rel_posix] = blob_sha256

        if not verbose:
            if symlink_skips > 0:
                warnings.append(f"Skipped {symlink_skips} symlink(s)")
            if oversized_skips > 0:
                limit_label = self._format_size_limit(self.max_file_size_bytes)
                warnings.append(
                    f"Skipped {oversized_skips} oversized file(s) (>{limit_label})"
                )

        entries.sort(key=lambda item: item[0])
        entries_json = json.dumps(entries, separators=(",", ":"))
        tree_hash = hashlib.sha256(entries_json.encode("utf-8")).hexdigest()

        deleted_paths = [
            (rel_path,) for rel_path in cached_rows if rel_path not in seen_paths
        ]

        with sqlite_tx(self.conn):
            if upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, mtime_ns, size_bytes, blob_sha256)
                    VALUES (?, ?, ?, ?);
                    """,
                    upserts,
                )
            if deleted_paths:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    deleted_paths,
                )
            self.conn.execute(
                """
                INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                VALUES (?, ?, ?);
                """,
                (tree_hash, entries_json, time.time()),
            )

        self._set_tree_cache(tree_hash, entries_map)
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        stats = SnapshotStats(
            tree_hash=tree_hash,
            total_files=len(entries),
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            skipped_files=skipped_files,
            warnings=warnings,
            duration_ms=duration_ms,
        )
        self.last_stats = stats
        self.last_warnings = list(warnings)
        return stats

    def snapshot_paths(
        self,
        paths: Iterable[str],
        *,
        base_tree_hash: str | None = None,
        allow_empty_base: bool = False,
    ) -> str:
        """Incrementally stat/hash only *paths* against the cached HEAD tree and persist."""
        base_hash = (
            base_tree_hash
            if base_tree_hash is not None
            else (self._get_head_tree_hash() or self._active_tree_hash)
        )
        if base_hash is None:
            if not allow_empty_base:
                return self.snapshot()
            base_entries: dict[str, str] = {}
        elif self._active_tree_hash == base_hash and self._active_tree_entries is not None:
            base_entries = self._active_tree_entries
        else:
            base_entries = self.get_tree_entries(base_hash)

        normalized_paths: list[str] = []
        seen_targets: set[str] = set()
        for raw in paths:
            norm = raw.replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            if norm not in seen_targets:
                seen_targets.add(norm)
                normalized_paths.append(norm)

        if not normalized_paths:
            if base_hash is not None:
                if self._active_tree_hash != base_hash:
                    self._set_tree_cache(base_hash, base_entries)
                return base_hash
            entries_json = "[]"
            tree_hash = hashlib.sha256(entries_json.encode("utf-8")).hexdigest()
            with sqlite_tx(self.conn):
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                    VALUES (?, ?, ?);
                    """,
                    (tree_hash, entries_json, time.time()),
                )
            self._set_tree_cache(tree_hash, {})
            return tree_hash

        matcher = self._load_ignore_matcher()
        stat_upserts: list[tuple[str, int, int, str]] = []
        stat_deletes: list[tuple[str,]] = []
        delta_upserts: list[list[str]] = []
        delta_deletes: list[str] = []
        tree_changed = base_hash is None

        for rel_posix in normalized_paths:
            disk_path = self._resolve_workspace_relpath(rel_posix)
            old_sha = base_entries.get(rel_posix)

            if matcher.is_ignored(rel_posix, is_dir=False):
                if old_sha is not None:
                    delta_deletes.append(rel_posix)
                    tree_changed = True
                stat_deletes.append((rel_posix,))
                continue

            try:
                st = os.lstat(disk_path)
            except FileNotFoundError:
                if old_sha is not None:
                    delta_deletes.append(rel_posix)
                    tree_changed = True
                stat_deletes.append((rel_posix,))
                continue

            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                if old_sha is not None:
                    delta_deletes.append(rel_posix)
                    tree_changed = True
                stat_deletes.append((rel_posix,))
                continue

            size_bytes = int(st.st_size)
            mtime_ns = int(st.st_mtime_ns)
            if size_bytes > self.max_file_size_bytes:
                if old_sha is not None:
                    delta_deletes.append(rel_posix)
                    tree_changed = True
                stat_deletes.append((rel_posix,))
                continue

            cached_row = self.conn.execute(
                "SELECT mtime_ns, size_bytes, blob_sha256 FROM stat_cache WHERE rel_path = ?;",
                (rel_posix,),
            ).fetchone()
            if (
                cached_row is not None
                and int(cached_row[0]) == mtime_ns
                and int(cached_row[1]) == size_bytes
            ):
                blob_sha256 = str(cached_row[2])
            else:
                data = self._read_file_bytes(disk_path)
                blob_sha256 = self.cas.put_bytes(data)
                stat_upserts.append((rel_posix, mtime_ns, size_bytes, blob_sha256))

            if old_sha != blob_sha256:
                delta_upserts.append([rel_posix, blob_sha256])
                tree_changed = True

        if not tree_changed and base_hash is not None:
            if stat_upserts or stat_deletes:
                with sqlite_tx(self.conn):
                    if stat_upserts:
                        self.conn.executemany(
                            """
                            INSERT OR REPLACE INTO stat_cache
                                (rel_path, mtime_ns, size_bytes, blob_sha256)
                            VALUES (?, ?, ?, ?);
                            """,
                            stat_upserts,
                        )
                    if stat_deletes:
                        self.conn.executemany(
                            "DELETE FROM stat_cache WHERE rel_path = ?;",
                            stat_deletes,
                        )
            if self._active_tree_hash != base_hash:
                self._set_tree_cache(base_hash, base_entries)
            return base_hash

        if base_hash is not None and len(base_entries) > 2048:
            if self._active_tree_hash == base_hash and self._active_tree_index is not None:
                index = self._active_tree_index
            else:
                index = _BucketedTreeIndex(base_entries)
            for del_path in delta_deletes:
                index.delete(del_path)
            for up_path, up_sha in delta_upserts:
                index.upsert(up_path, up_sha)
            tree_hash = index.compute_hash()
            stored_json = json.dumps(
                {
                    "base": base_hash,
                    "upserts": delta_upserts,
                    "deletes": delta_deletes,
                },
                separators=(",", ":"),
            )
            with sqlite_tx(self.conn):
                if stat_upserts:
                    self.conn.executemany(
                        """
                        INSERT OR REPLACE INTO stat_cache
                            (rel_path, mtime_ns, size_bytes, blob_sha256)
                        VALUES (?, ?, ?, ?);
                        """,
                        stat_upserts,
                    )
                if stat_deletes:
                    self.conn.executemany(
                        "DELETE FROM stat_cache WHERE rel_path = ?;",
                        stat_deletes,
                    )
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                    VALUES (?, ?, ?);
                    """,
                    (tree_hash, stored_json, time.time()),
                )
            self._set_tree_cache(tree_hash, index.entries, index=index)
            return tree_hash

        entries = dict(base_entries)
        for del_path in delta_deletes:
            entries.pop(del_path, None)
        for up_path, up_sha in delta_upserts:
            entries[up_path] = up_sha

        entries_json = json.dumps(sorted(entries.items()), separators=(",", ":"))
        tree_hash = hashlib.sha256(entries_json.encode("utf-8")).hexdigest()

        with sqlite_tx(self.conn):
            if stat_upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, mtime_ns, size_bytes, blob_sha256)
                    VALUES (?, ?, ?, ?);
                    """,
                    stat_upserts,
                )
            if stat_deletes:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    stat_deletes,
                )
            self.conn.execute(
                """
                INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                VALUES (?, ?, ?);
                """,
                (tree_hash, entries_json, time.time()),
            )

        self._set_tree_cache(tree_hash, entries)
        return tree_hash

    def snapshot(self) -> str:
        """Capture a deterministic Merkle snapshot of the workspace and return `tree_hash`."""
        return self.snapshot_with_stats().tree_hash

    def get_tree_entries(self, tree_hash: str) -> dict[str, str]:
        """Return `{rel_path_posix: blob_sha256}` for *tree_hash*."""
        if self._active_tree_hash == tree_hash and self._active_tree_entries is not None:
            return dict(self._active_tree_entries)

        chain: list[dict[str, Any]] = []
        cursor_hash = tree_hash
        visited: set[str] = set()
        entries: dict[str, str] | None = None

        while True:
            if (
                self._active_tree_hash == cursor_hash
                and self._active_tree_entries is not None
            ):
                entries = dict(self._active_tree_entries)
                break
            if cursor_hash in visited:
                raise TreeNotFoundError(f"Cyclic tree delta chain at: {cursor_hash}")
            visited.add(cursor_hash)

            row = self.conn.execute(
                "SELECT entries_json FROM trees WHERE tree_hash = ?;",
                (cursor_hash,),
            ).fetchone()
            if row is None:
                raise TreeNotFoundError(f"Tree hash not found: {cursor_hash}")
            raw_entries = json.loads(row[0])
            if isinstance(raw_entries, list):
                entries = {str(path): str(sha) for path, sha in raw_entries}
                break
            if isinstance(raw_entries, dict) and "base" in raw_entries:
                chain.append(raw_entries)
                cursor_hash = str(raw_entries["base"])
                continue
            raise TreeNotFoundError(f"Invalid tree encoding for: {cursor_hash}")

        for delta in reversed(chain):
            for del_path in delta.get("deletes", ()):
                entries.pop(str(del_path), None)
            for up_path, up_sha in delta.get("upserts", ()):
                entries[str(up_path)] = str(up_sha)

        self._set_tree_cache(tree_hash, entries)
        return dict(entries)

    def _prune_empty_dirs(self, candidate_dirs: set[Path]) -> None:
        """Safely prune empty parent directories deepest-first."""
        for directory in sorted(
            candidate_dirs, key=lambda p: len(p.parts), reverse=True
        ):
            try:
                directory.rmdir()
            except OSError:
                pass

    def _collect_parent_dirs(self, file_path: Path, candidate_dirs: set[Path]) -> None:
        parent = file_path.parent
        while parent != self.workspace_root and parent.is_relative_to(
            self.workspace_root
        ):
            candidate_dirs.add(parent)
            parent = parent.parent

    def _restore_delta_from_base(
        self, tree_hash: str, base_tree_hash: str
    ) -> dict[str, Any]:
        """Fast O(changed) restore when disk is already verified at *base_tree_hash*."""
        target_entries = self.get_tree_entries(tree_hash)
        if base_tree_hash == tree_hash:
            return {
                "tree_hash": tree_hash,
                "written": [],
                "deleted": [],
                "unchanged": len(target_entries),
            }

        base_entries = self.get_tree_entries(base_tree_hash)
        parent_cache: dict[Path, bool] = {}

        to_delete: list[tuple[str, Path]] = []
        for rel_posix in base_entries:
            if rel_posix not in target_entries:
                to_delete.append(
                    (
                        rel_posix,
                        self._resolve_workspace_relpath(rel_posix, parent_cache),
                    )
                )

        to_write: list[tuple[str, Path, str]] = []
        checked_blobs: set[str] = set()
        for rel_posix, blob_sha in target_entries.items():
            if base_entries.get(rel_posix) == blob_sha:
                continue
            dest = self._resolve_workspace_relpath(rel_posix, parent_cache)
            if blob_sha not in checked_blobs:
                if not self.cas.exists(blob_sha):
                    raise ObjectNotFoundError(
                        f"Missing CAS blob {blob_sha} required for {rel_posix}"
                    )
                checked_blobs.add(blob_sha)
            to_write.append((rel_posix, dest, blob_sha))

        deleted_paths: list[str] = []
        candidate_empty_dirs: set[Path] = set()
        for rel_posix, file_path in to_delete:
            if safe_unlink(file_path):
                deleted_paths.append(rel_posix)
                self._collect_parent_dirs(file_path, candidate_empty_dirs)
        self._prune_empty_dirs(candidate_empty_dirs)

        written_paths: list[str] = []
        upserts: list[tuple[str, int, int, str]] = []
        for rel_posix, dest, target_sha in to_write:
            if dest.is_symlink():
                safe_unlink(dest)
            elif dest.is_dir():
                try:
                    dest.rmdir()
                except OSError as exc:
                    raise WaymarkStorageError(
                        f"Cannot replace non-empty directory with file at {rel_posix}: {exc}"
                    ) from exc

            data = self.cas.get_bytes(target_sha)
            atomic_write_bytes(dest, data)
            new_st = dest.stat()
            upserts.append(
                (rel_posix, int(new_st.st_mtime_ns), int(new_st.st_size), target_sha)
            )
            written_paths.append(rel_posix)

        with sqlite_tx(self.conn):
            if deleted_paths:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    [(p,) for p in deleted_paths],
                )
            if upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, mtime_ns, size_bytes, blob_sha256)
                    VALUES (?, ?, ?, ?);
                    """,
                    upserts,
                )

        self._set_tree_cache(tree_hash, target_entries)
        return {
            "tree_hash": tree_hash,
            "written": written_paths,
            "deleted": sorted(deleted_paths),
            "unchanged": len(target_entries) - len(written_paths),
        }

    def restore_tree(
        self, tree_hash: str, *, base_tree_hash: str | None = None
    ) -> dict[str, Any]:
        """Atomically restore the workspace to match *tree_hash*, updating `stat_cache`."""
        if base_tree_hash is not None:
            return self._restore_delta_from_base(tree_hash, base_tree_hash)

        target_entries = self.get_tree_entries(tree_hash)

        # Pre-validate all target paths and CAS blobs before mutating the workspace.
        resolved_targets: list[tuple[str, Path, str]] = []
        parent_cache: dict[Path, bool] = {}
        checked_blobs: set[str] = set()
        for rel_posix, blob_sha in target_entries.items():
            dest = self._resolve_workspace_relpath(rel_posix, parent_cache)
            if blob_sha not in checked_blobs:
                if not self.cas.exists(blob_sha):
                    raise ObjectNotFoundError(
                        f"Missing CAS blob {blob_sha} required for {rel_posix}"
                    )
                checked_blobs.add(blob_sha)
            resolved_targets.append((rel_posix, dest, blob_sha))

        matcher = self._load_ignore_matcher()
        cached_rows = self._load_stat_cache_map()
        disk_entries = self._iter_tracked_disk_files(matcher)
        disk_entry_map = {rel_posix: entry for rel_posix, entry in disk_entries}

        deleted_paths: list[str] = []
        candidate_empty_dirs: set[Path] = set()

        # Step 1: Delete tracked files on disk that are not in the target tree.
        for rel_posix, entry in disk_entries:
            if rel_posix in target_entries:
                continue
            file_path = Path(entry.path)
            if safe_unlink(file_path):
                deleted_paths.append(rel_posix)
                self._collect_parent_dirs(file_path, candidate_empty_dirs)

        # Step 2: Safely prune empty parent directories deepest-first.
        self._prune_empty_dirs(candidate_empty_dirs)

        # Step 3: Write/overwrite only files whose content SHA-256 differs from target.
        written_paths: list[str] = []
        unchanged_count = 0
        upserts: list[tuple[str, int, int, str]] = []

        for rel_posix, dest, target_sha in resolved_targets:
            disk_entry = disk_entry_map.get(rel_posix)
            if disk_entry is not None:
                st = disk_entry.stat(follow_symlinks=False)
                mtime_ns = int(st.st_mtime_ns)
                size_bytes = int(st.st_size)
                cached = cached_rows.get(rel_posix)
                if (
                    cached is not None
                    and cached[0] == mtime_ns
                    and cached[1] == size_bytes
                    and (
                        cached[2] in checked_blobs or self.cas.exists(cached[2])
                    )
                ):
                    current_sha = cached[2]
                else:
                    current_sha = hashlib.sha256(
                        self._read_file_bytes(dest)
                    ).hexdigest()

                if current_sha == target_sha:
                    unchanged_count += 1
                    if (
                        cached is None
                        or cached[0] != mtime_ns
                        or cached[1] != size_bytes
                        or cached[2] != target_sha
                    ):
                        upserts.append((rel_posix, mtime_ns, size_bytes, target_sha))
                    continue
            else:
                if dest.is_symlink():
                    safe_unlink(dest)
                elif dest.is_dir():
                    try:
                        dest.rmdir()
                    except OSError as exc:
                        raise WaymarkStorageError(
                            f"Cannot replace non-empty directory with file at {rel_posix}: {exc}"
                        ) from exc
                elif dest.is_file():
                    st = dest.stat()
                    mtime_ns = int(st.st_mtime_ns)
                    size_bytes = int(st.st_size)
                    current_sha = hashlib.sha256(
                        self._read_file_bytes(dest)
                    ).hexdigest()
                    if current_sha == target_sha:
                        unchanged_count += 1
                        upserts.append((rel_posix, mtime_ns, size_bytes, target_sha))
                        continue

            data = self.cas.get_bytes(target_sha)
            atomic_write_bytes(dest, data)
            new_st = dest.stat()
            upserts.append(
                (
                    rel_posix,
                    int(new_st.st_mtime_ns),
                    int(new_st.st_size),
                    target_sha,
                )
            )
            written_paths.append(rel_posix)

        # Step 4: Keep stat_cache synchronized with target tree.
        stale_cache_keys = [
            (rel_path,) for rel_path in cached_rows if rel_path not in target_entries
        ]
        with sqlite_tx(self.conn):
            if stale_cache_keys:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    stale_cache_keys,
                )
            if upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, mtime_ns, size_bytes, blob_sha256)
                    VALUES (?, ?, ?, ?);
                    """,
                    upserts,
                )

        self._set_tree_cache(tree_hash, target_entries)
        return {
            "tree_hash": tree_hash,
            "written": written_paths,
            "deleted": sorted(deleted_paths),
            "unchanged": unchanged_count,
        }

    def _decode_utf8_lines(self, blob_sha256: str) -> list[str] | None:
        """Decode a CAS blob as UTF-8 text lines, returning None for binary content."""
        data = self.cas.get_bytes(blob_sha256)
        if b"\x00" in data:
            return None
        try:
            return data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            return None

    @staticmethod
    def _matches_path_prefix(rel_posix: str, path_prefix: str | None) -> bool:
        """Return True if *rel_posix* matches *path_prefix* (or when *path_prefix* is None/empty)."""
        if not path_prefix:
            return True
        norm = path_prefix.replace("\\", "/").lstrip("/")
        while norm.startswith("./"):
            norm = norm[2:]
        clean = norm.rstrip("/")
        if not clean:
            return True
        return rel_posix == clean or rel_posix.startswith(clean + "/")

    def diff_trees(
        self,
        tree_a: str,
        tree_b: str,
        *,
        path_prefix: str | None = None,
    ) -> dict[str, Any]:
        """Compute structural changes and unified diffs between *tree_a* and *tree_b*."""
        entries_a = self.get_tree_entries(tree_a)
        entries_b = self.get_tree_entries(tree_b)

        added: list[str] = []
        removed: list[str] = []
        modified: list[str] = []
        diffs: dict[str, str] = {}
        binary: list[str] = []

        for rel_posix in sorted(set(entries_a) | set(entries_b)):
            if not self._matches_path_prefix(rel_posix, path_prefix):
                continue
            sha_a = entries_a.get(rel_posix)
            sha_b = entries_b.get(rel_posix)

            if sha_a is None and sha_b is not None:
                added.append(rel_posix)
                lines_b = self._decode_utf8_lines(sha_b)
                if lines_b is None:
                    binary.append(rel_posix)
                else:
                    diffs[rel_posix] = "\n".join(
                        difflib.unified_diff(
                            [],
                            lines_b,
                            fromfile="/dev/null",
                            tofile=f"b/{rel_posix}",
                            lineterm="",
                        )
                    )
            elif sha_a is not None and sha_b is None:
                removed.append(rel_posix)
                lines_a = self._decode_utf8_lines(sha_a)
                if lines_a is None:
                    binary.append(rel_posix)
                else:
                    diffs[rel_posix] = "\n".join(
                        difflib.unified_diff(
                            lines_a,
                            [],
                            fromfile=f"a/{rel_posix}",
                            tofile="/dev/null",
                            lineterm="",
                        )
                    )
            elif sha_a is not None and sha_b is not None and sha_a != sha_b:
                modified.append(rel_posix)
                lines_a = self._decode_utf8_lines(sha_a)
                lines_b = self._decode_utf8_lines(sha_b)
                if lines_a is None or lines_b is None:
                    binary.append(rel_posix)
                else:
                    diffs[rel_posix] = "\n".join(
                        difflib.unified_diff(
                            lines_a,
                            lines_b,
                            fromfile=f"a/{rel_posix}",
                            tofile=f"b/{rel_posix}",
                            lineterm="",
                        )
                    )

        return {
            "tree_a": tree_a,
            "tree_b": tree_b,
            "added": added,
            "removed": removed,
            "modified": modified,
            "diffs": diffs,
            "binary": binary,
        }


def format_tree_diff(diff: dict[str, Any], *, label: str = "workspace_delta") -> str:
    """Format a `diff_trees` payload as a compact change summary with unified diff hunks."""
    added = diff.get("added", [])
    removed = diff.get("removed", [])
    modified = diff.get("modified", [])
    binary = diff.get("binary", [])
    diffs = diff.get("diffs", {})

    lines: list[str] = [
        f"[waymark:{label} added={len(added)} modified={len(modified)} removed={len(removed)}]"
    ]
    if added:
        lines.append(f"Added: {', '.join(added)}")
    if removed:
        lines.append(f"Removed: {', '.join(removed)}")
    if modified:
        lines.append(f"Modified: {', '.join(modified)}")
    if binary:
        lines.append(f"Binary: {', '.join(binary)}")
    for rel_path in sorted(diffs):
        patch = diffs[rel_path]
        if patch:
            lines.append(patch)
    return "\n".join(lines)
