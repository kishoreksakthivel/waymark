"""Stat-cached workspace Merkle tree snapshot, diff, and atomic restore engine."""

from __future__ import annotations

import bisect
import contextlib
import difflib
import fnmatch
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
BUILTIN_DEFAULT_IGNORES: tuple[str, ...] = (".git/", ".waymark/", "build/", ".gradle/")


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
    pattern: str
    regex: re.Pattern[str]
    dir_all_regex: re.Pattern[str] | None = None
    has_globstar: bool = False


def _glob_to_regex_body(pattern: str) -> str:
    """Convert a POSIX gitignore-style glob pattern into an unanchored regex body."""
    out: list[str] = []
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
    return "".join(out)


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX gitignore-style glob pattern into a compiled anchored regex."""
    return re.compile(f"^{_glob_to_regex_body(pattern)}$")


def _parse_ignore_line(line: str) -> _IgnoreRule | None:
    """Parse one line from `.waymarkignore` / `.gitignore` into an `_IgnoreRule`, or None."""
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
        pattern=stripped,
        regex=_glob_to_regex(stripped),
        dir_all_regex=dir_all_regex,
        has_globstar="**" in stripped,
    )


_GLOB_META_CHARS = frozenset("*?[\\")


class _PositiveUnanchoredBatch:
    """Fast O(1)/single-regex evaluator for contiguous positive unanchored ignore rules."""

    def __init__(self, rules: Sequence[_IgnoreRule]) -> None:
        dir_exact: set[str] = set()
        any_exact: set[str] = set()
        any_suffixes: list[str] = []
        dir_wild_bodies: list[str] = []
        any_wild_bodies: list[str] = []

        for rule in rules:
            pat = rule.pattern
            has_meta = any(ch in _GLOB_META_CHARS for ch in pat)
            if not has_meta:
                if rule.dir_only:
                    dir_exact.add(pat)
                else:
                    any_exact.add(pat)
            elif (
                not rule.dir_only
                and pat.startswith("*.")
                and not any(ch in _GLOB_META_CHARS for ch in pat[2:])
            ):
                any_suffixes.append(pat[1:])
            else:
                body = _glob_to_regex_body(pat)
                if rule.dir_only:
                    dir_wild_bodies.append(body)
                else:
                    any_wild_bodies.append(body)

        self.dir_exact = frozenset(dir_exact)
        self.any_exact = frozenset(any_exact)
        self.any_suffixes = tuple(any_suffixes)
        self.dir_wild_re = (
            re.compile(f"^(?:{'|'.join(dir_wild_bodies)})$")
            if dir_wild_bodies
            else None
        )
        self.any_wild_re = (
            re.compile(f"^(?:{'|'.join(any_wild_bodies)})$")
            if any_wild_bodies
            else None
        )

    def matches_name(self, name: str, is_dir: bool) -> bool:
        if name in self.any_exact:
            return True
        if is_dir and name in self.dir_exact:
            return True
        if self.any_suffixes and name.endswith(self.any_suffixes):
            return True
        if self.any_wild_re is not None and self.any_wild_re.match(name) is not None:
            return True
        if is_dir and self.dir_wild_re is not None and self.dir_wild_re.match(name) is not None:
            return True
        return False


class _IgnoreScope:
    """Directory-scoped ignore rule evaluator using `fnmatch` and compiled fast batches."""

    def __init__(self, scope_prefix: str, rules: Sequence[_IgnoreRule]) -> None:
        self.scope_prefix = scope_prefix
        self.rules = list(rules)
        self.has_negations = any(r.negated for r in self.rules)
        self._steps: list[tuple[str, Any]] = []

        batch: list[_IgnoreRule] = []
        for rule in self.rules:
            if not rule.negated and not rule.anchored and not rule.has_globstar:
                batch.append(rule)
            else:
                if batch:
                    self._steps.append(("batch", _PositiveUnanchoredBatch(batch)))
                    batch = []
                self._steps.append(("rule", rule))
        if batch:
            self._steps.append(("batch", _PositiveUnanchoredBatch(batch)))

    @staticmethod
    def _match_rule_in_scope(
        rule: _IgnoreRule, scoped_rel: str, name: str, is_dir: bool
    ) -> bool:
        if not rule.anchored and not rule.has_globstar:
            if rule.dir_only and not is_dir:
                return False
            return fnmatch.fnmatchcase(name, rule.pattern)
        return IgnoreMatcher._rule_matches_path(rule, scoped_rel, is_dir=is_dir)

    def evaluate_entry(
        self, rel_posix: str, name: str, is_dir: bool, current_ignored: bool
    ) -> bool:
        """Apply this scope's rules to an entry inside a non-ignored parent dir."""
        if current_ignored and not self.has_negations:
            return True
        scoped_rel = (
            rel_posix
            if not self.scope_prefix
            else rel_posix[len(self.scope_prefix) + 1 :]
        )
        ignored = current_ignored
        for kind, obj in self._steps:
            if kind == "batch":
                if not ignored and obj.matches_name(name, is_dir):
                    ignored = True
            else:
                rule: _IgnoreRule = obj
                if rule.negated:
                    if ignored and self._match_rule_in_scope(
                        rule, scoped_rel, name, is_dir
                    ):
                        ignored = False
                else:
                    if not ignored and self._match_rule_in_scope(
                        rule, scoped_rel, name, is_dir
                    ):
                        ignored = True
        return ignored


def _parse_ignore_lines(lines: Sequence[str]) -> list[_IgnoreRule]:
    rules: list[_IgnoreRule] = []
    for line in lines:
        rule = _parse_ignore_line(line)
        if rule is not None:
            rules.append(rule)
    return rules


def _scopes_match_entry(
    scopes: tuple[_IgnoreScope, ...],
    rel_posix: str,
    name: str,
    is_dir: bool,
) -> bool:
    """Evaluate a directory-scoped ignore pattern stack for one scandir entry."""
    if name in _HARD_IGNORED_NAMES:
        return True
    ignored = False
    for scope in scopes:
        ignored = scope.evaluate_entry(rel_posix, name, is_dir, ignored)
    return ignored


class IgnoreMatcher:
    """Cross-platform `.waymarkignore` / `.gitignore` matcher with hard-enforced `.git` and `.waymark`."""

    def __init__(self, patterns: Sequence[str] = ()) -> None:
        """Compile ignore rules from *patterns*."""
        self.rules: list[_IgnoreRule] = _parse_ignore_lines(patterns)
        self._root_scope = _IgnoreScope("", self.rules)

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
            if not rule.has_globstar:
                return any(
                    fnmatch.fnmatchcase(segment, rule.pattern)
                    for segment in candidate_dirs
                )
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
        if not rule.has_globstar:
            return any(fnmatch.fnmatchcase(segment, rule.pattern) for segment in parts)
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
        self._stat_cache_mem: dict[str, tuple[int, int, int, int, str, int]] | None = None
        self._stat_cache_rules_hash: str | None = None
        self._stat_cache_root_rules_hash: str | None = None
        self._cas_fanout_mtimes: dict[str, int] | None = None
        self._expected_total_changes: int | None = None
        self._cached_data_version: int | None = None
        self._policy_hash_override: str | None = None
        self._root_ignore_cache: tuple[tuple[Any, ...], _IgnoreScope, str] | None = None

    _STAT_CACHE_COLUMNS = (
        "rel_path",
        "inode",
        "mtime_ns",
        "size",
        "mode",
        "blob_hash",
        "checked_at_ns",
    )

    def _init_schema(self) -> None:
        existing = {
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('stat_cache', 'trees', 'stat_cache_meta');"
            ).fetchall()
        }
        stat_cache_ok = False
        if "stat_cache" in existing:
            cols = tuple(
                row[1]
                for row in self.conn.execute("PRAGMA table_info('stat_cache');").fetchall()
            )
            stat_cache_ok = cols == self._STAT_CACHE_COLUMNS

        if len(existing) == 3 and stat_cache_ok:
            return

        with sqlite_tx(self.conn):
            if "stat_cache" in existing and not stat_cache_ok:
                self.conn.execute("DROP TABLE stat_cache;")
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stat_cache (
                    rel_path TEXT PRIMARY KEY,
                    inode INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    size INTEGER NOT NULL,
                    mode INTEGER NOT NULL,
                    blob_hash TEXT NOT NULL,
                    checked_at_ns INTEGER NOT NULL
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
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stat_cache_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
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
        lines: list[str] = list(BUILTIN_DEFAULT_IGNORES)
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

    @staticmethod
    def _stat_sig(path: Path | None) -> tuple[int, int] | None:
        if path is None:
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        return (int(st.st_mtime_ns), int(st.st_size))

    def _load_root_ignore_bundle(self) -> tuple[_IgnoreScope, str]:
        """Build or reuse the root `_IgnoreScope` and root ignore/policy rules SHA-256."""
        gitignore_file = self.workspace_root / ".gitignore"
        use_root_gi = gitignore_file != self.ignore_file
        policy_file = self.waymark_dir / "policy.json"

        sig = (
            self.max_file_size_bytes,
            self.extra_ignore_patterns,
            self._policy_hash_override,
            self._stat_sig(gitignore_file) if use_root_gi else None,
            self._stat_sig(self.ignore_file),
            self._stat_sig(policy_file),
        )
        if self._root_ignore_cache is not None and self._root_ignore_cache[0] == sig:
            return self._root_ignore_cache[1], self._root_ignore_cache[2]

        lines: list[str] = list(BUILTIN_DEFAULT_IGNORES)
        hasher = hashlib.sha256()
        hasher.update(f"max={self.max_file_size_bytes}\n".encode("utf-8"))
        hasher.update(
            json.dumps(
                [BUILTIN_DEFAULT_IGNORES, self.extra_ignore_patterns],
                separators=(",", ":"),
            ).encode("utf-8")
        )

        if use_root_gi and sig[3] is not None:
            gi_bytes = gitignore_file.read_bytes()
            hasher.update(b"|gi|")
            hasher.update(gi_bytes)
            lines.extend(gi_bytes.decode("utf-8", errors="replace").splitlines())

        if self.ignore_file is not None and sig[4] is not None:
            wi_bytes = self.ignore_file.read_bytes()
            hasher.update(b"|wi|")
            hasher.update(wi_bytes)
            lines.extend(wi_bytes.decode("utf-8", errors="replace").splitlines())

        if sig[5] is not None:
            hasher.update(b"|polfile|")
            hasher.update(policy_file.read_bytes())

        if self._policy_hash_override is not None:
            hasher.update(b"|polmem|")
            hasher.update(self._policy_hash_override.encode("utf-8"))

        lines.extend(self.extra_ignore_patterns)
        scope = _IgnoreScope("", _parse_ignore_lines(lines))
        rules_hash = hasher.hexdigest()
        self._root_ignore_cache = (sig, scope, rules_hash)
        return scope, rules_hash

    @staticmethod
    def _compute_full_rules_hash(
        root_rules_hash: str, nested_gitignores: Sequence[tuple[str, bytes]]
    ) -> str:
        if not nested_gitignores:
            return root_rules_hash
        hasher = hashlib.sha256(root_rules_hash.encode("utf-8"))
        for prefix, raw_bytes in sorted(nested_gitignores, key=lambda item: item[0]):
            hasher.update(b"|ngi|")
            hasher.update(prefix.encode("utf-8"))
            hasher.update(b":")
            hasher.update(raw_bytes)
        return hasher.hexdigest()

    def set_policy_hash(self, policy_hash: str | None) -> None:
        """Register an in-memory policy digest so policy updates invalidate `stat_cache`."""
        self._policy_hash_override = policy_hash

    def invalidate_stat_cache(self, *, clear_db: bool = False) -> None:
        """Clear the in-memory `stat_cache` mirror (and optionally truncate SQLite `stat_cache`)."""
        self._stat_cache_mem = None
        self._stat_cache_rules_hash = None
        self._stat_cache_root_rules_hash = None
        self._cas_fanout_mtimes = None
        self._expected_total_changes = None
        self._cached_data_version = None
        if clear_db:
            with sqlite_tx(self.conn):
                self.conn.execute("DELETE FROM stat_cache;")
                self.conn.execute(
                    "DELETE FROM stat_cache_meta WHERE key IN ('rules_hash', 'root_rules_hash');"
                )

    def _note_external_db_writes(self, delta_changes: int) -> None:
        """Advance expected `total_changes` when `ExecutionDAG` writes non-`stat_cache` tables."""
        if self._expected_total_changes is not None and delta_changes > 0:
            self._expected_total_changes += int(delta_changes)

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

    @staticmethod
    def _stat_tuple_from_os(st: os.stat_result) -> tuple[int, int, int, int]:
        """Extract `(inode, mtime_ns, size, mode)` consistently with `os.DirEntry.stat`."""
        inode = 0 if os.name == "nt" else int(st.st_ino)
        return (inode, int(st.st_mtime_ns), int(st.st_size), int(st.st_mode))

    def _get_data_version(self) -> int:
        row = self.conn.execute("PRAGMA data_version;").fetchone()
        return int(row[0]) if row else 0

    def _mark_stat_cache_clean(self) -> None:
        self._expected_total_changes = self.conn.total_changes
        self._cached_data_version = self._get_data_version()

    def _load_stat_cache_map(
        self,
    ) -> dict[str, tuple[int, int, int, int, str, int]]:
        rows = self.conn.execute(
            "SELECT rel_path, inode, mtime_ns, size, mode, blob_hash, checked_at_ns FROM stat_cache;"
        ).fetchall()
        return {
            str(rel_path): (
                int(inode),
                int(mtime_ns),
                int(size),
                int(mode),
                str(blob_hash),
                int(checked_at_ns),
            )
            for rel_path, inode, mtime_ns, size, mode, blob_hash, checked_at_ns in rows
        }

    def _get_stat_cache_fast(
        self,
    ) -> tuple[
        dict[str, tuple[int, int, int, int, str, int]],
        str | None,
        str | None,
        dict[str, int] | None,
    ]:
        """Return `(cached_rows, stored_root_hash, stored_full_hash, stored_fanouts)`."""
        cur_dv = self._get_data_version()
        if (
            self._stat_cache_mem is not None
            and self._expected_total_changes == self.conn.total_changes
            and self._cached_data_version == cur_dv
        ):
            return (
                self._stat_cache_mem,
                self._stat_cache_root_rules_hash,
                self._stat_cache_rules_hash,
                self._cas_fanout_mtimes,
            )

        cached = self._load_stat_cache_map()
        meta_rows = dict(
            self.conn.execute("SELECT key, value FROM stat_cache_meta;").fetchall()
        )
        root_rules_hash = (
            str(meta_rows["root_rules_hash"])
            if meta_rows.get("root_rules_hash") is not None
            else None
        )
        rules_hash = (
            str(meta_rows["rules_hash"])
            if meta_rows.get("rules_hash") is not None
            else None
        )
        fanouts_raw = meta_rows.get("cas_fanout_mtimes")
        fanouts: dict[str, int] | None = (
            {str(k): int(v) for k, v in json.loads(fanouts_raw).items()}
            if fanouts_raw
            else None
        )
        self._stat_cache_mem = cached
        self._stat_cache_root_rules_hash = root_rules_hash
        self._stat_cache_rules_hash = rules_hash
        self._cas_fanout_mtimes = fanouts
        self._expected_total_changes = self.conn.total_changes
        self._cached_data_version = cur_dv
        return cached, root_rules_hash, rules_hash, fanouts

    def _scan_cas_fanout_mtimes(self) -> dict[str, int]:
        """Read top-level `mtime_ns` of the <=256 CAS fanout subdirectories."""
        objects_dir = self.cas.objects_dir
        if not objects_dir.is_dir():
            return {}
        mtimes: dict[str, int] = {}
        try:
            with os.scandir(objects_dir) as it:
                for entry in it:
                    name = entry.name
                    if len(name) == 2 and entry.is_dir(follow_symlinks=False):
                        mtimes[name] = int(entry.stat(follow_symlinks=False).st_mtime_ns)
        except OSError:
            return {}
        return mtimes

    def get_stat_cache(self) -> dict[str, tuple[int, int, int, int, str, int]]:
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
        return self._iter_tracked_disk_files_scoped(
            matcher._root_scope,
            warnings=warnings,
            verbose=verbose,
        )[0]

    def _iter_tracked_disk_files_scoped(
        self,
        root_scope: _IgnoreScope,
        warnings: list[str] | None = None,
        *,
        verbose: bool = False,
    ) -> tuple[list[tuple[str, os.DirEntry[str]]], list[tuple[str, bytes]]]:
        """Walk `workspace_root` with `os.scandir` using a directory-scoped `.gitignore` stack."""
        results: list[tuple[str, os.DirEntry[str]]] = []
        nested_gitignores: list[tuple[str, bytes]] = []
        skipped_count = 0
        stack: list[tuple[str, str, tuple[_IgnoreScope, ...]]] = [
            (str(self.workspace_root), "", (root_scope,))
        ]

        while stack:
            current_dir, prefix, scopes = stack.pop()
            with os.scandir(current_dir) as it:
                dir_entries = list(it)

            if prefix:
                for entry in dir_entries:
                    if entry.name == ".gitignore" and entry.is_file(follow_symlinks=False):
                        try:
                            raw_bytes = Path(entry.path).read_bytes()
                        except OSError:
                            break
                        nested_gitignores.append((prefix, raw_bytes))
                        child_rules = _parse_ignore_lines(
                            raw_bytes.decode("utf-8", errors="replace").splitlines()
                        )
                        if child_rules:
                            scopes = scopes + (_IgnoreScope(prefix, child_rules),)
                        break

            simple_batch: _PositiveUnanchoredBatch | None = (
                scopes[0]._steps[0][1]
                if len(scopes) == 1
                and len(scopes[0]._steps) == 1
                and scopes[0]._steps[0][0] == "batch"
                else None
            )

            for entry in dir_entries:
                name = entry.name
                if entry.is_file(follow_symlinks=False):
                    if name in _HARD_IGNORED_NAMES:
                        continue
                    if simple_batch is not None:
                        if simple_batch.matches_name(name, False):
                            continue
                        rel_posix = f"{prefix}/{name}" if prefix else name
                    else:
                        rel_posix = f"{prefix}/{name}" if prefix else name
                        if _scopes_match_entry(scopes, rel_posix, name, is_dir=False):
                            continue
                    results.append((rel_posix, entry))
                elif entry.is_dir(follow_symlinks=False):
                    if name in _HARD_IGNORED_NAMES:
                        continue
                    if simple_batch is not None:
                        if simple_batch.matches_name(name, True):
                            continue
                        rel_posix = f"{prefix}/{name}" if prefix else name
                    else:
                        rel_posix = f"{prefix}/{name}" if prefix else name
                        if _scopes_match_entry(scopes, rel_posix, name, is_dir=True):
                            continue
                    stack.append((entry.path, rel_posix, scopes))
                elif entry.is_symlink():
                    rel_posix = f"{prefix}/{name}" if prefix else name
                    if not _scopes_match_entry(scopes, rel_posix, name, is_dir=False):
                        skipped_count += 1
                        if warnings is not None and verbose:
                            warnings.append(f"Skipped symlink: {rel_posix}")

        self._last_symlink_skips = skipped_count
        return results, nested_gitignores

    def iter_non_ignored_files(self) -> list[tuple[str, os.DirEntry[str]]]:
        """Return all non-ignored tracked `(rel_posix, DirEntry)` files in workspace."""
        root_scope, _ = self._load_root_ignore_bundle()
        files, _ = self._iter_tracked_disk_files_scoped(root_scope)
        return files

    def _is_relpath_ignored_scoped(
        self, rel_posix: str, root_scope: _IgnoreScope
    ) -> bool:
        """Check whether *rel_posix* is ignored under root + nested `.gitignore` files without `scandir`."""
        normalized = rel_posix.strip("/")
        if not normalized:
            return False
        parts = normalized.split("/")
        if any(part in _HARD_IGNORED_NAMES for part in parts):
            return True

        scopes: tuple[_IgnoreScope, ...] = (root_scope,)
        prefix = ""
        for idx, segment in enumerate(parts):
            is_last = idx == len(parts) - 1
            prefix = f"{prefix}/{segment}" if prefix else segment
            if _scopes_match_entry(scopes, prefix, segment, is_dir=not is_last):
                return True
            if not is_last:
                gi_path = self.workspace_root.joinpath(*parts[: idx + 1], ".gitignore")
                if gi_path.is_file():
                    try:
                        text = gi_path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    child_rules = _parse_ignore_lines(text.splitlines())
                    if child_rules:
                        scopes = scopes + (_IgnoreScope(prefix, child_rules),)
        return False

    def snapshot_with_stats(self, *, verbose: bool = False) -> SnapshotStats:
        """Scan the workspace, update CAS + `stat_cache`, persist tree, and return stats."""
        t0 = time.perf_counter()
        root_scope, root_rules_hash = self._load_root_ignore_bundle()
        cached_rows, stored_root_hash, stored_rules_hash, stored_fanouts = (
            self._get_stat_cache_fast()
        )

        rules_invalidated = (
            stored_root_hash is not None and stored_root_hash != root_rules_hash
        )
        if rules_invalidated:
            cached_rows = {}

        current_fanouts = self._scan_cas_fanout_mtimes()
        dirty_fanouts: set[str] = set()
        require_cas_probe = stored_fanouts is None
        if stored_fanouts is not None:
            for fan_dir, old_mt in stored_fanouts.items():
                if current_fanouts.get(fan_dir) != old_mt:
                    dirty_fanouts.add(fan_dir)

        warnings: list[str] = []
        self._last_symlink_skips = 0
        disk_entries, nested_gitignores = self._iter_tracked_disk_files_scoped(
            root_scope, warnings=warnings, verbose=verbose
        )
        full_rules_hash = self._compute_full_rules_hash(
            root_rules_hash, nested_gitignores
        )
        if (
            not rules_invalidated
            and stored_rules_hash is not None
            and stored_rules_hash != full_rules_hash
        ):
            rules_invalidated = True
            cached_rows = {}

        symlink_skips = self._last_symlink_skips
        skipped_files = symlink_skips
        oversized_skips = 0

        entries: list[list[str]] = []
        entries_map: dict[str, str] = {}
        seen_paths: set[str] = set()
        missed_meta: list[tuple[str, int, int, int, int, str]] = []
        cache_hits = 0
        cache_misses = 0
        cas_exists_memo: dict[str, bool] = {}

        def _cas_blob_present(digest: str) -> bool:
            if not require_cas_probe and digest[:2] not in dirty_fanouts:
                return True
            present = cas_exists_memo.get(digest)
            if present is None:
                present = self.cas.exists(digest)
                cas_exists_memo[digest] = present
            return present

        for rel_posix, entry in disk_entries:
            st = entry.stat(follow_symlinks=False)
            inode = int(st.st_ino)
            mtime_ns = int(st.st_mtime_ns)
            size_bytes = int(st.st_size)
            mode = int(st.st_mode)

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
                and cached[0] == inode
                and cached[1] == mtime_ns
                and cached[2] == size_bytes
                and cached[3] == mode
                and mtime_ns < cached[5]
                and _cas_blob_present(cached[4])
            ):
                blob_sha256 = cached[4]
                cache_hits += 1
            else:
                data = self._read_file_bytes(Path(entry.path))
                blob_sha256 = self.cas.put_bytes(data)
                missed_meta.append(
                    (rel_posix, inode, mtime_ns, size_bytes, mode, blob_sha256)
                )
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

        deleted_paths = (
            []
            if rules_invalidated
            else [(rel_path,) for rel_path in cached_rows if rel_path not in seen_paths]
        )

        # Fast-path when 0 files changed and active tree is already resident & verified
        if (
            not missed_meta
            and not deleted_paths
            and not rules_invalidated
            and stored_rules_hash == full_rules_hash
            and stored_fanouts is not None
            and not dirty_fanouts
            and self._active_tree_hash is not None
            and self._active_tree_entries is not None
            and len(seen_paths) == len(self._active_tree_entries)
            and cache_hits == len(self._active_tree_entries)
        ):
            duration_ms = int(round((time.perf_counter() - t0) * 1000))
            stats = SnapshotStats(
                tree_hash=self._active_tree_hash,
                total_files=len(entries),
                cache_hits=cache_hits,
                cache_misses=0,
                skipped_files=skipped_files,
                warnings=warnings,
                duration_ms=duration_ms,
            )
            self.last_stats = stats
            self.last_warnings = list(warnings)
            return stats

        checked_at_ns = time.time_ns()
        upserts = [
            (p, ino, mt, sz, md, bh, checked_at_ns)
            for p, ino, mt, sz, md, bh in missed_meta
        ]
        if missed_meta or dirty_fanouts or stored_fanouts is None:
            current_fanouts = self._scan_cas_fanout_mtimes()

        # Use incremental bucketed tree hash + delta row when <=512 entries changed on a >2048-file tree
        total_delta = len(upserts) + len(deleted_paths)
        used_delta_tree = False
        new_index: _BucketedTreeIndex | None = None
        if (
            not rules_invalidated
            and self._active_tree_hash is not None
            and self._active_tree_entries is not None
            and len(self._active_tree_entries) > 2048
            and 0 < total_delta <= 512
        ):
            index = (
                self._active_tree_index
                if self._active_tree_index is not None
                else _BucketedTreeIndex(self._active_tree_entries)
            )
            delta_deletes = [p for (p,) in deleted_paths]
            delta_upserts: list[list[str]] = []
            for del_p in delta_deletes:
                index.delete(del_p)
            for p, _, _, _, _, bh in missed_meta:
                if self._active_tree_entries.get(p) != bh:
                    delta_upserts.append([p, bh])
                    index.upsert(p, bh)
            tree_hash = index.compute_hash()
            stored_tree_json = json.dumps(
                {
                    "base": self._active_tree_hash,
                    "upserts": delta_upserts,
                    "deletes": delta_deletes,
                },
                separators=(",", ":"),
            )
            new_index = index
            used_delta_tree = True
        else:
            entries.sort(key=lambda item: item[0])
            stored_tree_json = json.dumps(entries, separators=(",", ":"))
            tree_hash = hashlib.sha256(stored_tree_json.encode("utf-8")).hexdigest()

        meta_upserts: list[tuple[str, str]] = []
        if stored_root_hash != root_rules_hash:
            meta_upserts.append(("root_rules_hash", root_rules_hash))
        if stored_rules_hash != full_rules_hash:
            meta_upserts.append(("rules_hash", full_rules_hash))
        if missed_meta or dirty_fanouts or stored_fanouts is None:
            meta_upserts.append(
                ("cas_fanout_mtimes", json.dumps(current_fanouts, separators=(",", ":")))
            )

        with sqlite_tx(self.conn):
            if rules_invalidated:
                self.conn.execute("DELETE FROM stat_cache;")
            if upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, inode, mtime_ns, size, mode, blob_hash, checked_at_ns)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    upserts,
                )
            if deleted_paths:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    deleted_paths,
                )
            if meta_upserts:
                self.conn.executemany(
                    "INSERT OR REPLACE INTO stat_cache_meta (key, value) VALUES (?, ?);",
                    meta_upserts,
                )
            self.conn.execute(
                """
                INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                VALUES (?, ?, ?);
                """,
                (tree_hash, stored_tree_json, time.time()),
            )

        new_cache = dict(cached_rows) if not rules_invalidated else {}
        for (del_p,) in deleted_paths:
            new_cache.pop(del_p, None)
        for p, ino, mt, sz, md, bh, chk in upserts:
            new_cache[p] = (ino, mt, sz, md, bh, chk)
        self._stat_cache_mem = new_cache
        self._stat_cache_root_rules_hash = root_rules_hash
        self._stat_cache_rules_hash = full_rules_hash
        self._cas_fanout_mtimes = current_fanouts
        self._mark_stat_cache_clean()

        if used_delta_tree and new_index is not None:
            self._set_tree_cache(tree_hash, new_index.entries, index=new_index)
        else:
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

    def _commit_tree_and_stat_cache(
        self,
        *,
        stat_upserts: Sequence[tuple[str, int, int, int, int, str, int]],
        stat_deletes: Sequence[tuple[str,]],
        tree_hash: str | None = None,
        tree_json: str | None = None,
        scan_all_fanouts: bool = False,
    ) -> None:
        """Persist `stat_cache` delta, optional `trees` row, and refresh in-memory mirrors."""
        fanouts: dict[str, int] | None = None
        if scan_all_fanouts:
            fanouts = self._scan_cas_fanout_mtimes()
        elif stat_upserts and self._cas_fanout_mtimes is not None:
            fanouts = dict(self._cas_fanout_mtimes)
            for _, _, _, _, _, bh, _ in stat_upserts:
                fan_dir = bh[:2]
                fan_path = self.cas.objects_dir / fan_dir
                try:
                    fanouts[fan_dir] = int(fan_path.stat().st_mtime_ns)
                except OSError:
                    fanouts.pop(fan_dir, None)

        with sqlite_tx(self.conn):
            if stat_upserts:
                self.conn.executemany(
                    """
                    INSERT OR REPLACE INTO stat_cache
                        (rel_path, inode, mtime_ns, size, mode, blob_hash, checked_at_ns)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    stat_upserts,
                )
            if stat_deletes:
                self.conn.executemany(
                    "DELETE FROM stat_cache WHERE rel_path = ?;",
                    stat_deletes,
                )
            if fanouts is not None:
                self.conn.execute(
                    "INSERT OR REPLACE INTO stat_cache_meta (key, value) VALUES (?, ?);",
                    ("cas_fanout_mtimes", json.dumps(fanouts, separators=(",", ":"))),
                )
            if tree_hash is not None and tree_json is not None:
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO trees (tree_hash, entries_json, created_at)
                    VALUES (?, ?, ?);
                    """,
                    (tree_hash, tree_json, time.time()),
                )

        if self._stat_cache_mem is not None:
            for (del_p,) in stat_deletes:
                self._stat_cache_mem.pop(del_p, None)
            for p, ino, mt, sz, md, bh, chk in stat_upserts:
                self._stat_cache_mem[p] = (ino, mt, sz, md, bh, chk)
            if fanouts is not None:
                self._cas_fanout_mtimes = fanouts
            self._mark_stat_cache_clean()
        elif fanouts is not None:
            self._cas_fanout_mtimes = fanouts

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
            self._commit_tree_and_stat_cache(
                stat_upserts=(),
                stat_deletes=(),
                tree_hash=tree_hash,
                tree_json=entries_json,
            )
            self._set_tree_cache(tree_hash, {})
            return tree_hash

        root_scope, _ = self._load_root_ignore_bundle()
        stat_missed: list[tuple[str, int, int, int, int, str]] = []
        stat_deletes: list[tuple[str,]] = []
        delta_upserts: list[list[str]] = []
        delta_deletes: list[str] = []
        tree_changed = base_hash is None

        for rel_posix in normalized_paths:
            disk_path = self._resolve_workspace_relpath(rel_posix)
            old_sha = base_entries.get(rel_posix)

            if self._is_relpath_ignored_scoped(rel_posix, root_scope):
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

            inode, mtime_ns, size_bytes, mode = self._stat_tuple_from_os(st)
            if size_bytes > self.max_file_size_bytes:
                if old_sha is not None:
                    delta_deletes.append(rel_posix)
                    tree_changed = True
                stat_deletes.append((rel_posix,))
                continue

            cached_row = self.conn.execute(
                """
                SELECT inode, mtime_ns, size, mode, blob_hash, checked_at_ns
                FROM stat_cache WHERE rel_path = ?;
                """,
                (rel_posix,),
            ).fetchone()
            if (
                cached_row is not None
                and int(cached_row[0]) == inode
                and int(cached_row[1]) == mtime_ns
                and int(cached_row[2]) == size_bytes
                and int(cached_row[3]) == mode
                and mtime_ns < int(cached_row[5])
            ):
                blob_sha256 = str(cached_row[4])
            else:
                data = self._read_file_bytes(disk_path)
                blob_sha256 = self.cas.put_bytes(data)
                stat_missed.append(
                    (rel_posix, inode, mtime_ns, size_bytes, mode, blob_sha256)
                )

            if old_sha != blob_sha256:
                delta_upserts.append([rel_posix, blob_sha256])
                tree_changed = True

        checked_at_ns = time.time_ns()
        stat_upserts = [
            (p, ino, mt, sz, md, bh, checked_at_ns)
            for p, ino, mt, sz, md, bh in stat_missed
        ]

        if not tree_changed and base_hash is not None:
            if stat_upserts or stat_deletes:
                self._commit_tree_and_stat_cache(
                    stat_upserts=stat_upserts,
                    stat_deletes=stat_deletes,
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
            self._commit_tree_and_stat_cache(
                stat_upserts=stat_upserts,
                stat_deletes=stat_deletes,
                tree_hash=tree_hash,
                tree_json=stored_json,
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

        self._commit_tree_and_stat_cache(
            stat_upserts=stat_upserts,
            stat_deletes=stat_deletes,
            tree_hash=tree_hash,
            tree_json=entries_json,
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
        pending_upserts: list[tuple[str, int, int, int, int, str]] = []
        max_written_mtime = 0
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
            inode, mtime_ns, size_bytes, mode = self._stat_tuple_from_os(dest.stat())
            if mtime_ns > max_written_mtime:
                max_written_mtime = mtime_ns
            pending_upserts.append((rel_posix, inode, mtime_ns, size_bytes, mode, target_sha))
            written_paths.append(rel_posix)

        checked_at_ns = time.time_ns()
        if written_paths:
            deadline = time.monotonic() + 0.025
            while max_written_mtime >= checked_at_ns and time.monotonic() < deadline:
                time.sleep(0.001)
                checked_at_ns = time.time_ns()

        upserts = [
            (p, ino, mt, sz, md, bh, checked_at_ns)
            for p, ino, mt, sz, md, bh in pending_upserts
        ]
        self._commit_tree_and_stat_cache(
            stat_upserts=upserts,
            stat_deletes=[(p,) for p in deleted_paths],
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

        root_scope, _ = self._load_root_ignore_bundle()
        cached_rows, _, _, _ = self._get_stat_cache_fast()
        disk_entries, _ = self._iter_tracked_disk_files_scoped(root_scope)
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
        pending_upserts: list[tuple[str, int, int, int, int, str]] = []
        max_written_mtime = 0

        for rel_posix, dest, target_sha in resolved_targets:
            disk_entry = disk_entry_map.get(rel_posix)
            if disk_entry is not None:
                st = disk_entry.stat(follow_symlinks=False)
                inode = int(st.st_ino)
                mtime_ns = int(st.st_mtime_ns)
                size_bytes = int(st.st_size)
                mode = int(st.st_mode)
                cached = cached_rows.get(rel_posix)
                if (
                    cached is not None
                    and cached[0] == inode
                    and cached[1] == mtime_ns
                    and cached[2] == size_bytes
                    and cached[3] == mode
                    and mtime_ns < cached[5]
                    and (cached[4] in checked_blobs or self.cas.exists(cached[4]))
                ):
                    current_sha = cached[4]
                else:
                    current_sha = hashlib.sha256(
                        self._read_file_bytes(dest)
                    ).hexdigest()

                if current_sha == target_sha:
                    unchanged_count += 1
                    if (
                        cached is None
                        or cached[0] != inode
                        or cached[1] != mtime_ns
                        or cached[2] != size_bytes
                        or cached[3] != mode
                        or cached[4] != target_sha
                        or mtime_ns >= cached[5]
                    ):
                        if mtime_ns > max_written_mtime:
                            max_written_mtime = mtime_ns
                        pending_upserts.append(
                            (rel_posix, inode, mtime_ns, size_bytes, mode, target_sha)
                        )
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
                    inode, mtime_ns, size_bytes, mode = self._stat_tuple_from_os(
                        dest.stat()
                    )
                    current_sha = hashlib.sha256(
                        self._read_file_bytes(dest)
                    ).hexdigest()
                    if current_sha == target_sha:
                        unchanged_count += 1
                        if mtime_ns > max_written_mtime:
                            max_written_mtime = mtime_ns
                        pending_upserts.append(
                            (rel_posix, inode, mtime_ns, size_bytes, mode, target_sha)
                        )
                        continue

            data = self.cas.get_bytes(target_sha)
            atomic_write_bytes(dest, data)
            inode, mtime_ns, size_bytes, mode = self._stat_tuple_from_os(dest.stat())
            if mtime_ns > max_written_mtime:
                max_written_mtime = mtime_ns
            pending_upserts.append(
                (rel_posix, inode, mtime_ns, size_bytes, mode, target_sha)
            )
            written_paths.append(rel_posix)

        # Step 4: Keep stat_cache synchronized with target tree.
        checked_at_ns = time.time_ns()
        if pending_upserts:
            deadline = time.monotonic() + 0.025
            while max_written_mtime >= checked_at_ns and time.monotonic() < deadline:
                time.sleep(0.001)
                checked_at_ns = time.time_ns()

        upserts = [
            (p, ino, mt, sz, md, bh, checked_at_ns)
            for p, ino, mt, sz, md, bh in pending_upserts
        ]
        stale_cache_keys = [
            (rel_path,) for rel_path in cached_rows if rel_path not in target_entries
        ]
        self._commit_tree_and_stat_cache(
            stat_upserts=upserts,
            stat_deletes=stale_cache_keys,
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
