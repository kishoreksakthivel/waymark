# `waymark` v1.2 Internals & Architecture Reference

This document details the storage layout, SQLite schemas, cryptographic hashing, incremental fast-path algorithms, token-saving slicing/telemetry layer, structured `event_log` observability, localhost HTTP/SSE UI server, security firewall, and wire protocol implemented in `waymark` v1.2. Every table name, column, flag, exception class, and algorithm corresponds directly to the modules under `waymark/`.

---

## 1. System Architecture & Data Flow

`waymark` uses a **two-tier local storage model** anchored under `<workspace_root>/.waymark/`:

1. **Tier 1 — Content-Addressable Blob Store (`.waymark/objects/`):** Managed by `ContentAddressableStore` (`waymark/cas.py`). Stores immutable, `zlib`-compressed file payloads and spooled large tool outputs sharded by SHA-256 prefix (`<sha256[:2]>/<sha256[2:]>`).
2. **Tier 2 — SQLite WAL State Database (`.waymark/waymark.db`):** Managed jointly by `WorkspaceMerkle` (`waymark/merkle.py`) and `ExecutionDAG` (`waymark/dag.py`). Stores the `stat_cache` index, canonical Merkle `trees` (full manifests and compact path deltas), `meta` pointers (`head_node_id`, `active_branch`), the branching `nodes` DAG, the `token_ledger` telemetry table, and `event_log`.

Supporting configuration, slicing, and UI modules:
- `.waymark/policy.json` — Loaded by `CapabilityPolicy` (`waymark/policy.py`), supporting per-rule/per-tool `max_output_chars` overrides via `PolicyRule`.
- `.waymark/config.json` — Loaded lazily by `WaymarkConfig` (`waymark/config.py`) with safe defaults when missing (`enable_ndjson_log`, `ui_host`, `ui_port` added in v1.2).
- `waymark/slicer.py` — Implements error-weighted line slicing (`select_line_indices`), `spool_output`, `read_cas_slice`, and `format_replay_hit_pointer`.
- `waymark/ui_server.py` + `waymark/static/index.html` — Zero-dependency `ThreadingHTTPServer` + SSE dashboard server and embedded GitUp-style single-page UI.
- `.gitignore` + `.waymarkignore` — Loaded by `WorkspaceMerkle._load_ignore_matcher()` into `IgnoreMatcher` (`waymark/merkle.py`).

### End-to-End Lifecycle of a Single Tool Invocation

When an agent calls a file/shell tool (via `mcp_server.py`) or a user runs `waymark exec` (via `cli.py`), execution flows through seven deterministic stages:

1. **Ingress (`cli.py` / `mcp_server.py`):** Parses CLI flags or decodes a JSON-RPC 2.0 `tools/call` message (`_read_message` -> `handle_request` -> `_dispatch_tool`), delegating to `WaymarkEngine` (`waymark/engine.py`).
2. **Pre-Execution Firewall (`policy.py`):** Before any filesystem I/O, hashing, or subprocess creation, `WaymarkEngine` invokes `policy.check_read()`, `policy.check_write()`, or `policy.check_exec()`. Any violation logs a `policy_block` event and immediately raises `PolicyViolationError` (leaving the workspace and DAG untouched).
3. **Argument Canonicalization (`engine.py`):** `canonicalize_args()` builds a sorted, compact JSON string (`json.dumps(args, sort_keys=True, separators=(",", ":"))`) and computes `args_hash = sha256(args_json)`. File tools normalize `path` to POSIX `rel_posix` *before* hashing so Windows and POSIX callers share identical hashes.
4. **Pre-Validation & Pre-State Resolution (`engine.py` + `merkle.py`):**
   - `fs_read`, `fs_write`, `fs_patch`, and `fs_delete` validate target existence (and `fs_patch` validates UTF-8 readability and search-text presence, with `\r\n` -> `\n` normalized fallback) **before** taking any snapshot. Missing paths on `fs_read`/`fs_patch` check immediate subdirectories for `"Did you mean <subpath>?"` hints without scanning the workspace tree.
   - `fs_read` scopes `pre_tree_hash` via `merkle.snapshot_paths([rel_posix])` (no full workspace walk).
   - `fs_write`, `fs_patch`, and `fs_delete` read `pre_tree_hash` directly from HEAD (`_ensure_pre_tree_hash()`, running a full `snapshot()` only once if no HEAD node exists yet).
   - `shell_exec` and explicit `checkpoint` / `init` run full `merkle.snapshot()` / `snapshot_with_stats()`.
5. **0 ms Replay Lookup (`engine.py` + `dag.py`):** For deterministic tools (`fs_read`, `fs_write`, `fs_patch`, `fs_delete`, or `shell_exec` with `deterministic=True`) when `replay_enabled=True`, `_try_replay()` queries `dag.find_replay_hit(pre_tree_hash, tool_name, args_hash)` over the `idx_replay_lookup` index.
   - **On Cache Hit:** If `post_tree_hash != pre_tree_hash`, calls `merkle.restore_tree(post_tree_hash, base_tree_hash=pre_tree_hash)` in `O(changed)` time, inserts a fast-forwarded DAG node with `duration_ms=0, replayed=1`, and returns the cached result immediately (or a lightweight `replay_ref` pointer if already emitted on the active branch).
   - **On Cache Miss:** Proceeds to step 6.
6. **Tool Execution & Post-State Capture (`engine.py`):**
   - `fs_read`: Reads UTF-8 bytes without modifying disk (`post_tree_hash = pre_tree_hash`).
   - `fs_write`, `fs_patch`, `fs_delete`: Applies atomic write (`atomic_write_bytes`) or unlink (`safe_unlink`), then runs `merkle.snapshot_paths([rel_posix], base_tree_hash=pre_tree_hash)` to compute `post_tree_hash` in `O(1)` disk ops and computes the `n=1` compact unified diff directly from in-memory pre/post bytes (`_compute_single_file_delta`) without calling `diff_trees`.
   - `shell_exec`: Runs `subprocess.run(..., shell=True)` with `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8`, then unconditionally runs `merkle.snapshot()` (even on non-zero exit or `TimeoutExpired`) to capture indirect workspace mutations via `diff_trees`.
7. **DAG Commit (`dag.py`):** `dag.record_node()` inserts the node row with `parent_id = head_node_id`, updates `meta.head_node_id` and `meta.active_branch`, and records `token_ledger` and `event_log` entries inside one SQLite transaction before returning the payload.

---

## 2. Tier 1 Storage: Content-Addressable Blob Store (`waymark/cas.py`)

### Object Layout & Hash Validation

`ContentAddressableStore` stores each unique file payload as a compressed blob under:

```text
.waymark/objects/<sha256[:2]>/<sha256[2:]>
```

Two-character prefix fanout (`256` possible subdirectories) keeps per-directory inode counts bounded on large repositories. Every public method (`object_path`, `get_bytes`, `exists`, `delete`, `object_disk_size`) validates digests via `validate_sha256()` against `^[0-9a-fA-F]{64}$` and normalizes them to lowercase hex, preventing path traversal via forged hashes. `list_objects()` scans only directories matching `^[0-9a-f]{2}$` and files matching `^[0-9a-f]{62}$`, safely ignoring stray `.tmp_*` staging files.

### Compression & Read-Time Integrity Verification

- **Deduplication (`put_bytes`):** Computes `digest = hashlib.sha256(data).hexdigest()`. If `object_path(digest).is_file()` is already `True`, `put_bytes()` returns immediately without touching disk or invoking `zlib`.
- **Compression Level (`ZLIB_LEVEL = 3`):** `zlib.compress(data, level=3)` favors fast compression throughput during cold snapshots over maximal level-9 CPU cost, while still compressing source code and JSON dramatically.
- **Integrity Check on Read (`get_bytes`):**
  1. Raises `ObjectNotFoundError` (subclass of `WaymarkStorageError` and `FileNotFoundError`) if the blob file is absent.
  2. Decompresses bytes with `zlib.decompress()`, catching `zlib.error` and raising `CorruptObjectError`.
  3. Recomputes `hashlib.sha256(data).hexdigest()` and raises `CorruptObjectError` if the digest differs from the requested key.

### Atomic Writes & Windows Read-Only Attribute Handling

Because `os.rename()` raises `FileExistsError` on Windows when the destination exists, every file write in `cas.py`, `merkle.py`, `policy.py`, `config.py`, and `engine.py` goes through two shared primitives in `waymark/cas.py`:

- **`atomic_write_bytes(dest: Path, data: bytes)`:**
  1. Ensures `dest.parent.mkdir(parents=True, exist_ok=True)`.
  2. Creates a unique temporary file **in the same directory** (`tempfile.NamedTemporaryFile(mode="wb", dir=dest.parent, prefix=".tmp_", delete=False)`) so `os.replace()` stays on the same filesystem volume and avoids `EXDEV`.
  3. Writes bytes and calls `handle.flush()` before closing.
  4. Executes `os.replace(tmp_path, dest)`. If Windows raises `PermissionError` because an existing destination carries `FILE_ATTRIBUTE_READONLY` (`0o444`), `_make_writable(dest)` sets `stat.S_IWUSR | stat.S_IRUSR` (falling back to `os.chmod(dest, 0o666)`) and retries `os.replace()`.
  5. In an `except BaseException:` block, unlinks `tmp_path` via `safe_unlink()` so interrupted writes leave zero orphan temp files.
- **`safe_unlink(path: Path)`:** Attempts `path.unlink()`, ignores `FileNotFoundError`, and on `PermissionError` calls `_make_writable(path)` before retrying once. In `cas.delete()`, after unlinking the object, `obj_path.parent.rmdir()` opportunistically prunes empty two-character fanout directories.

---

## 3. Tier 2 Storage & Snapshot Engine (`waymark/merkle.py`)

### SQLite Connection Settings, Transactions & Schema

`open_waymark_db(db_path, *, timeout=5.0, check_same_thread=True)` opens `.waymark/waymark.db` with `timeout=5.0` and configures connection pragmas:

```sql
PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
```

`sqlite_tx(conn, *, immediate=False)` manages atomic transactions: outermost calls start `BEGIN` (or `BEGIN IMMEDIATE` for mutating lifecycle operations like `checkout`, `create_branch`, `delete_branch`, and `gc`), while nested calls inside an active transaction use SQLite `SAVEPOINT` / `RELEASE SAVEPOINT` so multi-step operations commit atomically without partial commits. Schema initialization (`_init_schema()`) checks `sqlite_master` first so read-only queries never acquire unnecessary write locks when all tables already exist.

`WorkspaceMerkle._init_schema()` creates the Tier 2 metadata tables:

```sql
CREATE TABLE IF NOT EXISTS stat_cache (
    rel_path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    blob_sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trees (
    tree_hash TEXT PRIMARY KEY,
    entries_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
```

### Ignore Matching, Early Directory Pruning & `.gitignore` Loading

`WorkspaceMerkle._load_ignore_matcher()` constructs `IgnoreMatcher` from:
1. Root `<workspace_root>/.gitignore` (if present and distinct from `self.ignore_file`).
2. `<workspace_root>/.waymarkignore` (`self.ignore_file`), seeded on `waymark init` with `DEFAULT_WAYMARKIGNORE` (`engine.py`: `.git/`, `.waymark/`, `__pycache__/`, `*.py[cod]`, `node_modules/`, `target/`, `build/`, `.gradle/`, `dist/`, `out/`, `.idea/`, `.venv/`, `venv/`, `*.jar`, `*.zip`, `*.tar`, `*.tar.gz`, `.DS_Store`, `Thumbs.db`).
3. Optional `extra_ignore_patterns`.

Loading `.gitignore` before `.waymarkignore` preserves gitignore semantics while letting explicit negation rules (`!pattern`) in `.waymarkignore` override `.gitignore`. In `_parse_ignore_line()` and `IgnoreMatcher._rule_matches_path()`, patterns ending with `/**` (such as `build/**` or `**/build/**`) compile an additional `dir_all_regex` for the parent prefix so `is_ignored(rel_posix, is_dir=True)` prunes the directory before `os.scandir` descends into it.

### Full-Tree `snapshot_with_stats()` & Warning Aggregation

During `WorkspaceMerkle.snapshot_with_stats(*, verbose=False)`:

1. **Single-Pass Preloads:** Loads all `stat_cache` rows into memory (`_load_stat_cache_map()`) and preloads all existing CAS blob digests in a single directory pass (`existing_objects = set(self.cas.list_objects())`), avoiding `O(N)` per-file `cas.exists()` probes.
2. **Non-Following Directory Scan (`_iter_tracked_disk_files`):** Walks `workspace_root` iteratively using `os.scandir(current_dir)`.
   - **Symlinks (`entry.is_symlink()`):** Never followed; unignored symlinks increment `skipped_files` (emitting per-file `"Skipped symlink: <rel_posix>"` only when `verbose=True`).
   - **Directories (`entry.is_dir(follow_symlinks=False)`):** Checked against `IgnoreMatcher.is_ignored(rel_posix, is_dir=True)` *before* pushing onto the stack, pruning ignored subtrees cleanly.
   - **Files (`entry.is_file(follow_symlinks=False)`):** Checked against `IgnoreMatcher.is_ignored(rel_posix, is_dir=False)`. Reads `entry.stat(follow_symlinks=False)`.
3. **Oversized File Guard & Warning Aggregation:** Files exceeding `max_file_size_bytes` (default `DEFAULT_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024` bytes) are skipped and omitted from `seen_paths` (purging any stale `stat_cache` entry). When `verbose=False` (default), `snapshot_with_stats` collapses all per-file skips into at most two summary warnings (`"Skipped <N> symlink(s)"`, `"Skipped <N> oversized file(s) (><limit>)"`), expanding per-file paths only when `verbose=True`.
4. **Fast-Path Check & Self-Healing:**
   - **Cache Hit:** If `rel_posix` matches `(mtime_ns, size_bytes)` in `cached_rows` and `cached[2] in existing_objects`, `blob_sha256` is reused without calling `_read_file_bytes()`.
   - **Cache Miss / Self-Heal:** Changed, new, or missing-blob files are read, stored via `cas.put_bytes(data)`, added to `existing_objects`, and queued for `stat_cache` upsert.
5. **Atomic Batch Commit & Cache Refresh:** Deleted paths are removed from `stat_cache`, upserts are committed with `executemany`, the full sorted manifest is written to `trees`, and `self._set_tree_cache(tree_hash, entries_map)` caches the active tree in memory.

### Incremental `snapshot_paths()`, Bucketed Hashing & Delta Tree Storage

For single-file or targeted path updates (`fs_read`, `fs_write`, `fs_patch`, `fs_delete`), `WorkspaceMerkle.snapshot_paths(paths, *, base_tree_hash=None, allow_empty_base=False)` bypasses workspace traversal:

1. **In-Memory Tree Cache:** Reads `base_entries` from `self._active_tree_entries` when `self._active_tree_hash == base_hash` (otherwise hydrates via `get_tree_entries(base_hash)`). Callers also invalidate/refresh this cache automatically on `snapshot_with_stats`, `snapshot_paths`, `restore_tree`, `checkout`, and `invalidate_tree_cache()`.
2. **Targeted Stat & Hash:** Normalizes and validates each path (`_resolve_workspace_relpath`), checks `.gitignore`/`.waymarkignore`, runs `os.lstat(disk_path)`, and queries `stat_cache` by primary key (`WHERE rel_path = ?`) without `cas.exists()` probes. Only modified/unseen files invoke `_read_file_bytes()` + `cas.put_bytes()`.
3. **No-Op Short Circuit:** If no tracked `(rel_posix, blob_sha256)` mapping changed relative to `base_hash`, returns `base_hash` immediately without sorting, hashing, or writing to `trees`.
4. **Bucketed Index & Delta `trees` Rows (`len(base_entries) > 2048`):**
   - On small trees (`<= 2048` entries), `snapshot_paths` computes `sorted(entries.items())` and stores a full JSON list in `trees`.
   - On large trees (`> 2048` entries), `snapshot_paths` updates `_BucketedTreeIndex` (sorted chunks of 512–1,024 entries), re-encodes only modified bucket(s), hashes `b"[" + b",".join(bucket_bytes) + b"]"` with `hashlib.sha256` (producing the exact canonical SHA-256), and persists a compact JSON delta row in `trees.entries_json`:
     ```json
     {"base":"<base_tree_hash>","upserts":[["rel/path","<sha256>"]],"deletes":["old/path"]}
     ```
   - `get_tree_entries(tree_hash)` iteratively walks `"base"` pointers backward until hitting the in-memory active tree cache or a full list row, then applies deltas forward cleanly.

### Canonical Merkle Tree Hashing

Every tracked entry is normalized to a POSIX relative path (`f"{prefix}/{entry.name}"` when nested, or `entry.name` at root), sorted lexicographically by path, serialized with compact JSON (`json.dumps(entries, separators=(",", ":"))`), and hashed:

```text
tree_hash = sha256(entries_json.encode("utf-8"))
```

Because `fs_write` and `fs_patch` write raw UTF-8 bytes (`\r\n` only when explicitly present or preserved on CRLF files) and all paths use `/`, identical workspace byte trees yield identical `tree_hash` values across Windows, macOS, and Linux.

### O(changed) Delta Restoration vs. Full Workspace Restore

`WorkspaceMerkle.restore_tree(tree_hash, *, base_tree_hash=None)` implements two restoration paths (both refreshing `self._set_tree_cache(tree_hash, target_entries)` upon completion):

1. **Fast Delta Path (`_restore_delta_from_base(tree_hash, base_tree_hash)`):**
   Used by `WaymarkEngine._try_replay()` when advancing workspace state to a known replay hit's `post_tree_hash`.
   - Returns immediately if `base_tree_hash == tree_hash`.
   - Computes `to_delete` and `to_write` in memory from `base_entries` vs `target_entries`.
   - Pre-validates relative paths (`_resolve_workspace_relpath`) and CAS blob presence (`cas.exists`) before modifying disk.
   - Unlinks `to_delete`, prunes empty parent directories deepest-first (`_prune_empty_dirs`), replaces colliding symlinks/empty dirs, writes `to_write` via `atomic_write_bytes`, and updates `stat_cache` only for touched paths.
2. **Full Disk-Scan Restore (`restore_tree(tree_hash)` with `base_tree_hash=None`):**
   Used by `ExecutionDAG.checkout()` where uncommitted edits or untracked files may exist on disk.
   - Pre-validates all `target_entries` paths and unique `blob_sha` objects before touching disk.
   - Scans non-ignored disk files via `_iter_tracked_disk_files`, unlinks files absent from `target_entries`, prunes empty parent directories deepest-first, selectively skips unchanged files via `stat_cache`/SHA-256 verification, writes differing/missing targets atomically, and syncs `stat_cache` in one transaction.

### Unified Diffing & Formatting (`diff_trees`, `format_tree_diff`, `_compute_single_file_delta`)

- `diff_trees(tree_a, tree_b, *, path_prefix=None)` compares two full entry dicts, optionally filtered by `_matches_path_prefix`, generating unified diffs (`difflib.unified_diff(..., lineterm="")`) and separating `binary` paths (`\x00` byte or `UnicodeDecodeError`). Used by `shell_exec`, `waymark_diff`, `waymark_diff_since`, and `/api/diff`.
- Single-file edits (`fs_write`, `fs_patch`, `fs_delete`) skip `diff_trees` entirely and call `WaymarkEngine._compute_single_file_delta()`, formatting a compact `n=1` unified diff directly from in-memory `pre_bytes`/`post_bytes` with `[waymark:workspace_delta added=... modified=... removed=...]` and feeding it through `spool_output()`.

---

## 4. Execution DAG, Branching & 0 ms Replay (`waymark/dag.py` & `waymark/engine.py`)

### Exact SQLite Schema (`meta`, `nodes`, `token_ledger`, & `event_log`)

`ExecutionDAG._init_schema()` initializes `meta`, `nodes`, `token_ledger`, `event_log`, and B-tree indexes inside `.waymark/waymark.db` idempotently (enabling zero-downtime v1.0/v1.1 -> v1.2 upgrades):

```sql
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('head_node_id', NULL);
INSERT OR IGNORE INTO meta (key, value) VALUES ('active_branch', 'main');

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

CREATE INDEX IF NOT EXISTS idx_replay_lookup
ON nodes(pre_tree_hash, tool_name, args_hash, is_deterministic);

CREATE INDEX IF NOT EXISTS idx_nodes_parent
ON nodes(parent_id);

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

CREATE INDEX IF NOT EXISTS idx_token_ledger_branch
ON token_ledger(branch);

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

CREATE INDEX IF NOT EXISTS idx_event_log_branch
ON event_log(branch);

CREATE INDEX IF NOT EXISTS idx_event_log_type
ON event_log(event_type);
```

Allowed `effect_kind` values (`VALID_EFFECT_KINDS`): `"read"`, `"direct_write"`, `"shell_delta"`, `"checkpoint"`, `"init"`.
Allowed `token_ledger.mechanism` values (`VALID_LEDGER_MECHANISMS`): `"cas_spool"`, `"replay_ref"`, `"merkle_diff"`, `"passthrough"`, with `est_tokens_saved = max(0, (raw_chars - emitted_chars) // 4)`.

### Canonical Argument Hashing (`canonicalize_args`)

```python
def canonicalize_args(args: dict[str, Any]) -> tuple[str, str]:
    args_json = json.dumps(args, sort_keys=True, separators=(",", ":"))
    args_hash = hashlib.sha256(args_json.encode("utf-8")).hexdigest()
    return args_json, args_hash
```

Sorting keys (`sort_keys=True`) and stripping whitespace (`separators=(",", ":")`) guarantees that semantically identical dictionaries always hash to the exact same `args_hash` regardless of Python dict insertion order or caller formatting.

### O(log N) Replay Lookup (`idx_replay_lookup`)

`ExecutionDAG.find_replay_hit(pre_tree_hash, tool_name, args_hash)` issues:

```sql
SELECT node_id, parent_id, branch_name, created_at, tool_name, args_json,
       args_hash, pre_tree_hash, post_tree_hash, output_json, exit_code,
       effect_kind, is_deterministic, duration_ms, replayed
FROM nodes
WHERE pre_tree_hash = ?
  AND tool_name = ?
  AND args_hash = ?
  AND is_deterministic = 1
  AND exit_code = 0
ORDER BY replayed ASC, node_id ASC
LIMIT 1;
```

Design invariants:
- **`is_deterministic = 1`:** Excludes non-deterministic `shell_exec`, `checkpoint`, and `init` nodes.
- **`exit_code = 0`:** Ensures transient or failed deterministic runs (e.g., `fs_read` on a missing file or `fs_patch` with no match) are never memoized as replay hits.
- **`ORDER BY replayed ASC, node_id ASC`:** Prefers the earliest authentic non-replayed execution node (`replayed = 0`) rather than chaining off synthetic replay nodes.
- **Lineage Replay (`WaymarkEngine.replay_lineage`):** Computes `dag.get_lineage(target_node_id)` (walking `parent_id` links up to root with a cycle-detection `seen` set), slices from `from_node_id` (or root), checks out `start_node` onto a replay branch, and sequentially dispatches each recorded step (`fs_read`, `fs_write`, `fs_patch`, `fs_delete`, `shell_exec`, `checkpoint`) through the engine so deterministic steps hit `_try_replay()` at `0ms`.

### Direct vs. Inferred Effects (`effect_kind`)

| Tool(s) | `effect_kind` | `is_deterministic` | Tree Snapshot Behavior |
| :--- | :--- | :--- | :--- |
| `fs_read` | `"read"` | `1` | Pre-validates target path (`Did you mean` hint if missing); uses `snapshot_paths([rel_posix])` (`post_tree_hash = pre_tree_hash`). |
| `fs_write`, `fs_patch`, `fs_delete` | `"direct_write"` | `1` | Pre-validates path/search (CRLF fallback + closest-match lines on `fs_patch`); uses HEAD for `pre_tree_hash`, `snapshot_paths([rel_posix])` for `post_tree_hash`, and direct single-file diff. |
| `shell_exec` | `"shell_delta"` | `1` if `deterministic=True`, else `0` | Full `merkle.snapshot()` before `subprocess.run` and unconditionally after process exit or `TimeoutExpired` (`exit_code = 124`) to capture indirect edits, additions, and deletions. |
| `checkpoint` | `"checkpoint"` | `0` | Full `merkle.snapshot_with_stats(verbose=verbose)` (`pre_tree_hash = post_tree_hash`). |
| `init` | `"init"` | `0` | Full initial `merkle.snapshot_with_stats(verbose=verbose)` (`pre_tree_hash = post_tree_hash`). |

### Mark-and-Sweep Garbage Collection (`ExecutionDAG.gc`)

1. **Mark Live Trees & Spooled Output Blobs:** Scans `SELECT pre_tree_hash, post_tree_hash, output_json FROM nodes;` to build `referenced_trees` and preserve any spooled `blob_hash` / `delta_blob_hash` digests referenced by live nodes.
2. **Resolve Live Delta Trees & Mark Live Blobs:** Loads `SELECT tree_hash, entries_json FROM trees;` and resolves each tree in `referenced_trees` (walking `"base"` chains for delta trees) to collect every live `blob_sha256` into `referenced_blobs`. If any live delta tree chains through an unreachable base tree, `gc()` materializes that live tree's `entries_json` into a self-contained sorted JSON list (`UPDATE trees`) before deleting unreachable bases.
3. **Sweep Unreachable Objects:** Computes `unreachable_blobs = sorted(set(cas.list_objects()) - referenced_blobs)` and sums `cas.object_disk_size(sha)` for accurate `reclaimed_bytes` telemetry.
4. **Commit & Unlink:** Inside one `BEGIN IMMEDIATE` SQLite transaction, updates any materialized live trees, deletes `unreachable_trees` from `trees`, and removes `stat_cache` rows referencing `unreachable_blobs` (so foreign-key integrity on `nodes` is preserved). Then calls `cas.delete(sha)` for each unreachable blob.

---

## 4A. Token-Saving Layer: Slicing, Deltas, Replay Refs & Loop Guard (v1.1)

- **Configuration Hierarchy (`waymark/config.py` + `waymark/policy.py`):**
  1. `CapabilityPolicy.get_max_output_chars(tool_name, command, path)` checks per-command `exec_rules`, per-path `read_rules`/`write_rules`, `tool_rules`, and policy-level `max_output_chars`.
  2. `.waymark/config.json` (`WaymarkConfig.from_workspace`, loaded lazily) supplies `output_spool_chars` (`4000`), `spool_head_lines` (`25`), `spool_tail_lines` (`35`), `error_window_radius` (`5`), `max_error_window_lines` (`15`), `max_line_chars` (`500`), and `replay_dedup_mode` (`"reference"`).
- **Error-Weighted Slicing (`waymark/slicer.py`):**
  - When output length exceeds `effective_spool_chars` (unless `expand=True`), `cas.put_text()` stores the raw payload and computes `blob_hash`.
  - `select_line_indices()` picks `head` and `tail`; for `exit_code != 0`, scans with case-insensitive `ERROR|FATAL|Exception:|Traceback|FAILURES|Caused by:`, locates the **first** match `idx`, extracts `[idx - radius : idx + radius + 1]` clamped symmetrically to `max_error_window_lines`, sorts/deduplicates all indices, truncates rendered lines at `max_line_chars` (`... [truncated]`), emits `... [N lines omitted] ...` gap markers, and appends the `[waymark:cas_spool ...]` footer.
- **Post-Mutation Workspace Deltas:** When `pre_tree_hash != post_tree_hash`, `fs_write`/`fs_patch`/`fs_delete` compute a compact `n=1` single-file delta via `_compute_single_file_delta()`, while `shell_exec` calls `merkle.diff_trees()` + `format_tree_diff()`. Both pass the formatted delta through `spool_output()`, attaching `workspace_delta` (and `delta_blob_hash` if spooled).
- **Active-Branch Replay Reference Deduplication:** In `_try_replay()`, `dag.has_branch_emitted_replay(active_branch, pre_tree_hash, tool_name, args_hash)` checks whether the cached result was already emitted on `active_branch`. When `True`, `replay_dedup_mode == "reference"`, and `not expand`, emits `[waymark:replay_hit checkpoint="<id>" status="unchanged" raw_chars=<n> saved_tokens=~<est> — pass expand=true if full output is needed]`. When `expand=True`, previously spooled payloads are rehydrated from CAS via `cas.get_text(blob_hash)`.
- **Loop Guard:** `normalize_command()` collapses unquoted whitespace runs while preserving quoted literals. `dag.count_consecutive_failed_commands()` walks backwards along HEAD's `parent_id` chain on `active_branch`; on 2+ consecutive identical `exit_code != 0` runs, appends `[waymark:loop_guard] ...` to `stderr` (after spooling so the warning is never hidden).

---

## 4B. Structured Observability, Metrics & Localhost HTTP/SSE Server (v1.2)

### Event Recording & Opt-In NDJSON Stream

`WaymarkEngine` records structured events into `event_log` (and optionally appends single-line UTF-8 JSON objects to `.waymark/logs/events.ndjson` when `WaymarkConfig.enable_ndjson_log` is `True`):
- `tool_exec`: Fresh execution of `fs_*`, `shell_exec`, `init`, `checkpoint`, `waymark_read_slice`, or `waymark_diff_since`, capturing wall-clock `duration_ms`, `exit_code`, `policy_verdict="allow"`, optional `blob_hash`, and summary.
- `replay_hit`: Deterministic cache hit or replay reference pointer (`duration_ms=0`).
- `policy_block`: Raised `PolicyViolationError` on path or command checks (`policy_verdict="deny"`).
- `loop_guard`: Consecutive identical failing command warning emitted alongside the failing `tool_exec` node.
- `checkout`, `branch_create`, `branch_delete`, `gc`: Recorded atomically inside `BEGIN IMMEDIATE` transactions across CLI, MCP, and UI actions.

### Metrics Aggregator (`ExecutionDAG.get_metrics` / `WaymarkEngine.get_metrics`)

`get_metrics(branch=None)` merges `get_token_stats(branch)` with `compression_pct`, linear-interpolated `avg_duration_ms`, `p50_duration_ms`, and `p95_duration_ms` over `event_type IN ('tool_exec', 'replay_hit')`, per-tool `by_tool` breakdowns, `event_counts` and `error_rate` (`exit_code != 0`), estimated replay time saved (`est_time_saved_ms`), and repo storage footprint (`cas_object_count`, `cas_total_bytes`, `db_bytes`, `active_branch`, `branch_count`, `node_count`).

### Localhost HTTP + SSE Server (`waymark/ui_server.py`)

- **Port Binding & Windows Socket Safety:** `WaymarkHTTPServer` subclasses `http.server.ThreadingHTTPServer` with `daemon_threads = True` and `allow_reuse_address = os.name != "nt"` (preventing Windows `SO_REUSEADDR` dual-binding so occupied ports properly trigger `WSAEADDRINUSE` and auto-increment from `port` up to `+20`).
- **CSRF & Origin Guardrails:** Generates a 32-char hex session token (`secrets.token_hex(16)`), prints `http://127.0.0.1:<port>/?token=<token>`, and enforces `Host`, `Sec-Fetch-Site`, `Origin`/`Referer`, and constant-time `X-Waymark-Token` validation on all `POST` routes (`403 Forbidden` on failure).
- **Concurrency (`409 Conflict`):** Mutating `POST` routes (`/api/checkout`, `/api/branch`, `/api/branch/delete`, `/api/gc`) run inside `BEGIN IMMEDIATE` transactions with `timeout=5.0` / `busy_timeout=5000`; `sqlite3.OperationalError` lock errors return HTTP `409 Conflict` before modifying workspace files.
- **Endpoints:** `GET /`, `GET /api/overview`, `GET /api/dag`, `GET /api/logs`, `GET /api/diff`, `GET /api/blob/<sha256>`, `GET /api/events` (0.5 s SSE watermark polling with `shutdown_event` fast-exit), `POST /api/checkout`, `POST /api/branch`, `POST /api/branch/delete`, and `POST /api/gc`.

---

## 5. Capability Sandbox & Pre-Execution Firewall (`waymark/policy.py`)

`CapabilityPolicy` enforces security rules **before** any filesystem read/write or shell process runs, raising `PolicyViolationError(action, target, rule, reason)` (with `.to_dict()` for structured error payloads).

### Path Canonicalization & Symlink Escape Defense

`_resolve_confined_path(raw_path, action)` executes:
1. Rejects non-string, empty/whitespace-only, or NUL-containing paths (`rule="invalid_path"`).
2. Builds `unresolved` (`Path(raw_path)` if absolute, else `workspace_root / raw_path`) and resolves symlinks and `..` segments via `resolved = unresolved.resolve(strict=False)`.
3. Verifies `resolved.is_relative_to(self._workspace_resolved)` and `resolved != self._workspace_resolved` (`rule="workspace_confinement"`).
4. Computes `rel_posix = resolved.relative_to(self._workspace_resolved).as_posix()`.
5. Also computes `raw_rel_posix` lexically using `os.path.abspath(unresolved)` relative to `os.path.abspath(self.workspace_root)`. Using `abspath` on both sides ensures macOS `/var -> /private/var` temp-directory symlinks work reliably while allowing `_check_path_globs()` to test **both** `rel_posix` and `raw_rel_posix` against `deny_globs`—blocking an internal workspace symlink `alias.txt -> .env` from bypassing `.env` protection.

### Glob Precedence & Matching Semantics

`_check_path_globs()` evaluates rules in strict order:
1. **`deny_globs` (`match_ancestors=True`):** Evaluated first across both `rel_posix` and `raw_rel_posix`. Unanchored patterns (like `.env*` or `.git`) match any segment in the path; `dir/**` patterns also match `dir` itself. Deny always overrides allow.
2. **`allow_read` / `allow_write` (`match_ancestors=False`):** Evaluated against `rel_posix`. Unanchored patterns (like `*.py`) match only the file basename (`parts[-1]`), preventing a directory named `evil.py/secret.txt` from matching `*.py`.

Globs are compiled via `waymark.merkle._glob_to_regex`, converting `*` to `[^/]*`, `**/` to `(?:.+/)?`, `?` to `[^/]`, and `[...]` character classes consistently across Python 3.10+ and all OSes.

### Quote-Aware Shell Firewall (`check_exec`)

1. **Empty / NUL Guard:** Rejects blank commands or NUL bytes (`rule="invalid_command"`).
2. **Global `deny_exec_patterns` Scan:** Runs `_compile_deny_exec_regex(pattern)` across the **entire** command string before splitting. For alphanumeric tokens, applies `(?<![a-z0-9_])...(?:\.exe)?(?![a-z0-9_])` case-insensitively—blocking `curl`, `curl.exe`, `CURL`, `rm -rf`, `git push`, and `Invoke-WebRequest` even inside subshells (`$(curl ...)`) or chained pipelines, without false-positiving on unrelated substrings like `libcurl_test.py`.
3. **Quote-Aware Segmentation (`_split_shell_segments`):** Splits the command on unquoted `;`, `&&`, `||`, `|`, `\n`, and `\r` while respecting `'...'`, `"..."`, and `\"` inside double quotes. Thus `python -c "a = 1; b = 2"` stays a single allowed segment, whereas `python -V && whoami` splits into two segments and fails when `whoami` is checked.
4. **Prefix Matching (`_segment_matches_allow_exec`):**
   - Permits `"*"` wildcard in `allow_exec`.
   - Extracts the leading token via `_extract_leading_token()`. If `Path(token).resolve(strict=False) == self._sys_exe_resolved` (the active Python interpreter), normalizes the segment candidate to `"python ..."` so `sys.executable` invocations with spaces in user paths (common on Windows) match `"python"` in `allow_exec` without permitting arbitrary `./python` binaries.
   - Single-word prefixes match `^<prefix>(?:\.exe)?(?:\s|$)`; multi-word prefixes (like `"git status"`) match `^<prefix>(?:\s|$)`.

---

## 6. Zero-Dependency Stdio MCP Wire Protocol (`waymark/mcp_server.py`)

### Dual Binary Framing (`newline` & `Content-Length`)

On Windows, Python text-mode `sys.stdout` translates `\n` to `\r\n`, which breaks both newline-delimited JSON parsers and `Content-Length` byte counts. `WaymarkMCPServer` eliminates `\r\n` corruption by:
- Calling `_set_binary_stdio_windows()` (`msvcrt.setmode(fd, os.O_BINARY)`) on `sys.stdin` and `sys.stdout` when using standard descriptors.
- Reading and writing raw UTF-8 bytes directly on `in_stream` (`sys.stdin.buffer`) and `out_stream` (`sys.stdout.buffer`).
- Auto-detecting the client's framing per request in `_read_message()`:
  - If the first non-whitespace byte is `{` or `[`, sets `self._framing = "newline"` and parses the single UTF-8 JSON line; `_write_message()` responds with `encoded + b"\n"`.
  - Otherwise parses HTTP-style header lines until the blank line, extracts case-insensitive `content-length`, reads exact bytes via `_read_exact()`, sets `self._framing = "content-length"`, and responds with `Content-Length: <N>\r\n\r\n<encoded>`.

### JSON-RPC 2.0 State Machine, Compact Payloads & Error Mapping

- **Notifications:** Any message lacking `"id"` or having a `method` starting with `"notifications/"` (including `"notifications/initialized"`) returns `None` from `handle_request()` and produces **no** wire response, strictly obeying JSON-RPC 2.0.
- **`initialize`:** Echoes `params.protocolVersion` if provided (default `DEFAULT_PROTOCOL_VERSION = "2024-11-05"`), advertises `capabilities: {"tools": {"listChanged": False}}`, and reports `serverInfo: {"name": "waymark", "version": "1.2.0"}`.
- **`ping`:** Returns `{}`.
- **`tools/list`:** Returns `{"tools": TOOL_DEFINITIONS}` (all 12 tools with strict JSON Schema `inputSchema` and `additionalProperties: False`; `waymark_checkpoint` exposes an optional `verbose: bool = False` flag controlling per-file warning output).
- **Compact Tool Responses (`_tool_result`):** Serializes `content[0].text` with compact JSON (`json.dumps(payload, separators=(",", ":"), ensure_ascii=False)`, eliminating multi-line `indent=2` whitespace bloat) alongside `structuredContent`.
- **`tools/call`:**
  - Validates tool arguments strictly against `_TOOL_SCHEMAS` via `_validate_tool_arguments()` (rejecting unknown keys, type mismatches, failed `minimum`/`minLength`/`pattern` constraints, and missing required arguments).
  - Protocol errors (`-32700` parse error, `-32600` invalid request / empty batch, `-32601` method not found, `-32602` invalid params or unknown tool) return JSON-RPC `"error"` objects.
  - Tool-level exceptions (`PolicyViolationError`, `WaymarkStorageError` / `ObjectNotFoundError` / `CorruptObjectError`, `NodeNotFoundError`, `TreeNotFoundError`, `ValueError`, `TypeError`, missing argument `KeyError`) and `ok: False` outcomes return valid JSON-RPC results with `"isError": true` and structured details inside both `content[0].text` and `structuredContent`, keeping the MCP server session alive so the agent can inspect the error and recover or rewind.

---

## 7. Performance Characteristics, Bottlenecks & Scaling Limits

### Measured 500-File Benchmark (`benchmarks/bench_snapshot.py`)

Baseline measured on Windows 10, Python 3.11.16 with 500 synthetic Python modules (501 tracked files total including `.waymarkignore`):

| Benchmark | Workload | Elapsed (ms) | Details / Speedup |
| :--- | :--- | ---: | :--- |
| Cold Snapshot (`init`) | 500 files hashed + zlib CAS | 4238.55 | 0 cache hits, 500 blobs written |
| Warm Snapshot (`stat_cache`) | 500 files (avg of 5 runs) | 106.01 | 501 hits (40.0x faster) |
| Checkout Restore | 20 modified, 5 added, 5 deleted | 291.96 | `written=25`, `deleted=5`, `unchanged=476` |
| Fresh `shell_exec` | Subprocess AST scan + delta capture | 857.62 | `reported=738ms`, `replayed=False` |
| Cached Replay Hit | Same `pre_tree_hash` + args | 93.86 | `reported=0ms` (9.1x faster wall-clock) |

*(Note: In `bench_snapshot.py`, the 501st tracked file is `.waymarkignore`, which `engine.init()` creates inside the workspace.)*

### 283k-File Monorepo Scaling Optimization

On a seeded 283,680-entry workspace (`283,679` entries in SQLite `trees` + `1` live target file) on Windows, Python 3.11.16:
- Replacing full pre/post `snapshot()` scans + `diff_trees()` with `snapshot_paths([rel_posix])`, `_BucketedTreeIndex`, and delta `trees` rows dropped warm single-file `fs_patch` latency to **`57.1ms–85.7ms`** (`cold_ms=1277.2` on first cold tree hydration when `_active_tree_entries` is not yet resident).
- Preloading CAS digests via `list_objects()` replaces `O(N)` individual `.is_file()` checks during full `snapshot_with_stats()` walks.
- Loading `.gitignore` alongside expanded `DEFAULT_WAYMARKIGNORE` rules (`build/`, `.gradle/`, `dist/`, `out/`, `target/`, `.idea/`, archives) and pruning `dir/**` directories before `os.scandir` descends keeps full scans (`init`, `checkpoint`, `shell_exec`) proportional to tracked source files rather than build artifacts.

### Remaining Scaling Limits & Future Upgrades

1. **Cold Write Amplification on Windows NTFS:** Each unique blob write creates and closes a `NamedTemporaryFile` and executes `os.replace()`. Across many new files on NTFS during initial `init`, this remains the dominant cold-snapshot cost.
2. **Cold Process Startup & First Tree Hydration:** Short-lived CLI commands open `.waymark/waymark.db` fresh per invocation; for 283k-entry repos, the first incremental edit after process start pays one-time deserialization of the active tree manifest before reaching `<100ms` warm incremental speed in persistent MCP/engine sessions.
3. **In-Memory Blob Compression & 10 MB Threshold:** `put_bytes()` and `get_bytes()` read and decompress whole blobs in memory, capped cleanly at `DEFAULT_MAX_FILE_SIZE_BYTES = 10 MB` to prevent OOM stalls on large binaries.
4. **Process-Level (Not Kernel-Level) Isolation:** `shell_exec` enforces `allow_exec` / `deny_exec_patterns` statically prior to execution. If `policy.json` is relaxed to allow arbitrary scripts (`"*"`), `waymark` cannot intercept external network calls or roll back writes outside `workspace_root`.
5. **v2.0 Roadmap Candidates:** Packfile compaction for `.waymark/objects/`, optional OS filesystem watchers (`ReadDirectoryChangesW`/`inotify`/`FSEvents`) for `O(changed)` external-edit detection before `shell_exec`, and optional kernel sandbox wrappers (`bwrap`/`sandbox-exec`/AppContainer).
