# `waymark` v1.2 Internals & Architecture Reference

This document details the storage layout, SQLite schemas, cryptographic hashing, fast-path algorithms, token-saving slicing/telemetry layer, structured `event_log` observability, localhost HTTP/SSE UI server, security firewall, and wire protocol implemented in `waymark` v1.2. Every table name, column, flag, exception class, and algorithm corresponds directly to the modules under `waymark/`.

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

## 1. System Architecture & Data Flow

`waymark` uses a **two-tier local storage model** anchored under `<workspace_root>/.waymark/`:

1. **Tier 1 — Content-Addressable Blob Store (`.waymark/objects/`):** Managed by `ContentAddressableStore` (`waymark/cas.py`). Stores immutable, `zlib`-compressed file payloads and spooled large tool outputs sharded by SHA-256 prefix (`<sha256[:2]>/<sha256[2:]>`).
2. **Tier 2 — SQLite WAL State Database (`.waymark/waymark.db`):** Managed jointly by `WorkspaceMerkle` (`waymark/merkle.py`) and `ExecutionDAG` (`waymark/dag.py`). Stores the `stat_cache` index, canonical Merkle `trees`, `meta` pointers (`head_node_id`, `active_branch`), the branching `nodes` DAG, and the `token_ledger` telemetry table.

Supporting configuration, slicing, and UI modules:
- `.waymark/policy.json` — Loaded by `CapabilityPolicy` (`waymark/policy.py`), supporting per-rule/per-tool `max_output_chars` overrides via `PolicyRule`.
- `.waymark/config.json` — Loaded lazily by `WaymarkConfig` (`waymark/config.py`) with safe defaults when missing (`enable_ndjson_log`, `ui_host`, `ui_port` added in v1.2).
- `waymark/slicer.py` — Implements error-weighted line slicing (`select_line_indices`), `spool_output`, `read_cas_slice`, and `format_replay_hit_pointer`.
- `waymark/ui_server.py` + `waymark/static/index.html` — Zero-dependency `ThreadingHTTPServer` + SSE dashboard server and embedded GitUp-style single-page UI.
- `.waymarkignore` — Loaded by `IgnoreMatcher` (`waymark/merkle.py`).

### End-to-End Lifecycle of a Single Tool Invocation

When an agent calls `waymark_write` (via `mcp_server.py`) or a user runs `waymark exec` (via `cli.py`), execution flows through seven deterministic stages:

1. **Ingress (`cli.py` / `mcp_server.py`):** Parses CLI flags or decodes a JSON-RPC 2.0 `tools/call` message (`_read_message` -> `handle_request` -> `_dispatch_tool`), delegating to `WaymarkEngine` (`waymark/engine.py`).
2. **Pre-Execution Firewall (`policy.py`):** Before any filesystem I/O, hashing, or subprocess creation, `WaymarkEngine` invokes `policy.check_read()`, `policy.check_write()`, or `policy.check_exec()`. Any violation immediately raises `PolicyViolationError` (leaving the workspace and DAG untouched).
3. **Argument Canonicalization (`engine.py`):** `canonicalize_args()` builds a sorted, compact JSON string (`json.dumps(args, sort_keys=True, separators=(",", ":"))`) and computes `args_hash = sha256(args_json)`. File tools normalize `path` to POSIX `rel_posix` *before* hashing so Windows and POSIX callers share identical hashes.
4. **Pre-State Snapshot (`merkle.py` + `cas.py`):** `merkle.snapshot()` scans tracked files using `os.scandir`, reuses cached `blob_sha256` digests from `stat_cache` when `(mtime_ns, size_bytes)` and `cas.exists()` match, writes any changed blobs to `.waymark/objects/`, persists the canonical tree in `trees`, and yields `pre_tree_hash`.
5. **0 ms Replay Lookup (`engine.py` + `dag.py`):** For deterministic tools (`fs_read`, `fs_write`, `fs_patch`, `fs_delete`, or `shell_exec` with `deterministic=True`) when `replay_enabled=True`, `_try_replay()` queries `dag.find_replay_hit(pre_tree_hash, tool_name, args_hash)` over the `idx_replay_lookup` index.
   - **On Cache Hit:** If `post_tree_hash != pre_tree_hash`, calls `merkle.restore_tree(post_tree_hash, base_tree_hash=pre_tree_hash)` in `O(changed)` time, inserts a fast-forwarded DAG node with `duration_ms=0, replayed=1`, and returns the cached result immediately.
   - **On Cache Miss:** Proceeds to step 6.
6. **Tool Execution & Post-State Capture (`engine.py`):**
   - `fs_read`: Reads UTF-8 bytes without modifying disk (`post_tree_hash = pre_tree_hash`).
   - `fs_write`, `fs_patch`, `fs_delete`: Applies atomic write (`atomic_write_bytes`) or unlink (`safe_unlink`), then runs `merkle.snapshot()` to compute `post_tree_hash`.
   - `shell_exec`: Runs `subprocess.run(..., shell=True)` with `PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`, and `PYTHONDONTWRITEBYTECODE=1` (by default, preventing stale `.pyc` bytecode caches on rapid equal-size edits), then unconditionally runs `merkle.snapshot()` (even on non-zero exit or `TimeoutExpired`) to capture indirect workspace mutations.
7. **DAG Commit (`dag.py`):** `dag.record_node()` inserts the node row with `parent_id = head_node_id`, updates `meta.head_node_id` and `meta.active_branch` in a single SQLite transaction, and returns the structured payload.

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

Because `os.rename()` raises `FileExistsError` on Windows when the destination exists, every file write in `cas.py`, `merkle.py`, `policy.py`, and `engine.py` goes through two shared primitives in `waymark/cas.py`:

- **`atomic_write_bytes(dest: Path, data: bytes)`:**
  1. Ensures `dest.parent.mkdir(parents=True, exist_ok=True)`.
  2. Creates a unique temporary file **in the same directory** (`tempfile.NamedTemporaryFile(mode="wb", dir=dest.parent, prefix=".tmp_", delete=False)`) so `os.replace()` stays on the same filesystem volume and avoids `EXDEV`.
  3. Writes bytes and calls `handle.flush()` before closing.
  4. Executes `os.replace(tmp_path, dest)`. If Windows raises `PermissionError` because an existing destination carries `FILE_ATTRIBUTE_READONLY` (`0o444`), `_make_writable(dest)` sets `stat.S_IWUSR | stat.S_IRUSR` (falling back to `os.chmod(dest, 0o666)`) and retries `os.replace()`.
  5. In an `except BaseException:` block, unlinks `tmp_path` via `safe_unlink()` so interrupted writes leave zero orphan temp files.
- **`safe_unlink(path: Path)`:** Attempts `path.unlink()`, ignores `FileNotFoundError`, and on `PermissionError` calls `_make_writable(path)` before retrying once. In `cas.delete()`, after unlinking the object, `obj_path.parent.rmdir()` opportunistically prunes empty two-character fanout directories.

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

## 3. Tier 2 Storage & Snapshot Engine (`waymark/merkle.py`)

### SQLite Connection Settings, Transactions & Schema

`open_waymark_db(db_path, *, timeout=5.0, check_same_thread=True)` opens `.waymark/waymark.db` with `timeout=5.0` and configures connection pragmas:

```sql
PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
```

`sqlite_tx(conn, *, immediate=False)` manages atomic transactions: outermost calls start `BEGIN` (or `BEGIN IMMEDIATE` for mutating lifecycle operations like `checkout`, `delete_branch`, and `gc`), while nested calls inside an active transaction use SQLite `SAVEPOINT` / `RELEASE SAVEPOINT` so multi-step operations commit atomically without partial commits. Schema initialization (`_init_schema()`) checks `sqlite_master` first so read-only queries never acquire unnecessary write locks when all tables already exist.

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

### The `stat_cache` Fast-Path & Self-Healing

During `WorkspaceMerkle.snapshot_with_stats()`:

1. **Single-Query Load:** Loads all rows from `stat_cache` into an in-memory map `{rel_path: (mtime_ns, size_bytes, blob_sha256)}` once per snapshot rather than issuing `N` individual `SELECT`s.
2. **Non-Following Directory Scan (`_iter_tracked_disk_files`):** Walks `workspace_root` iteratively using `os.scandir(current_dir)`.
   - **Symlinks (`entry.is_symlink()`):** Never followed. Unignored symlinks are skipped with a recorded warning (`"Skipped symlink: <rel_posix>"`).
   - **Directories (`entry.is_dir(follow_symlinks=False)`):** Checked against `IgnoreMatcher.is_ignored(rel_posix, is_dir=True)` *before* pushing onto the stack, pruning `.git/`, `.waymark/`, `node_modules/`, `.venv/`, and `target/` in `O(1)`.
   - **Files (`entry.is_file(follow_symlinks=False)`):** Checked against `IgnoreMatcher.is_ignored(rel_posix, is_dir=False)`. Reads `entry.stat(follow_symlinks=False)` (on Windows, `FindFirstFile`/`FindNextFile` already caches size and `mtime_ns` in the `DirEntry`).
3. **Oversized File Guard:** Files exceeding `max_file_size_bytes` (default `DEFAULT_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024` bytes) are skipped with a warning and omitted from `seen_paths` (so if a previously tracked file grows past 10 MB, it is purged from `stat_cache`).
4. **Fast-Path Check & Self-Healing:**
   - **Cache Hit:** If `rel_posix` is in `cached_rows`, `cached[0] == mtime_ns`, `cached[1] == size_bytes`, **and** `self.cas.exists(cached[2])` is `True`, `blob_sha256 = cached[2]` is reused **without calling `_read_file_bytes()`**.
   - **Cache Miss / Self-Heal:** If any condition fails (new file, modified `mtime_ns` or `size_bytes`, or missing CAS blob file), `_read_file_bytes()` reads the file, `cas.put_bytes(data)` stores/deduplicates it, and `(rel_posix, mtime_ns, size_bytes, blob_sha256)` is queued for upsert.
5. **Atomic Batch Commit:** Deleted paths (`rel_path not in seen_paths`) are removed from `stat_cache`, queued upserts are applied with `executemany`, and the tree row is inserted with `INSERT OR IGNORE INTO trees` inside one SQLite transaction.

### Canonical Merkle Tree Hashing

Every tracked entry is normalized to a POSIX relative path (`f"{prefix}/{entry.name}"` when nested, or `entry.name` at root), sorted lexicographically by path (`entries.sort(key=lambda item: item[0])`), serialized with compact JSON (`json.dumps(entries, separators=(",", ":"))`), and hashed:

```text
tree_hash = sha256(entries_json.encode("utf-8"))
```

Because `fs_write` and `fs_patch` write raw UTF-8 bytes without `\r\n` newline conversion and all paths use `/`, identical workspaces yield identical `tree_hash` values across Windows, macOS, and Linux.

### O(changed) Delta Restoration vs. Full Workspace Restore

`WorkspaceMerkle.restore_tree(tree_hash, *, base_tree_hash=None)` implements two restoration paths:

1. **Fast Delta Path (`_restore_delta_from_base(tree_hash, base_tree_hash)`):**
   Used by `WaymarkEngine._try_replay()` immediately after `merkle.snapshot()` confirms the workspace on disk matches `pre_tree_hash`.
   - If `base_tree_hash == tree_hash`, returns immediately with `written=[]`, `deleted=[]`.
   - Loads `base_entries` and `target_entries` from `trees`.
   - Computes the exact symmetric delta in memory:
     - `to_delete`: keys in `base_entries` absent from `target_entries`.
     - `to_write`: items in `target_entries` where `base_entries.get(rel_posix) != blob_sha`.
   - Pre-validates relative paths (`_resolve_workspace_relpath`) and CAS blob presence (`cas.exists`) for `to_write`.
   - Unlinks `to_delete`, prunes empty parent directories deepest-first (`_prune_empty_dirs`), replaces any colliding symlinks/empty dirs, decompresses and atomically writes `to_write` via `atomic_write_bytes`, and updates `stat_cache` **only** for deleted/written paths. Unchanged files incur zero disk syscalls.

2. **Full Disk-Scan Restore (`restore_tree(tree_hash)` with `base_tree_hash=None`):**
   Used by `ExecutionDAG.checkout()` where uncommitted edits or untracked files may exist on disk.
   - **Pre-validation:** Validates all `target_entries` paths via `_resolve_workspace_relpath` (caching resolved parent safety checks in `parent_cache`) and checks unique `blob_sha` existence (`checked_blobs` set) *before* touching disk.
   - **Step 1 & 2 (Delete & Prune):** Scans non-ignored disk files via `_iter_tracked_disk_files`, unlinks any tracked file not in `target_entries`, and prunes empty parent directories deepest-first (never deleting `workspace_root` or ignored directories). Note: deleting obsolete files *before* writing ensures file-to-directory and directory-to-file path swaps succeed cleanly.
   - **Step 3 (Selective Atomic Write):** For each target file present in `disk_entry_map`, checks `disk_entry.stat(follow_symlinks=False)` against `stat_cache` (or falls back to SHA-256 of disk bytes). Files already matching `target_sha` are skipped without overwriting. Differing or missing files are read/verified via `cas.get_bytes(target_sha)` and written via `atomic_write_bytes`.
   - **Step 4 (`stat_cache` Sync):** Deletes stale `stat_cache` keys and batch-upserts updated `(mtime_ns, size_bytes, target_sha)` tuples in a single SQLite transaction.

### Unified Diffing & Formatting (`diff_trees`, `format_tree_diff`)

`diff_trees(tree_a, tree_b, *, path_prefix=None)` computes sorted `added`, `removed`, and `modified` lists (optionally filtered to `path_prefix` via `_matches_path_prefix`). For each changed path, `_decode_utf8_lines()` retrieves the CAS blob, rejects binary files (presence of `\x00` or `UnicodeDecodeError`), and generates unified diff text via `difflib.unified_diff(..., lineterm="")`, placing non-UTF-8 paths into `binary`. `format_tree_diff()` formats the summary header and hunks for post-mutation deltas (`workspace_delta`) and `waymark_diff_since`.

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
| :---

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

--- | :---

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

--- | :---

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

--- | :---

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

--- |
| `fs_read` | `"read"` | `1` | Pre-snapshot only (`post_tree_hash = pre_tree_hash`). |
| `fs_write`, `fs_patch`, `fs_delete` | `"direct_write"` | `1` | Pre-snapshot before mutation + post-snapshot immediately after atomic write/unlink. |
| `shell_exec` | `"shell_delta"` | `1` if `deterministic=True`, else `0` | Pre-snapshot before `subprocess.run` + post-snapshot unconditionally after process exit or `TimeoutExpired` (`exit_code = 124`) to capture indirect file additions, edits, and deletions. |
| `checkpoint` | `"checkpoint"` | `0` | Single snapshot (`pre_tree_hash = post_tree_hash`). |
| `init` | `"init"` | `0` | Single initial snapshot (`pre_tree_hash = post_tree_hash`). |

### Mark-and-Sweep Garbage Collection (`ExecutionDAG.gc`)

1. **Mark Live Trees & Spooled Output Blobs:** Scans `SELECT pre_tree_hash, post_tree_hash, output_json FROM nodes;` to build `referenced_trees` and preserve any spooled `blob_hash` / `delta_blob_hash` digests referenced by live nodes.
2. **Mark Live Tree Blobs & Identify Dead Trees:** Iterates `SELECT tree_hash, entries_json FROM trees;`. For every live tree, parses `entries_json` and adds every `blob_sha256` to `referenced_blobs`. All other `tree_hash` rows go into `unreachable_trees`.
3. **Sweep Unreachable Objects:** Computes `unreachable_blobs = sorted(set(cas.list_objects()) - referenced_blobs)` and sums `cas.object_disk_size(sha)` for accurate `reclaimed_bytes` telemetry.
4. **Commit & Unlink:** Inside one SQLite transaction, deletes `unreachable_trees` from `trees` and removes `stat_cache` rows referencing `unreachable_blobs` (so foreign-key integrity on `nodes` is preserved). Then calls `cas.delete(sha)` for each unreachable blob.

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

## 4A. Token-Saving Layer: Slicing, Deltas, Replay Refs & Loop Guard (v1.1)

- **Configuration Hierarchy (`waymark/config.py` + `waymark/policy.py`):**
  1. `CapabilityPolicy.get_max_output_chars(tool_name, command, path)` checks per-command `exec_rules`, per-path `read_rules`/`write_rules`, `tool_rules`, and policy-level `max_output_chars`.
  2. `.waymark/config.json` (`WaymarkConfig.from_workspace`, loaded lazily) supplies `output_spool_chars` (`4000`), `spool_head_lines` (`25`), `spool_tail_lines` (`35`), `error_window_radius` (`5`), `max_error_window_lines` (`15`), `max_line_chars` (`500`), and `replay_dedup_mode` (`"reference"`).
- **Error-Weighted Slicing (`waymark/slicer.py`):**
  - When output length exceeds `effective_spool_chars` (unless `expand=True`), `cas.put_text()` stores the raw payload and computes `blob_hash`.
  - `select_line_indices()` picks `head` and `tail`; for `exit_code != 0`, scans with case-insensitive `ERROR|FATAL|Exception:|Traceback|FAILURES|Caused by:`, locates the **first** match `idx`, extracts `[idx - radius : idx + radius + 1]` clamped symmetrically to `max_error_window_lines`, sorts/deduplicates all indices, truncates rendered lines at `max_line_chars` (`... [truncated]`), emits `... [N lines omitted] ...` gap markers, and appends the `[waymark:cas_spool ...]` footer.
- **Post-Mutation Workspace Deltas:** When `pre_tree_hash != post_tree_hash`, `WaymarkEngine` calls `merkle.diff_trees()` + `format_tree_diff()` and passes the delta through `spool_output()`, attaching `workspace_delta` (and `delta_blob_hash` if spooled).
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

## 6. Zero-Dependency Stdio MCP Wire Protocol (`waymark/mcp_server.py`)

### Dual Binary Framing (`newline` & `Content-Length`)

On Windows, Python text-mode `sys.stdout` translates `\n` to `\r\n`, which breaks both newline-delimited JSON parsers and `Content-Length` byte counts. `WaymarkMCPServer` eliminates `\r\n` corruption by:
- Calling `_set_binary_stdio_windows()` (`msvcrt.setmode(fd, os.O_BINARY)`) on `sys.stdin` and `sys.stdout` when using standard descriptors.
- Reading and writing raw UTF-8 bytes directly on `in_stream` (`sys.stdin.buffer`) and `out_stream` (`sys.stdout.buffer`).
- Auto-detecting the client's framing per request in `_read_message()`:
  - If the first non-whitespace byte is `{` or `[`, sets `self._framing = "newline"` and parses the single UTF-8 JSON line; `_write_message()` responds with `encoded + b"\n"`.
  - Otherwise parses HTTP-style header lines until the blank line, extracts case-insensitive `content-length`, reads exact bytes via `_read_exact()`, sets `self._framing = "content-length"`, and responds with `Content-Length: <N>\r\n\r\n<encoded>`.

### JSON-RPC 2.0 State Machine & Error Mapping

- **Notifications:** Any message lacking `"id"` or having a `method` starting with `"notifications/"` (including `"notifications/initialized"`) returns `None` from `handle_request()` and produces **no** wire response, strictly obeying JSON-RPC 2.0.
- **`initialize`:** Echoes `params.protocolVersion` if provided (default `DEFAULT_PROTOCOL_VERSION = "2024-11-05"`), advertises `capabilities: {"tools": {"listChanged": False}}`, and reports `serverInfo: {"name": "waymark", "version": "1.2.0"}`.
- **`ping`:** Returns `{}`.
- **`tools/list`:** Returns `{"tools": TOOL_DEFINITIONS}` (all 12 tools with strict JSON Schema `inputSchema` and `additionalProperties: False`).
- **`tools/call`:**
  - Validates tool arguments strictly against `_TOOL_SCHEMAS` via `_validate_tool_arguments()` (rejecting unknown keys, type mismatches, failed `minimum`/`minLength`/`pattern` constraints, and missing required arguments).
  - Protocol errors (`-32700` parse error, `-32600` invalid request / empty batch, `-32601` method not found, `-32602` invalid params or unknown tool) return JSON-RPC `"error"` objects.
  - Tool-level exceptions (`PolicyViolationError`, `WaymarkStorageError` / `ObjectNotFoundError` / `CorruptObjectError`, `NodeNotFoundError`, `TreeNotFoundError`, `ValueError`, `TypeError`, missing argument `KeyError`) and `ok: False` outcomes return valid JSON-RPC results with `"isError": true` and structured details inside both `content[0].text` and `structuredContent`, keeping the MCP server session alive so the agent can inspect the error and recover or rewind.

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

## 7. Performance Characteristics, Bottlenecks & Scaling Limits

### Measured 500-File Benchmark (`benchmarks/bench_snapshot.py`)

Measured on Windows 10, Python 3.11.16 with 500 synthetic Python modules (501 tracked files total including `.waymarkignore`):

| Benchmark | Workload | Elapsed (ms) | Details / Speedup |
| :---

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

--- | :---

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

--- | ---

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

---: | :---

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

--- |
| Cold Snapshot (`init`) | 500 files hashed + zlib CAS | 4238.55 | 0 cache hits, 500 blobs written |
| Warm Snapshot (`stat_cache`) | 500 files (avg of 5 runs) | 106.01 | 501 hits (40.0x faster) |
| Checkout Restore | 20 modified, 5 added, 5 deleted | 291.96 | `written=25`, `deleted=5`, `unchanged=476` |
| Fresh `shell_exec` | Subprocess AST scan + delta capture | 857.62 | `reported=738ms`, `replayed=False` |
| Cached Replay Hit | Same `pre_tree_hash` + args | 93.86 | `reported=0ms` (9.1x faster wall-clock) |

*(Note: In `bench_snapshot.py`, the 501st tracked file is `.waymarkignore`, which `engine.init()` creates inside the workspace.)*

### Engineering Bottlenecks & Scaling Limits (v1.0)

1. **Cold Write Amplification on Windows NTFS:** Each unique blob write creates and closes a `NamedTemporaryFile` and executes `os.replace()`. Across 500 new files on NTFS (especially with antivirus file scanning), this accounted for ~4.2 s (`~8.5 ms/file`).
2. **Per-CLI Invocation Overhead:** Each short-lived `waymark` CLI command opens `.waymark/waymark.db`, sets WAL pragmas, loads the full `stat_cache` table into memory, and closes the connection on exit. On workspaces with tens of thousands of files, `SELECT ... FROM stat_cache` plus full `os.scandir` traversal dominates warm snapshot latency (~106 ms at 501 files).
3. **In-Memory Blob Compression & 10 MB Threshold:** `put_bytes()` and `get_bytes()` read and decompress whole blobs in memory, capped cleanly at `DEFAULT_MAX_FILE_SIZE_BYTES = 10 MB` to prevent OOM stalls on large binaries.
4. **Process-Level (Not Kernel-Level) Isolation:** `shell_exec` enforces `allow_exec` / `deny_exec_patterns` statically prior to execution. If `policy.json` is relaxed to allow arbitrary scripts (`"*"`), `waymark` cannot intercept external network calls or roll back writes outside `workspace_root`.

### Concrete Architectural Upgrades for v2.0

- **Persistent Background Connection / Daemon Mode:** Keep SQLite connections and an in-memory `stat_cache` map resident across CLI calls via a local UNIX socket / Windows named pipe, eliminating repeated `waymark.db` open/load overhead.
- **Packfile & Delta Compaction:** Periodically pack older loose `.waymark/objects/` files into indexed packfiles with cross-file delta compression (reducing NTFS inode churn and disk usage).
- **OS Filesystem Watchers (`inotify` / `FSEvents` / `ReadDirectoryChangesW`):** Track dirty paths incrementally between tool calls so warm snapshots avoid `O(N)` `scandir` walks on 50,000+ file monorepos.
- **Optional OS Sandbox Wrappers:** Pair `CapabilityPolicy` with Linux `bwrap`/namespaces, macOS `sandbox-exec`, or Windows AppContainer tokens for kernel-enforced filesystem/network isolation during `shell_exec`.
