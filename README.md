# `waymark` v1.3.0

**Stateful checkpoints, execution branching, deterministic replay, error-weighted token compression, capability sandboxing, and a zero-dependency GitUp-style localhost GUI for AI agents.**

`waymark` wraps AI agent file operations and shell commands in a local-first execution flight recorder. Every step is checked against a capability firewall, snapshotted via a racy-clean `stat_cache` Merkle tree (with nested `.gitignore` subtree pruning) into a content-addressed store, persisted in a SQLite WAL execution DAG, cached for `0ms` deterministic replay, compressed via CAS output spooling, output shaping, & error-weighted slicing, and inspectable live in your browser or terminal.

- **Zero External Runtime Dependencies:** Strictly Python standard library (`sqlite3`, `hashlib`, `zlib`, `fnmatch`, `re`, `http.server`, `subprocess`, `json`, `argparse`, `unittest`) — no `fastapi`, `flask`, `node_modules`, or external CDN scripts.
- **Fast Snapshots & Time-Travel Branching:** Nested `.gitignore` pruning and an inode/mtime/size/mode `stat_cache` deliver ~`23.6ms` clean checkpoints (`70.7ms` on 5-file edits) across 53k+ file trees, while `waymark checkout <node_id> --branch <name>` restores in `O(changed files)` without touching `.git`.
- **0ms Deterministic Replay & Context Efficiency:** Identical `(pre_tree_hash, tool_name, args_hash)` calls return cached results in `0ms`, while CAS output spooling, `grep_pattern`/`tail_lines` exec shaping, small-output replay passthrough, compact `waymark_log`, atomic `waymark_batch_edit`, and `waymark_find`/`waymark_grep` keep agent context windows lean.
- **Capability Firewall, Auto-Checkpoint & Loop Guard:** Pre-execution path confinement, `deny_globs` (`.env*`, `*.pem`, `*.key`, `.git/**`), command allow/deny rules, optional `auto_checkpoint_regex` + `rewind_on_nonzero`, read-only `waymark_config`, and consecutive failure loop warnings.
- **GitUp-Style Localhost GUI & Observability:** Inspect the SVG branch-lane DAG, compare Merkle diffs, load spooled CAS outputs, check out or delete branches, run GC, and monitor live SSE updates, latency percentiles (`p50`/`p95`), and token savings (`waymark ui`, `waymark metrics`, `waymark logs`).

---

## Quickstart

### 1. Install (Editable, Zero Dependencies)

```bash
pip install -e .
# Or strictly offline without build isolation:
pip install --no-build-isolation --no-deps -e .
```

Verify the installation:

```bash
waymark --version
# waymark 1.3.0
```

### 2. Initialize & Run Sandboxed Commands

```bash
# Initialize .waymark/, policy.json, .waymarkignore, and root checkpoint #1
waymark init

# Execute a deterministic command captured in the execution DAG
waymark exec --deterministic -- python -c "open('hello.txt', 'w', encoding='utf-8').write('v1\n')"

# Inspect the branching DAG, token savings, latency metrics, and structured event log
waymark log --all
waymark stats
waymark metrics
waymark logs --limit 25
```

### 3. Launch the Localhost GitUp-Style GUI

```bash
waymark ui
```

Opens `http://127.0.0.1:8765/?token=<session-token>` (auto-incrementing up to `+20` ports if occupied) with:
- **Interactive / Read-Only Lock** toggle in the top navigation bar
- **Timeline & Graph** view with color-coded SVG branch lanes, Detail Inspector, and CAS blob expansion
- **Changes & Diffs** view for comparing any two checkpoints (or live `WORKSPACE`)
- **Activity Logs & Breakdown** view with real-time SSE updates, search/filters, and tool latency/token charts

---

## MCP Configuration (Claude Code / Cursor / Antigravity)

`waymark mcp` speaks JSON-RPC 2.0 over `stdio` with dual newline and `Content-Length` binary framing.

```json
{
  "mcpServers": {
    "waymark": {
      "command": "python",
      "args": ["-m", "waymark", "-C", "/path/to/your/workspace", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

If installed via `pip install -e .`, you can also invoke `"command": "waymark"` directly with `args: ["-C", "/path/to/your/workspace", "mcp"]`.

Exposed MCP tools (16 total):
- **Filesystem & Batch:** `waymark_read`, `waymark_write`, `waymark_patch`, `waymark_batch_edit`, `waymark_delete`
- **Search & Shell:** `waymark_find`, `waymark_grep`, `waymark_exec`
- **Time-Travel & Inspection:** `waymark_checkpoint`, `waymark_checkout`, `waymark_diff`, `waymark_log`
- **Token Saving & Config:** `waymark_read_slice`, `waymark_diff_since`, `waymark_stats`, `waymark_config`

---

## Screenshots

Dashboard views are stored under [`docs/screenshots/`](docs/screenshots/):

- `docs/screenshots/01-dag-inspector.png` — **Timeline & Graph** SVG branch-lane DAG and right-hand Checkpoint Inspector
- `docs/screenshots/02-merkle-diff.png` — **Changes & Diffs** changed-file sidebar and color-coded unified diff viewer
- `docs/screenshots/03-logs-metrics.png` — **Activity Logs & Breakdown** event feed with token-saving and p95 latency tool charts

---

## Architecture

```text
AI Agent (Claude Code / Cursor / Antigravity)     Human Operator (Browser / CLI)
                     |                                      |
      stdio JSON-RPC 2.0 (mcp_server.py)       CLI (cli.py) / HTTP+SSE (ui_server.py)
                     \                                      /
                      v                                    v
             +------------------------------------------------------+
             |                WaymarkEngine (engine.py)             |
             |  tools, replay, output slicing, event_log, lifecycle |
             +----+---------------------------+----------------+----+
                  |                           |                |
     Pre-exec firewall               Output compression    DAG + CAS state
                  v                           v                v
     +-------------------------+   +------------------+   +--------------------------+
     | CapabilityPolicy        |   | Slicer           |   | ExecutionDAG (dag.py)    |
     | (policy.py)             |   | (slicer.py)      |   | - SQLite WAL (nodes,     |
     | - .waymark/policy.json  |   | - error-weighted |   |   meta, token_ledger,    |
     | - confinement & globs   |   |   CAS spooling   |   |   event_log)             |
     +-------------------------+   +------------------+   | - O(log N) replay, GC    |
                                                          +------------+-------------+
                                                                       |
                                                                       v
                                                          +--------------------------+
                                                          | WorkspaceMerkle          |
                                                          | (merkle.py)              |
                                                          | - stat_cache & diffs     |
                                                          +------------+-------------+
                                                                       |
                                                                       v
                                                          +--------------------------+
                                                          | ContentAddressableStore  |
                                                          | (cas.py)                 |
                                                          | - zlib + SHA-256 blobs   |
                                                          +--------------------------+
```

### Module Overview

| Module | Responsibility |
| :--- | :--- |
| `waymark/cas.py` | Sharded, zlib-compressed SHA-256 Content-Addressable Store & atomic file replacement |
| `waymark/merkle.py` | 7-column `stat_cache` (racy-clean sub-second check & rules invalidation), nested `.gitignore` + `.waymarkignore` pruning, bucketed/delta trees, `O(changed)` tree restore, unified diffs, SQLite `BEGIN IMMEDIATE` / `SAVEPOINT` helper |
| `waymark/dag.py` | SQLite WAL `nodes` DAG, compact `waymark_log` summary formatter, `O(log N)` replay index, `token_ledger`, `event_log`, `get_metrics()`, branch deletion, and mark-and-sweep GC |
| `waymark/policy.py` | Pre-execution path confinement, symlink defense, `deny_globs`, `allow_exec` / `deny_exec_patterns`, per-rule `max_output_chars`, and optional `auto_checkpoint_regex` / `rewind_on_nonzero` |
| `waymark/slicer.py` | CAS output spooling, error-weighted line selection, line-clamped `read_cas_slice`, and replay reference pointers |
| `waymark/engine.py` | Core runtime orchestrating tools (`batch_edit`, `find_files`, `grep_files`, `get_runtime_config`), `exec` shaping, 0 ms replay with small-output passthrough, loop guard, structured `event_log`, and opt-in `.waymark/logs/events.ndjson` |
| `waymark/mcp_server.py` | Zero-dependency JSON-RPC 2.0 stdio MCP server (16 tools) with strict recursive schema validation and dual newline & `Content-Length` framing |
| `waymark/ui_server.py` | Localhost `ThreadingHTTPServer` + `0.5s` SSE server, per-session CSRF token, `409 Conflict` lock protection, and embedded HTML dashboard (`waymark/static/index.html`) |

---

## Benchmarks & Documentation

Measured on Windows 10, Python 3.11.16 with zero external dependencies:

**1. 500-file workspace (`python benchmarks/bench_snapshot.py`)**:

| Benchmark | Workload | Elapsed (ms) | Notes |
| :--- | :--- | ---: | :--- |
| Cold Snapshot (`init`) | 500 files hashed + zlib CAS | 6881.40 | 0 cache hits, 500 blobs written |
| Warm Snapshot (`stat_cache`) | 500 files (avg of 5) | 6.02 | 501 hits (`1143.5x` faster) |
| Checkout Restore | 20 modified, 5 added, 5 deleted | 505.75 | `written=25`, `deleted=5`, `unchanged=476` |
| Fresh `shell_exec` | Subprocess scan + delta capture | 437.26 | `reported=424ms`, `replayed=False` |
| Cached Replay Hit | Same `pre_tree_hash` + args | 19.55 | `reported=0ms` (`22.4x` faster wall-clock) |

**2. 53,400-file workspace (`python benchmarks/bench_snapshot.py --53k`, `tracked=3402`, `ignored=50000` across nested `.gitignore` and built-in exclusions)**:

| Operation | Elapsed (ms) | Notes |
| :--- | ---: | :--- |
| `cold init` | 57844.26 | Initial full hash + zlib CAS |
| `warm clean ckpt` | 23.56 | Clean incremental `checkpoint()` |
| `warm 5-edit ckpt` | 70.65 | Partial `checkpoint()` with 5 modified files |
| `warm 3-edit exec` | 145.36 | `reported=120 ms` (includes child Python process modifying 3 files) |

- **[Installation & MCP Setup](docs/INSTALLATION.md)** — Step-by-step Windows, Linux, and macOS installation (`uv` and `venv` + `pip`), workspace setup, Antigravity/Claude/Cursor MCP configs, `.waymark/config.json`, and troubleshooting.
- **[Localhost UI Guide](docs/UI_GUIDE.md)** — Approachable walkthrough of `waymark ui`, Read-Only Lock, KPI cards, SVG branch-lane DAG, Checkpoint Inspector, Changes & Diffs, and Activity Logs.
- **[User Guide](docs/USER_GUIDE.md)** — Mental model, quickstart walkthrough, full CLI & MCP reference, `.waymark/config.json`, `.waymark/policy.json` recipes, and localhost GUI overview.
- **[Architecture & Internals](docs/INTERNALS.md)** — Storage layout, SQLite WAL schemas (`stat_cache`, `trees`, `meta`, `nodes`, `token_ledger`, `event_log`), hashing, `O(changed)` restore, slicing, CSRF/concurrency guardrails, and MCP framing.

---

## Testing

```bash
python -m unittest discover -s tests -v
python benchmarks/bench_snapshot.py
python benchmarks/bench_snapshot.py --53k
```
