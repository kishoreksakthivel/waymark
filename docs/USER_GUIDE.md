# `waymark` v1.3 User Guide

`waymark` is a local-first, zero-dependency Python (`>= 3.10`) execution sandbox, time-travel debugger, token-saving layer, structured observability suite, GitUp-style localhost GUI, and MCP server for AI coding agents and developers. It intercepts file operations and shell commands, validates them against a workspace capability firewall, records every transition as a content-addressed Merkle snapshot in a SQLite execution DAG, caches deterministic steps for 0 ms replay, keeps agent context lean via CAS output spooling, error-weighted slicing, Merkle post-mutation deltas, and replay reference deduplication, and lets you visually explore and rewind workspaces in your browser.

---

## 1. Mental Model: What `waymark` Is (and Isn't)

### How `waymark` Compares to Git, `git stash`, and Containers

| Tool | Primary Purpose | Granularity | Rewind / Branch Cost | Runtime Firewall | Token / Execution Memoization |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`git` / `git stash`** | Source control for human-authored commits | Manual commits or coarse stashes | Touches `.git` refs, index, or stash stack | None | None |
| **Docker / VM Sandbox** | OS-level process & network isolation | Heavy container/image layers | Slow container rebuild or volume reset | Kernel/network isolation | None |
| **`waymark` v1.3** | Execution DAG, capability firewall, token-saving layer, & localhost GUI | Every tool call (`read`, `write`, `patch`, `batch_edit`, `delete`, `exec`, `checkpoint`) | O(changed files) atomic restore without touching `.git` | Pre-execution path & command firewall (`.waymark/policy.json`) + `auto_checkpoint_regex` | 0 ms replay, CAS spooling, `tail_lines`/`grep_pattern` shaping, compact `waymark_log`, `waymark_find`/`grep`, & GitUp-style browser GUI |

**What `waymark` IS:**
- An **execution flight recorder** stored completely inside `.waymark/` alongside your project.
- A **time-travel workspace switcher** that lets you rewind past broken edits or fork competing experiments (`fork-a`, `fork-b`) independently of Git.
- A **pre-execution safety guardrail** that blocks path escapes (`../`, symlinks outside the workspace), secret reads (`.env*`, `*.pem`, `*.key`), and dangerous shell commands (`rm -rf`, `curl`, `git push`) before they run.
- A **deterministic memoization cache** that skips re-running identical deterministic commands and file transformations when the starting workspace state matches.

**What `waymark` IS NOT:**
- It is **not** a replacement for `git` commits, remote syncing, or pull requests (in fact, `.waymark/` always ignores `.git/` and leaves `.git` history untouched).
- It is **not** a kernel/OS container or VM: commands allowed in `allow_exec` run directly as child processes on your host OS inside `workspace_root`.
- It **cannot** roll back external side effects outside the workspace (for example, an HTTP call or database write outside the repository if you explicitly allow such commands in `policy.json`).

### Core Vocabulary

| Term | Plain-English Meaning |
| :--- | :--- |
| **Node** (`node_id`) | A single recorded event in `.waymark/waymark.db` (`init`, `fs_read`, `fs_write`, `fs_patch`, `fs_delete`, `shell_exec`, or `checkpoint`), linked to its `parent_id`. |
| **Tree Hash** (`tree_hash`) | A deterministic SHA-256 fingerprint of all tracked `(rel_path, blob_sha256)` pairs in the workspace at a given moment. Identical workspace contents always yield the exact same `tree_hash` across Windows, macOS, and Linux. |
| **HEAD** (`head_node_id`) | A pointer stored in SQLite (`meta` table) tracking the node your workspace is currently at. New tool calls attach as children of `HEAD`. |
| **Branch / Fork** (`branch_name`) | A named timeline inside the DAG (default: `main`). Running `waymark checkout <node_id> --branch <name>` rewinds the workspace to `<node_id>` and starts a new branch without overwriting the original branch's nodes. |
| **Deterministic Replay** | When `replay_enabled=True` and a deterministic operation (`fs_read`, `fs_write`, `fs_patch`, `fs_delete`, or `shell_exec` with `deterministic=True`) runs from a `pre_tree_hash` and arguments already seen with `exit_code = 0`, `waymark` restores the recorded `post_tree_hash` and returns cached output in `0ms`. |
| **Capability Policy** | The JSON firewall rules in `.waymark/policy.json` controlling which workspace paths may be read or written and which shell command prefixes are allowed or denied. |

---

## 2. Installation & Verification

`waymark` requires **Python 3.10 or newer** and has **zero third-party runtime dependencies**.

### Option A: Run Directly From the Repository (No Install Required)

From the `waymark` repository root (or with the repo on `PYTHONPATH`):

```bash
python -m waymark --version
```

Expected output:

```text
waymark 1.3.0
```

### Option B: Offline Editable Install (`waymark` Console Command)

Install the package locally into your Python environment with zero network lookups or build isolation downloads:

```bash
pip install --no-build-isolation --no-deps -e .
```

Verify the `waymark` CLI entrypoint and run the full standard-library test suite:

```bash
waymark --version
python -m unittest discover -s tests -v
```

### Cross-Platform Verification Notes

- **Windows (`cmd.exe` / PowerShell):**
  - If `python` invokes a Microsoft Store alias that fails inside restricted shells, invoke your Python interpreter explicitly (for example, `& "C:\path\to\python.exe" -m waymark --version`).
  - `waymark` explicitly enforces `encoding="utf-8"` for file I/O and injects `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8` into `shell_exec` subprocesses so Windows `cp1252` defaults do not fail on Unicode source files.
  - On Windows, `waymark mcp` forces `stdin` and `stdout` file descriptors to `O_BINARY` so newline-delimited JSON and `Content-Length` headers are never corrupted by `\r\n` translation.
- **macOS / Linux:**
  - All CLI commands and MCP framing behave identically; `shell_exec` delegates to `/bin/sh -c` via Python's `subprocess.run(..., shell=True)`.
  - Relative paths in snapshots are always stored with POSIX forward slashes (`/`), so a workspace snapshot or hash computed on Windows matches macOS and Linux byte-for-byte.

---

## 3. 60-Second End-to-End Quickstart Walkthrough

Assume you are inside a sample project folder containing `app.py` (`print("hello v1")\n`).

### Step 1: Initialize `waymark`

```bash
waymark init
```

Output:

```text
Initialized Waymark in /path/to/project/.waymark
  branch:  main
  HEAD:    #1 (init)
  tree:    7a9f3e12c8b4
  tracked: 2 files
  policy:  /path/to/project/.waymark/policy.json
  ignore:  /path/to/project/.waymarkignore
```

### Step 2: Check Status

```bash
waymark status
```

Output:

```text
Workspace:     /path/to/project
Active branch: main
HEAD node:     #1 (init)
HEAD tree:     7a9f3e12c8b4d0e1...
Live tree:     7a9f3e12c8b4d0e1... (clean)
Tracked files: 2 (stat_cache hits=2, misses=0)
Policy:        read=['**/*'], write=['**/*'], deny_globs=8, allow_exec=['python', 'python3', 'pytest', 'ruff', 'unittest', 'git status', 'git diff', 'git log', 'echo'], deny_exec=13
```

### Step 3: Execute Sandboxed Commands (`waymark exec`)

Run two deterministic mutations through `waymark exec`:

```bash
waymark exec --deterministic -- python -c "open('app.py', 'w', encoding='utf-8').write('print(\"hello v2\")\n')"
waymark exec --deterministic -- python -c "open('app.py', 'w', encoding='utf-8').write('print(\"broken v3\")\n'); open('scratch.txt', 'w', encoding='utf-8').write('temp\n')"
```

Each run prints a summary line to `stderr`:

```text
[waymark #2] exit=0 duration=38ms tree=4c19d802a911
[waymark #3] exit=0 duration=41ms tree=9e0411ab7c20
```

### Step 4: Inspect the DAG (`waymark log`)

```bash
waymark log --all
```

Output:

```text
* #1 [main] init workspace-root (2 tracked) 3ms
* #2 [main] shell_exec "python -c "open('app.py', 'w', encoding='utf..." (1 changed) 38ms
* #3 [main] shell_exec "python -c "open('app.py', 'w', encoding='utf..." (2 changed) [HEAD] 41ms
```

### Step 5: Rewind and Fork (`waymark checkout`)

Node `#3` introduced a broken state (`broken v3` and `scratch.txt`). Rewind to node `#2` on a fresh branch called `fix-branch`:

```bash
waymark checkout 2 --branch fix-branch
```

Output:

```text
Checked out #2 on branch [fix-branch] (tree=4c19d802a911)
  written=1, deleted=1, unchanged=2
```

`app.py` is back to `print("hello v2")`, and `scratch.txt` is deleted, while node `#3` remains preserved on branch `main`.

### Step 6: Compare Any Two Nodes (`waymark diff`)

Inspect the exact changes between node `#2` and node `#3`:

```bash
waymark diff 2 3
```

Output:

```text
Diff #2 (4c19d802a911) -> #3 (9e0411ab7c20)
Added (1): scratch.txt
Removed (0): none
Modified (1): app.py

--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-print("hello v2")
+print("broken v3")

--- /dev/null
+++ b/scratch.txt
@@ -0,0 +1 @@
+temp
```

### Step 7: Deterministically Replay a Lineage (`waymark replay`)

Replay the exact sequence from node `#1` up to node `#3` onto a new replay branch:

```bash
waymark replay 3 --from 1
```

Output:

```text
Replayed #1 -> #3 on branch [replay-3] (new HEAD=#5)
  total_steps:   2
  cache_hits:    2
  re_executions: 0
  - orig #2 -> #4 shell_exec [HIT 0ms] exit=0
  - orig #3 -> #5 shell_exec [HIT 0ms] exit=0
```

Neither command spawned a Python subprocess—both hit the `idx_replay_lookup` cache in `0ms`.

### Step 8: Prune Unreachable Objects (`waymark gc`)

```bash
waymark gc
```

Output:

```text
GC complete:
  live_nodes:      5
  live_trees:      3
  live_blobs:      4
  removed_trees:   0
  removed_blobs:   0
  reclaimed_space: 0 B (0 bytes)
```

---

## 4. CLI Command Reference

All commands accept two global options placed **before** the subcommand:

- `-C <path>`, `--workspace <path>`: Target workspace root (defaults to `.`).
- `--version`: Print `waymark 1.3.0` and exit.

```bash
waymark -C /path/to/repo status
```

> **Note:** Read/history commands (`status`, `log`, `checkout`, `diff`, `branch`, `replay`, `gc`, `stats`, `metrics`, `logs`) require `.waymark/waymark.db` to already exist and exit with code `1` if the workspace has not been initialized. `waymark ui` can run in any directory and displays an onboarding screen until `waymark init` is run.

### `waymark init`

Initializes `.waymark/`, writes `.waymark/policy.json` and `.waymarkignore` if missing, snapshots the workspace, and records root node `#1` (`tool_name="init"`).

- **Syntax:** `waymark init [--force]`
- **Flags:**
  - `--force`: Overwrites `.waymark/policy.json` and `.waymarkignore` with defaults and records a fresh `init` node even if already initialized.
- **Without `--force` on an already-initialized repo:** Preserves existing config and DAG history and prints the current `HEAD` summary.

### `waymark status`

Displays the active branch, `HEAD` node ID, `HEAD` tree hash vs. live workspace tree hash (`(clean)` or `(uncommitted changes)`), tracked file count with `stat_cache` hit/miss telemetry, and a policy summary.

- **Syntax:** `waymark status`

### `waymark log`

Renders an ASCII execution history showing node IDs (`#n`), branch tags (`[main]`), `[HEAD]` marker, tool name, summarized arguments, changed/tracked file counts, `[replayed]` badge, non-zero `[exit=N]` badge, and latency (`ms`).

- **Syntax:** `waymark log [--all] [--limit N]`
- **Flags:**
  - `--all`: Renders the full branching DAG across all branches (using `|-- [branch]` forks) instead of only the linear ancestor chain of `HEAD`.
  - `--limit N`: Limits output to the most recent `N` nodes (or `N` rendered lines when `--all` is set).

### `waymark checkout`

Time-travels to any recorded `node_id`, restoring the workspace atomically to that node's `post_tree_hash` and moving `HEAD`.

- **Syntax:** `waymark checkout <node_id> [--branch NAME]`
- **Flags:**
  - `--branch NAME`: Switches to or creates branch `NAME` at `<node_id>`. When omitted, `active_branch` switches to the checked-out node's recorded branch.
- **Safety:** Never deletes files ignored by `.waymarkignore` (such as `.git/`, `.venv/`, `node_modules/`).

### `waymark diff`

Compares the `post_tree_hash` of two nodes, printing added, removed, modified, and binary file lists along with unified diffs (`difflib.unified_diff`) for UTF-8 text files.

- **Syntax:** `waymark diff <node_a> <node_b>`

### `waymark branch`

Lists existing branches with their latest tip node IDs, switches/creates a named branch at `--at` (or current `HEAD`), or deletes an abandoned branch (`-d`/`--delete`).

- **Syntax:** `waymark branch [name] [--at NODE_ID] [-d | --delete]`
- **Flags:**
  - `--at NODE_ID`: Node ID to branch from (defaults to current `HEAD`).
  - `-d`, `--delete`: Delete all DAG nodes belonging to `<name>` (while preserving `token_ledger` telemetry). Deleting `main` or the currently active branch is rejected. Run `waymark gc` afterward to reclaim unreferenced CAS blobs.
- **Examples:**
  ```bash
  waymark branch                    # Lists all branches, marking active branch with *
  waymark branch alt-fix            # Branches at current HEAD
  waymark branch alt-fix --at 4     # Checks out node #4 onto branch alt-fix
  waymark branch -d alt-fix         # Deletes alt-fix checkpoints before running 'waymark gc'
  ```

### `waymark exec`

Runs a shell command through `WaymarkEngine.shell_exec`, checking `.waymark/policy.json` beforehand and snapshotting workspace mutations before and after execution.

- **Syntax:** `waymark exec [--deterministic] [--timeout SEC] -- <command...>`
- **Flags:**
  - `--deterministic`: Marks `is_deterministic=1` so future identical runs from the same `pre_tree_hash` hit the 0 ms replay cache.
  - `--timeout SEC`: Timeout in seconds (default: `30`). Timed-out commands record `exit_code=124` and still capture partial filesystem deltas.
- **Exit Codes:**
  - Returns the child process's `exit_code` (or `124` on timeout).
  - Returns `2` if blocked by `CapabilityPolicy` (`PolicyViolationError`).
- **Windows vs. POSIX Token Handling:** When multiple tokens follow `--` (such as `waymark exec -- python -c "print(1)"`), `waymark` uses `subprocess.list2cmdline` on Windows and `shlex.join` on POSIX so paths with spaces and quoted `-c` bodies stay intact. Pass a single quoted string if you intentionally want shell chaining like `"pytest -q && echo done"`.

### `waymark replay`

Replays recorded tool invocations along the ancestor lineage from `--from` (or the root node) up to `<target_node_id>` on a replay branch, reporting `cache_hits` vs. `re_executions`.

- **Syntax:** `waymark replay <target_node_id> [--from NODE_ID] [--branch NAME]`
- **Flags:**
  - `--from NODE_ID`: Ancestor node ID to check out before replaying subsequent steps (defaults to the earliest root in `target_node_id`'s lineage).
  - `--branch NAME`: Branch name for replayed nodes (defaults to `replay-<target_node_id>`, auto-suffixed `-2`, `-3`, etc. if that branch already exists).

### `waymark gc`

Runs mark-and-sweep garbage collection across `nodes`, `trees`, `stat_cache`, and `.waymark/objects/`, removing unreachable tree snapshots and unreferenced CAS blobs (while preserving CAS blobs referenced by live spooled node outputs) and printing reclaimed bytes.

- **Syntax:** `waymark gc`

### `waymark stats`

Displays token-saving telemetry recorded in SQLite (`token_ledger`), including total intercepted calls, breakdown by mechanism (`cas_spool`, `replay_ref`, `merkle_diff`, `passthrough`), replay hit rate, total raw vs. emitted characters, and estimated tokens saved (`(raw_chars - emitted_chars) // 4`).

- **Syntax:** `waymark stats [--branch NAME] [--json]`
- **Flags:**
  - `--branch NAME`: Filter telemetry to a specific branch name.
  - `--json`: Emit structured JSON telemetry instead of human-readable text.

### `waymark metrics`

Displays aggregated observability metrics combining token savings (`compression_pct`, `total_est_tokens_saved`), cache replay hit rate and estimated time saved, latency percentiles (`avg_duration_ms`, `p50_duration_ms`, `p95_duration_ms`, plus per-tool `by_tool` breakdown in `--json`), structured `event_log` counts, error rate, and storage footprint (`cas_object_count`, `cas_total_bytes`, `db_bytes`, `branch_count`, `node_count`).

- **Syntax:** `waymark metrics [--branch NAME] [--json]`
- **Flags:**
  - `--branch NAME`: Filter token, latency, and event metrics to a single branch.
  - `--json`: Emit the complete metrics payload as JSON.

### `waymark logs`

Inspects structured observability events recorded in `event_log` (newest first), including `tool_exec`, `replay_hit`, `policy_block`, `loop_guard`, `checkout`, `branch_create`, `branch_delete`, and `gc`.

- **Syntax:** `waymark logs [--branch NAME] [--type EVENT_TYPE] [--limit N] [--json]`
- **Flags:**
  - `--branch NAME`: Filter events to a single branch.
  - `--type EVENT_TYPE`: Filter by `event_type` (or comma-separated list such as `checkout,gc`).
  - `--limit N`: Maximum number of recent events to print (default: `50`).
  - `--json`: Emit `{"ok": true, "events": [...], "count": N}` as JSON.

### `waymark ui`

Launches the zero-dependency localhost GitUp-style web dashboard (`http://127.0.0.1:<port>/?token=<token>`) with real-time Server-Sent Events (SSE) synchronization.

- **Syntax:** `waymark ui [--port PORT] [--host HOST] [--no-open] [--strict-port]`
- **Flags:**
  - `--port PORT`: Starting port on `host` (defaults to `ui_port` in `.waymark/config.json` or `8765`). If occupied, automatically increments up to `+20` ports unless `--strict-port` is passed.
  - `--host HOST`: Local bind address (defaults to `ui_host` in `.waymark/config.json` or `127.0.0.1`).
  - `--no-open`: Print the tokenized URL without launching a browser window automatically.
  - `--strict-port`: Fail immediately if `--port` is unavailable instead of auto-incrementing.

### `waymark mcp`

Launches the zero-dependency JSON-RPC 2.0 `stdio` MCP server anchored to `-C/--workspace`.

- **Syntax:** `waymark [-C WORKSPACE] mcp` (or standalone `python -m waymark.mcp_server [-C WORKSPACE]`)

---

## 5. Wiring `waymark` into AI Coding Agents (MCP Setup)

### Client Configurations

Replace `/path/to/your/workspace` with the absolute path to your project root. Using `python -m waymark` works even without installing the package; if installed via `pip install -e .`, you can substitute `"command": "waymark"` and omit `"-m", "waymark"`.

#### Claude Code (`.mcp.json` or `~/.claude.json`)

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

#### Cursor (`.cursor/mcp.json`)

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

#### Cline (VS Code `cline_mcp_settings.json`)

```json
{
  "mcpServers": {
    "waymark": {
      "command": "python",
      "args": ["-m", "waymark", "-C", "/path/to/your/workspace", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      },
      "disabled": false
    }
  }
}
```

#### Google Antigravity (`mcp_config.json`)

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

> **Windows Path Escaping Tips:**
> - In JSON configs, always double backslashes (`"C:\\Users\\Alice\\projects\\my-app"`) or use forward slashes (`"C:/Users/Alice/projects/my-app"`).
> - If your repo isn't installed via `pip install -e .` and `python` is started from another working directory, add `"PYTHONPATH": "C:\\path\\to\\waymark"` inside `"env"`, or point `"command"` directly at the exact `python.exe` inside your virtual environment/uv installation.

### Recommended Agent Instruction Snippet (`CLAUDE.md` / `.cursorrules`)

Add these instructions to your repository's agent rules so the model uses `waymark` consistently:

```markdown
## Waymark Sandbox Workflow
- Inspect active runtime limits and allowed command prefixes with `waymark_config` (without reading `.waymark/policy.json`), and search code with `waymark_find` / `waymark_grep`.
- Use `waymark_read`, `waymark_write`, `waymark_patch`, `waymark_batch_edit`, `waymark_delete`, and `waymark_exec` for workspace edits and test runs so every step is captured in the execution DAG.
- Before any multi-file refactor or risky command, call `waymark_checkpoint` with a short label (e.g. `"pre-auth-refactor"`).
- Pass `deterministic: true` to `waymark_exec` for repeatable builds, linters, and test commands so rewound branches hit the 0ms replay cache, and use `tail_lines` / `grep_pattern` when running verbose test/build logs.
- If an edit or refactor breaks tests, inspect `waymark_log` (or pass `node_id` / `verbose: true` for payloads) / `waymark_diff` and rewind via `waymark_checkout` with a descriptive `branch_name` rather than manually reverting files.
```

### MCP Tool Reference (All 16 Tools)

Every `tools/call` response returns `content: [{"type": "text", "text": "..."}]`, `structuredContent` (the structured dictionary below), and `isError` (`true` on policy violation, missing node/tree/CAS object, invalid args, or `ok: false`).

| Tool Name | Arguments (`*` = required) | Triggers 0ms Replay? | `structuredContent` Fields |
| :--- | :--- | :--- | :--- |
| `waymark_read` | `path*` (str), `start_line` (int >= 1), `end_line` (int >= 1), `expand` (bool, default `false`) | **Yes** | `ok`, `exit_code`, `path`, `content`, `total_lines`, `start_line`, `end_line`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `spooled`/`blob_hash`/`replay_ref` |
| `waymark_write` | `path*` (str), `content*` (str), `expand` (bool, default `false`) | **Yes** | `ok`, `exit_code`, `path`, `bytes_written`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `workspace_delta`/`replay_ref` |
| `waymark_patch` | `path*` (str), `search*` (str), `replace*` (str), `expand` (bool, default `false`) | **Yes** | `ok`, `exit_code`, `path`, `replacements`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `workspace_delta`/`replay_ref` |
| `waymark_batch_edit` | `edits*` (non-empty list of `{op/action: "write"\|"patch", path*, content?, search?, replace?}`), `expand` (bool, default `false`) | **Yes** | `ok`, `exit_code`, `edits_applied`, `files_modified`, `paths`, `replacements`, `bytes_written`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `workspace_delta`/`delta_blob_hash`/`replay_ref` |
| `waymark_delete` | `path*` (str), `expand` (bool, default `false`) | **Yes** | `ok`, `exit_code`, `path`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `workspace_delta`/`replay_ref` |
| `waymark_find` | `glob_pattern*` (str), `max_results` (int >= 1, default `100`) | No (read-only) | `ok`, `glob_pattern`, `matches`, `count`, `total_matches`, `truncated` |
| `waymark_grep` | `pattern*` (str), `glob_filter` (str), `max_matches` (int >= 1, default `50`), `context_lines` (int >= 0, default `0`) | No (read-only) | `ok`, `pattern`, `glob_filter`, `matches` (`path:line:text`), `output`, `match_count`, `files_searched`, `skipped_binary`, `skipped_oversized`, `truncated` |
| `waymark_exec` | `command*` (str), `timeout_sec` (int >= 1, default `30`), `deterministic` (bool, default `false`), `expand` (bool, default `false`), `tail_lines` (int >= 1), `grep_pattern` (str) | **Only if `deterministic=true`** | `ok`, `exit_code`, `command`, `stdout`, `stderr`, `timed_out`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash`, optional `spooled`/`blob_hash`/`workspace_delta`/`loop_guard`/`replay_ref`/`auto_checkpoint_node_id`/`rewound`/`rewound_to_node_id` |
| `waymark_checkpoint` | `label` (str, default `"checkpoint"`), `verbose` (bool, default `false`) | No | `ok`, `label`, `total_files`, `warnings`, `exit_code`, `node_id`, `replayed`, `duration_ms`, `pre_tree_hash`, `post_tree_hash` |
| `waymark_checkout` | `node_id*` (int >= 1), `branch_name` (str) | No (restores tree) | `ok`, `node_id`, `branch_name`, `tree_hash`, `restore` (`{tree_hash, written, deleted, unchanged}`) |
| `waymark_diff` | `node_a*` (int >= 1), `node_b*` (int >= 1) | No (read-only) | `ok`, `node_a`, `node_b`, `tree_a`, `tree_b`, `added`, `removed`, `modified`, `diffs`, `binary` |
| `waymark_log` | `all` (bool, default `false`), `limit` (int >= 1), `verbose` (bool, default `false`), `node_id` (str, e.g. `"5"` or `"#5"`) | No (read-only) | `ok`, `active_branch`, `head_node_id`, `branches`, `ascii`, `nodes` (compact summary lines when `verbose=false`, full parsed node dicts without `*_json` duplicates when `verbose=true` or `node_id` set), optional `node` |
| `waymark_read_slice` | `blob_hash*` (64-hex sha256), `start_line` (int >= 1, default `1`), `end_line` (int >= 1, default `100`) | No (CAS read) | `ok`, `blob_hash`, `start_line`, `end_line`, `total_lines`, `content`, `truncated` |
| `waymark_diff_since` | `checkpoint_id*` (str), `path_prefix` (str) | No (read-only) | `ok`, `checkpoint_id`, `path_prefix`, `tree_a`, `tree_b`, `added`, `removed`, `modified`, `binary`, `diff_text`, `diffs`, `spooled`, optional `blob_hash` |
| `waymark_stats` | `branch` (str) | No (read-only) | `ok`, `branch`, `total_calls`, `by_mechanism`, `mechanism_details`, `replay_hits`, `replay_ref_hits`, `replay_hit_rate`, `total_raw_chars`, `total_emitted_chars`, `total_est_tokens_saved` |
| `waymark_config` | *(none)* | No (read-only) | `ok`, `effective_root`, `allow_exec_prefixes`, `default_ignores`, `honor_gitignore`, `max_file_bytes`, `spool_threshold_chars`, optional `auto_checkpoint_rules` |

When a deterministic replay hit occurs, `structuredContent` also includes `replayed_from_node_id`, `replayed: true`, and `duration_ms: 0`.

---

## 6. Token-Saving Layer & `.waymark/config.json` (v1.1)

Waymark v1.1 automatically prevents oversized tool outputs, repeated replay payloads, and stuck command loops from bloating agent context windows.

### 1. CAS Output Spooling & Error-Weighted Slicing
Whenever a tool output exceeds `effective_spool_chars`:
1. The raw output is stored once in `.waymark/objects/` (CAS) under its SHA-256 `blob_hash`.
2. Lines are selected and deduplicated:
   - **`exit_code == 0` (or file reads / diffs):** `spool_head_lines` from the top + `spool_tail_lines` from the bottom.
   - **`exit_code != 0`:** Scans for the **first** line matching `ERROR|FATAL|Exception:|Traceback|FAILURES|Caused by:` (case-insensitive) and merges an error window (`+/- error_window_radius`, capped at `max_error_window_lines`) with `head` and `tail`.
   - Individual lines longer than `max_line_chars` are truncated with `... [truncated]`.
3. A compact footer is appended so you can inspect omitted middle lines on demand via `waymark_read_slice(blob_hash, start_line, end_line)`:
   `[waymark:cas_spool hash="<sha256>" ranges="<1-based-ranges>/<total_lines>" saved_tokens=~<est> — call waymark_read_slice(hash, start_line, end_line) to inspect]`

### 2. Merkle Post-Mutation Deltas, Replay References & Loop Guard
- **Post-Mutation Workspace Deltas:** When `waymark_write`, `waymark_patch`, `waymark_batch_edit`, `waymark_delete`, or `waymark_exec` mutates tracked workspace files (`pre_tree_hash != post_tree_hash`), a compact `workspace_delta` summary + unified diff hunks is attached (spooled via CAS if large). Use `waymark_diff_since(checkpoint_id, path_prefix)` to inspect cumulative changes since any earlier checkpoint.
- **Exec Output Shaping (`grep_pattern` & `tail_lines`):** Passing `grep_pattern` and/or `tail_lines` to `waymark_exec` filters verbose build/test logs in the returned response while still storing the complete raw output in CAS.
- **Replay Reference Deduplication (with Small-Output Bypass):** When a deterministic call hits the replay cache for output already emitted earlier on the active branch (and `replay_dedup_mode == "reference"`), Waymark emits a lightweight pointer instead of repeating the payload:
  `[waymark:replay_hit checkpoint="<id>" status="unchanged" raw_chars=<n> saved_tokens=~<est> — pass expand=true if full output is needed]`
  For unspooled `waymark_exec` outputs whose UTF-8 `stdout` + `stderr` byte length is shorter than the replay reference pointer itself, Waymark returns the raw `stdout`/`stderr` directly instead of the stub. Pass `expand=true` to retrieve full un-deduplicated/un-spooled output in any case.
- **Loop Guard:** Tracks consecutive identical normalized command failures (`exit_code != 0`) on the active branch. On the 2nd+ consecutive identical failure, appends:
  `[waymark:loop_guard] Identical command failed <count>x consecutively on branch "<branch>"; consider waymark_checkout to branch or roll back.`

### 3. Repo Config (`.waymark/config.json`) & Policy Precedence

`.waymark/config.json` is loaded lazily on demand with safe defaults when missing:

```json
{
  "output_spool_chars": 4000,
  "spool_head_lines": 25,
  "spool_tail_lines": 35,
  "error_window_radius": 5,
  "max_error_window_lines": 15,
  "max_line_chars": 500,
  "replay_dedup_mode": "reference",
  "enable_ndjson_log": false,
  "ui_host": "127.0.0.1",
  "ui_port": 8765
}
```

- **`enable_ndjson_log` (`false`):** When `true`, appends each recorded event from `event_log` as a single-line UTF-8 JSON object to `.waymark/logs/events.ndjson` (creating `.waymark/logs/` lazily).
- **`ui_host` (`"127.0.0.1"`) & `ui_port` (`8765`):** Default bind address and port used by `waymark ui` when CLI flags are omitted.

Per-tool and per-command rules in `.waymark/policy.json` can override the spool threshold via `max_output_chars`:

```json
{
  "allow_read": [
    "**/*",
    { "glob": "logs/*.log", "max_output_chars": 1500 }
  ],
  "allow_exec": [
    "python",
    { "command": "pytest", "max_output_chars": 8000 }
  ],
  "tool_rules": {
    "waymark_diff_since": { "max_output_chars": 6000 }
  }
}
```

**Threshold Precedence:** `CapabilityPolicy` rule `max_output_chars` -> `.waymark/config.json` `output_spool_chars` -> `4000`.

---

## 6A. Localhost GitUp-Style GUI & Observability (v1.2)

Start the interactive web UI inside any workspace:

```bash
waymark ui
```

`waymark` binds to `127.0.0.1:8765` (auto-incrementing if busy), generates a 32-character per-session CSRF token, prints `http://127.0.0.1:<port>/?token=<token>`, and opens the dashboard in your browser.

- **Interactive Mode vs. Read-Only Lock:** Defaults to **Interactive Mode** so you can click any node to **Restore Workspace Here (Checkout)**, **Start New Experiment From Here (Branch)**, delete inactive branches, or run **Clean Up Disk (GC)**. Click the lock toggle in the top bar at any time to switch to **Read-Only Lock** while observing an autonomous agent.
- **Live SSE Sync & Concurrency Safety:** The UI stays synced via `/api/events` (`0.5s` SSE updates) and executes mutating operations inside SQLite `BEGIN IMMEDIATE` transactions (`5000 ms` busy timeout). If an MCP agent holds a write lock, the UI returns HTTP `409 Conflict` with a friendly retry notice instead of corrupting workspace files.
- **Three Views:**
  1. **Timeline & Graph:** Interactive SVG branch-lane DAG color-coded for Fresh Runs, Cached Replays (`0ms`), Loop Warnings, and Failures, paired with a node inspector that can paginate or load full spooled CAS outputs.
  2. **Changes & Diffs:** Compare any two checkpoints (or diff against live `WORKSPACE` files) with a changed-file sidebar and color-coded unified diffs.
  3. **Activity Logs & Breakdown:** Real-time searchable/filterable `event_log` feed alongside visual horizontal bar charts for top token-saving tools and slowest tools.

---

## 7. Configuring `.waymark/policy.json` & `.waymarkignore`

### Anatomy of `.waymark/policy.json`

`waymark init` generates `.waymark/policy.json` with these exact defaults:

```json
{
  "allow_read": ["**/*"],
  "allow_write": ["**/*"],
  "deny_globs": [
    ".env",
    ".env*",
    "*.pem",
    "*.key",
    ".git",
    ".git/**",
    ".waymark",
    ".waymark/**"
  ],
  "allow_exec": [
    "python",
    "python3",
    "pytest",
    "ruff",
    "unittest",
    "git status",
    "git diff",
    "git log",
    "echo"
  ],
  "deny_exec_patterns": [
    "rm -rf",
    "rm -fr",
    "del /s",
    "rmdir /s",
    "git push",
    "git reset --hard",
    "curl",
    "wget",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "iwr",
    "ssh",
    "scp"
  ]
}
```

**Rule Evaluation Order:**
1. **Workspace Confinement:** Every path is resolved via `Path.resolve(strict=False)` and must be strictly inside `workspace_root` (blocking `../` traversal, external absolute paths, workspace root `.` itself, and symlinks pointing outside).
2. **`deny_globs` Always Wins:** Both the resolved path and the lexical path inside the workspace are checked against `deny_globs` (including ancestor directories). Even if `allow_write` is `["**/*"]`, writing `.env.local` or `.git/config` is blocked.
3. **`allow_read` / `allow_write`:** Must match at least one glob for the requested operation.
4. **Command Firewall (`allow_exec` & `deny_exec_patterns`):** First checks the entire command string against `deny_exec_patterns` (case-insensitive, word/executable boundary-aware). Next splits the command on unquoted `;`, `&&`, `||`, `|`, and newlines, and checks that **every** segment matches a prefix in `allow_exec` (or `"*"` if wildcarded).
5. **Optional Auto-Checkpoint & Auto-Rewind (`auto_checkpoint_regex` & `rewind_on_nonzero`):** If `auto_checkpoint_regex` is set in `.waymark/policy.json`, matching commands automatically record a pre-execution `checkpoint` node before executing. If `rewind_on_nonzero: true` is also set and the command exits non-zero, `waymark` automatically checks out that pre-execution checkpoint (reporting `rewound: true` and `rewound_to_node_id`).

### Policy Recipes

#### Recipe 1: Strict Read-Only Audit Mode

Allow an agent to inspect source code and run read-only `git status` / `git diff`, while forbidding all file writes and arbitrary command execution:

```json
{
  "allow_read": ["**/*"],
  "allow_write": [],
  "deny_globs": [".env", ".env*", "*.pem", "*.key", ".git", ".git/**", ".waymark", ".waymark/**"],
  "allow_exec": ["git status", "git diff", "git log"],
  "deny_exec_patterns": ["rm -rf", "curl", "wget", "Invoke-WebRequest", "ssh", "git push"]
}
```

#### Recipe 2: Scoped Refactor Mode

Allow edits only to `src/**` and `tests/**`, read-only access elsewhere, and allow running `pytest` and `ruff` only:

```json
{
  "allow_read": ["**/*"],
  "allow_write": ["src/**", "tests/**"],
  "deny_globs": [".env", ".env*", "*.pem", "*.key", "secrets/**", ".git", ".git/**", ".waymark", ".waymark/**"],
  "allow_exec": ["pytest", "ruff", "python -m unittest", "git status", "git diff"],
  "deny_exec_patterns": ["rm -rf", "rm -fr", "del /s", "rmdir /s", "git push", "git reset --hard", "curl", "wget", "Invoke-WebRequest", "iwr", "ssh", "scp"]
}
```

#### Recipe 3: Full Local Sandbox Mode

Permit arbitrary local scripts and build tools (`"*"` in `allow_exec`) while still blocking destructive/network exfiltration patterns and protecting secrets:

```json
{
  "allow_read": ["**/*"],
  "allow_write": ["**/*"],
  "deny_globs": [".env", ".env*", "*.pem", "*.key", ".git", ".git/**", ".waymark", ".waymark/**"],
  "allow_exec": ["*"],
  "deny_exec_patterns": [
    "rm -rf",
    "rm -fr",
    "del /s",
    "rmdir /s",
    "git push",
    "git reset --hard",
    "curl",
    "wget",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "iwr",
    "ssh",
    "scp"
  ]
}
```

### `.waymarkignore` & Binary Size Protection

Default `.waymarkignore` created by `waymark init`:

```gitignore
# Waymark default ignore patterns
.git/
.waymark/
__pycache__/
*.py[cod]
node_modules/
target/
.venv/
venv/
.DS_Store
Thumbs.db
```

- **Built-in & nested exclusions:** `.git/`, `.waymark/`, `build/`, and `.gradle/` are built-in exclusions (`BUILTIN_DEFAULT_IGNORES`), and nested `.gitignore` files in subdirectories are evaluated with directory-scoped patterns so ignored subtrees are pruned before descending.
- **Supported syntax:** Comments (`#`), blank lines, unanchored globs (`*.pyc`), anchored/slash paths (`/root.txt`, `logs/**/*.log`), directory-only patterns (`build/`), and negations (`!important.log`).
- **Large binary threshold (`max_file_size_bytes`):** Defaults to `10 * 1024 * 1024` (**10 MB**). Any tracked file larger than `max_file_size_bytes` is skipped during `snapshot()` with a recorded warning (`"Skipped oversized file (...): <rel_path>"`), preventing multi-hundred-megabyte artifacts from stalling snapshots or bloating `.waymark/objects/`.

---

## 8. Real-World Workflows & Troubleshooting

### Workflow A: Recovering From a Broken Multi-File Refactor

1. Before starting, create a checkpoint (`waymark_checkpoint(label="pre-refactor")`, say node `#4`).
2. Agent runs `waymark_write` / `waymark_patch` across 6 files (nodes `#5..#10`), then runs `waymark_exec("pytest -q", deterministic=True)` (node `#11`) which fails.
3. Call `waymark_checkout(node_id=4, branch_name="refactor-attempt-2")`. All 6 files are restored cleanly to node `#4`.
4. If the new attempt shares any identical opening steps (such as reading files or rewriting the first helper identically), `waymark` replays those nodes in `0ms` from cache and only re-executes where the new path diverges.

### Workflow B: Comparing Two Competing Fixes Side-by-Side

1. From checkpoint `#4`, agent implements Fix A on branch `fix-a`, ending at node `#8`, and runs `pytest`.
2. Checkout node `#4` onto branch `fix-b`: `waymark checkout 4 --branch fix-b`.
3. Agent implements Fix B, ending at node `#12`.
4. Compare both completed solutions directly without merging or juggling `git stash`:
   ```bash
   waymark diff 8 12
   ```
5. Check out whichever winner (`waymark checkout 8` or `waymark checkout 12`) leaves the cleaner diff and passing test suite.

### Troubleshooting & Common Pitfalls

| Symptom / Error | Cause | Fix |
| :--- | :--- | :--- |
| `PolicyViolationError` (`rule="workspace_confinement"`) | Target path uses `../`, is outside `workspace_root`, or traverses a symlink pointing outside. | Keep all paths relative to `workspace_root` (or inside it). Never target `.` directly. |
| `PolicyViolationError` (`rule="deny_globs:.env*"`) | Attempted read/write on `.env`, `*.pem`, `*.key`, `.git/**`, or `.waymark/**`. | Intentional security boundary. Edit `.waymark/policy.json` manually outside the sandbox only if an exception is truly needed. |
| `PolicyViolationError` (`rule="allow_exec"` or `deny_exec_patterns:...`) | Shell command starts with an unlisted binary (or chains an unlisted command after `&&` / `;`) or matches `deny_exec_patterns`. | Add the needed safe binary prefix (e.g., `"cargo test"`, `"npm test"`) to `allow_exec` in `.waymark/policy.json`. |
| Stale cached output after `--deterministic` | Marked a non-deterministic command (e.g. one reading system clock, random numbers, or external APIs) with `deterministic=True` / `--deterministic`. | Only pass `--deterministic` / `deterministic=True` for pure, workspace-determined commands. Re-run without `--deterministic` to force fresh execution. |
| `waymark status` fails with `"Waymark is not initialized"` | `.waymark/waymark.db` does not exist yet in the target directory. | Run `waymark init` (or pass `-C /path/to/initialized/workspace`). |
| Windows `cp1252` or CRLF surprises | External Windows tools emitting `cp1252` or `\r\n` vs `waymark`'s UTF-8 LF writes. | `waymark` writes UTF-8 bytes directly without `\r\n` translation and decodes child outputs with `encoding="utf-8", errors="replace"`. Keep `PYTHONUTF8=1` set in MCP server `env`. |
