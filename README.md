# `waymark` v1.0

**Deterministic Execution & Time-Travel Sandbox for AI Agents**

`waymark` turns linear, fragile AI agent tool loops into branching, content-addressed, replayable execution DAGs. Every file read, file mutation, and shell command is checked against a workspace capability firewall, snapshotted with a `stat()`-cached Merkle tree, persisted in a SQLite WAL execution DAG, and cached for 0ms deterministic replay.

- **Zero External Dependencies:** Strictly Python `>= 3.10` standard library (`sqlite3`, `hashlib`, `zlib`, `pathlib`, `subprocess`, `json`, `argparse`, `unittest`).
- **Time-Travel & Branching:** Rewind or fork from any historical execution node (`waymark checkout <node_id> --branch <name>`) without touching `.git` history.
- **0ms Deterministic Replay:** Identical `(pre_tree_hash, tool_name, args_hash)` calls skip re-execution and restore `post_tree_hash` atomically.
- **MCP + CLI Ready:** Works interactively via the `waymark` CLI or as a stdio JSON-RPC 2.0 MCP server for Claude Code, Cursor, Cline, and Antigravity.

---

## Documentation

- **[User Guide](docs/USER_GUIDE.md)** — Beginner-to-power-developer handbook covering mental models, installation, 60-second quickstart, complete CLI reference, MCP configs (Claude Code, Cursor, Cline, Antigravity), `.waymark/policy.json` recipes, and troubleshooting.
- **[Architecture & Internals](docs/INTERNALS.md)** — Deep-dive systems reference covering the two-tier CAS + SQLite WAL architecture, `stat_cache` fast-path, `O(changed)` delta restoration, `idx_replay_lookup`, pre-execution policy firewall, stdio MCP binary framing, and benchmark scaling analysis.

---

## Architecture

```text
AI Agent (Claude Code / Cursor / Antigravity)  or  Human Operator
                         |                               |
          stdio JSON-RPC 2.0 (MCP)                 CLI (`waymark`)
                         \                               /
                          v                             v
                 +-----------------------------------------------+
                 |           WaymarkEngine (engine.py)           |
                 |  fs_read, fs_write, fs_patch, fs_delete,      |
                 |  shell_exec, checkpoint, replay_lineage       |
                 +-------+-------------------------------+-------+
                         |                               |
          1. Pre-execution check             2. Pre/post snapshot & replay
                         v                               v
        +-------------------------------+    +-------------------------------+
        | CapabilityPolicy (policy.py)  |    |   ExecutionDAG (dag.py)       |
        | - .waymark/policy.json        |    |   - SQLite WAL (meta, nodes)  |
        | - Path confinement & symlinks |    |   - O(log N) replay index     |
        | - allow/deny globs & commands |    |   - Branching, checkout, GC   |
        +-------------------------------+    +---------------+---------------+
                                                             |
                                                             v
                                             +-------------------------------+
                                             |  WorkspaceMerkle (merkle.py)  |
                                             |  - .waymarkignore pruning     |
                                             |  - stat_cache fast-path       |
                                             |  - Atomic tree diff & restore |
                                             +---------------+---------------+
                                                             |
                                                             v
                                             +-------------------------------+
                                             | ContentAddressableStore       |
                                             | (cas.py)                      |
                                             | - .waymark/objects/aa/bb...   |
                                             | - zlib level-3 + SHA-256 check|
                                             +-------------------------------+
```

- **Storage Layout (`.waymark/`):**
  - `.waymark/objects/<sha256[:2]>/<sha256[2:]>` — zlib-compressed, deduplicated blobs verified by SHA-256 on read.
  - `.waymark/waymark.db` — SQLite WAL database holding `stat_cache`, `trees`, `meta` (`head_node_id`, `active_branch`), and `nodes` (with composite `idx_replay_lookup`).
  - `.waymark/policy.json` — Capability firewall configuration (`allow_read`, `allow_write`, `deny_globs`, `allow_exec`, `deny_exec_patterns`).
  - `.waymarkignore` — Ignore patterns evaluated during workspace snapshots (`.git/` and `.waymark/` are always ignored).

---

## Quickstart & CLI Walkthrough

### Installation (Optional Editable Install)

You can run `waymark` directly via `python -m waymark` or install the console script with zero runtime dependencies:

```bash
pip install --no-build-isolation --no-deps -e .
```

### CLI Workflow

```bash
# 1. Initialize .waymark/, default policy.json, .waymarkignore, and root node #1
waymark init

# 2. Check active branch, HEAD node, live tree hash, and policy summary
waymark status

# 3. Execute a command through the sandboxed engine (capturing file deltas)
waymark exec --deterministic -- python -c "open('hello.txt', 'w', encoding='utf-8').write('v1\n')"

# 4. Inspect the ASCII branching execution DAG
waymark log --all

# 5. Rewind and fork a new branch from an earlier node
waymark checkout 1 --branch experiment-a

# 6. Compare workspace states between any two nodes
waymark diff 1 2

# 7. List or create branches
waymark branch
waymark branch experiment-b --at 2

# 8. Deterministically replay a recorded chain of tool calls (reporting cache hits)
waymark replay 2 --from 1

# 9. Reclaim unreachable trees and CAS blobs
waymark gc
```

---

## MCP Server Configuration

`waymark mcp` speaks standard JSON-RPC 2.0 over `stdio` and automatically handles both newline-delimited JSON and `Content-Length` framing without `\r\n` corruption.

Exposed MCP tools:
- `waymark_read`, `waymark_write`, `waymark_patch`, `waymark_delete`, `waymark_exec`
- `waymark_checkpoint` — capture an explicit labeled snapshot node
- `waymark_checkout` — rewind or fork to a `node_id` (with optional `branch_name`)
- `waymark_diff` — inspect added/removed/modified files and unified diffs between two nodes
- `waymark_log` — inspect recent DAG nodes, branches, and ASCII graph

### Claude Code / Cursor / Antigravity (`mcpServers`)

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

If installed via `pip install -e .`, you can invoke the `waymark` binary directly:

```json
{
  "mcpServers": {
    "waymark": {
      "command": "waymark",
      "args": ["-C", "/path/to/your/workspace", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

---

## Cross-Platform Notes (Windows, macOS, Linux)

- **Portable Merkle Hashes:** All relative paths stored in SQLite (`stat_cache`, `trees`) are normalized to POSIX forward slashes (`/`), and text writes preserve exact UTF-8 bytes without CRLF translation so tree hashes match across OSes.
- **Atomic File Replacement:** Writes use same-directory temporary files with `os.replace()` and clear read-only attributes (`0o444` on Windows) before replacing or pruning objects.
- **UTF-8 Safety:** File I/O, SQLite text, and subprocess child environments enforce UTF-8 (`PYTHONUTF8=1` / `encoding="utf-8"`) so Windows `cp1252` defaults do not fail on Unicode files or outputs.
- **Binary Stdio Framing:** On Windows, the MCP server switches `stdin`/`stdout` descriptors to binary mode (`O_BINARY`) so newline-delimited JSON and `Content-Length` headers are never corrupted by `\r\n` translation.

---

## Testing & Benchmarks

```bash
# Run full unit test suite (zero third-party dependencies)
python -m unittest discover -s tests -v

# Run 500-file snapshot, checkout, and 0ms replay benchmark
python benchmarks/bench_snapshot.py
```
