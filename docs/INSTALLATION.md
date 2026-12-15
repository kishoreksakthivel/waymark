# `waymark` v1.3.0 Installation & Setup Guide

`waymark` is a local-first execution sandbox, time-travel debugger, token-saving layer, and GitUp-style localhost UI for AI coding agents.

---

## 1. Prerequisites & Zero-Dependency Overview

- **Python Version:** **Python 3.11+** recommended (`>= 3.10` supported per `pyproject.toml`).
- **Git** (optional, for cloning this repository).
- **Zero External Runtime Dependencies:** `waymark` runs strictly on the Python standard library (`sqlite3`, `zlib`, `hashlib`, `pathlib`, `subprocess`, `http.server`, `json`, `argparse`, `unittest`). There are no `pip` runtime packages to fetch, no Node.js build steps, and no external CDN scripts.

---

## 2. Installing `waymark`

Choose either **`uv`** (fast) or standard **`venv` + `pip`** for your operating system.

### Windows (PowerShell)

#### Option A: Using `uv`

```powershell
git clone <your-waymark-repo-url> waymark
cd waymark

uv venv .venv --python 3.11 --seed
.\.venv\Scripts\Activate.ps1
uv pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

#### Option B: Using Standard `venv` + `pip`

```powershell
git clone <your-waymark-repo-url> waymark
cd waymark

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

> **PowerShell Execution Policy Note:** If `.\.venv\Scripts\Activate.ps1` is blocked, allow local scripts for your user once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or invoke `.\.venv\Scripts\waymark.exe --version` directly without activating.

---

### Linux (Ubuntu / Debian, Fedora, Arch)

#### Distro Prerequisites

- **Ubuntu / Debian:** Ensure `venv` and `pip` support are installed if missing:
  ```bash
  sudo apt update && sudo apt install -y python3 python3-venv python3-pip
  ```
- **Fedora:**
  ```bash
  sudo dnf install -y python3 python3-pip
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S --needed python python-pip
  ```

#### Option A: Using `uv`

```bash
git clone <your-waymark-repo-url> waymark
cd waymark

uv venv .venv --python 3.11 --seed
source .venv/bin/activate
uv pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

#### Option B: Using Standard `venv` + `pip`

```bash
git clone <your-waymark-repo-url> waymark
cd waymark

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

---

### macOS (Apple Silicon & Intel)

#### Option A: Using `uv`

```bash
git clone <your-waymark-repo-url> waymark
cd waymark

uv venv .venv --python 3.11 --seed
source .venv/bin/activate
uv pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

#### Option B: Using Standard `venv` + `pip`

```bash
git clone <your-waymark-repo-url> waymark
cd waymark

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-build-isolation --no-deps -e .

waymark --version
# waymark 1.3.0
```

> **Running Without Installing:** You can also run `waymark` from the repository root without an editable install using `PYTHONPATH=. python -m waymark --version`.

---

## 3. Initializing a Project Workspace

Change into any project directory you want `waymark` to protect and track, then run:

```bash
waymark init
# Or target another directory explicitly:
waymark -C /path/to/your/project init
```

### What `waymark init` Creates

| Path | Purpose |
| :--- | :--- |
| `.waymark/waymark.db` | SQLite WAL database holding `stat_cache`, Merkle `trees`, `meta` (`head_node_id`, `active_branch`), execution `nodes`, `token_ledger`, and `event_log`. |
| `.waymark/objects/` | Content-Addressable Store (CAS) containing zlib-compressed, SHA-256-sharded file payloads and spooled outputs (`<sha256[:2]>/<sha256[2:]>`). |
| `.waymark/policy.json` | Default pre-execution capability firewall rules. |
| `.waymarkignore` | Default ignore patterns (`.git/`, `.waymark/`, `__pycache__/`, `node_modules/`, `.venv/`, etc.) at the workspace root. |

*(Optional files created on demand: `.waymark/config.json` for custom configuration and `.waymark/logs/events.ndjson` when `"enable_ndjson_log": true` is enabled.)*

### Add `.waymark/` to `.gitignore`

Keep local execution DAG state and CAS blobs out of Git history by adding `.waymark/` to your project's `.gitignore`:

```gitignore
.waymark/
```

*(Note: `waymark` always applies built-in exclusions for `.git/`, `.waymark/`, `build/`, and `.gradle/` alongside `.waymarkignore` and nested `.gitignore` files.)*

---

## 4. Connecting AI Clients via MCP (`waymark mcp`)

`waymark mcp` launches a zero-dependency JSON-RPC 2.0 `stdio` server supporting both newline-delimited JSON and `Content-Length` framing.

Always point `"command"` to your `.venv` Python binary so the MCP server launches reliably from any working directory:

- **Windows:** `C:\\path\\to\\waymark\\.venv\\Scripts\\python.exe` (or forward slashes `C:/path/to/waymark/.venv/Scripts/python.exe`)
- **Linux / macOS:** `/path/to/waymark/.venv/bin/python`

Replace `/path/to/your/project` with the absolute path to the workspace you want your AI agent to work in.

### Google Antigravity (`~/.gemini/antigravity/mcp_config.json`)

**Windows:**
```json
{
  "mcpServers": {
    "waymark": {
      "command": "C:/path/to/waymark/.venv/Scripts/python.exe",
      "args": ["-m", "waymark", "-C", "C:/path/to/your/project", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

**Linux / macOS:**
```json
{
  "mcpServers": {
    "waymark": {
      "command": "/path/to/waymark/.venv/bin/python",
      "args": ["-m", "waymark", "-C", "/path/to/your/project", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

### Claude Desktop

Config file locations:
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "waymark": {
      "command": "/path/to/waymark/.venv/bin/python",
      "args": ["-m", "waymark", "-C", "/path/to/your/project", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

*(On Windows, substitute `"C:/path/to/waymark/.venv/Scripts/python.exe"` and `"C:/path/to/your/project"`.)*

### Cursor

- **Global config:** `~/.cursor/mcp.json`
- **Workspace-scoped config:** `<your-project>/.cursor/mcp.json`

```json
{
  "mcpServers": {
    "waymark": {
      "command": "/path/to/waymark/.venv/bin/python",
      "args": ["-m", "waymark", "-C", "/path/to/your/project", "mcp"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

### Exposed MCP Tools (16 Tools)

| Category | Tools | Purpose |
| :--- | :--- | :--- |
| **Sandboxed Filesystem & Batch** | `waymark_read`, `waymark_write`, `waymark_patch`, `waymark_batch_edit`, `waymark_delete` | Policy-checked UTF-8 file operations (including atomic multi-file batches) recorded in the DAG with `0ms` replay and Merkle deltas. |
| **Workspace Search & Shell** | `waymark_find`, `waymark_grep`, `waymark_exec` | Non-ignored glob/regex search skipping binary/oversized/denied files, plus policy-checked commands with `tail_lines`/`grep_pattern` shaping and `deterministic: true` replay. |
| **Time-Travel & Inspection** | `waymark_checkpoint`, `waymark_checkout`, `waymark_diff`, `waymark_log` | Create labeled snapshots, rewind/fork branches, diff nodes, and inspect compact (or `verbose: true` / `node_id`) DAG history. |
| **Token Saving & Config** | `waymark_read_slice`, `waymark_diff_since`, `waymark_stats`, `waymark_config` | Paginate spooled CAS blobs, inspect cumulative workspace diffs, read `token_ledger` savings, and inspect read-only runtime config. |

---

## 5. Configuration & Sandbox Policy

### `.waymark/config.json` Reference

`.waymark/config.json` is loaded lazily with safe defaults when missing. All 10 supported keys:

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

| Key | Default | Description |
| :--- | :--- | :--- |
| `output_spool_chars` | `4000` | Character threshold above which tool output is stored in CAS and sliced. |
| `spool_head_lines` | `25` | Number of leading lines kept when spooling large outputs. |
| `spool_tail_lines` | `35` | Number of trailing lines kept when spooling large outputs. |
| `error_window_radius` | `5` | Lines kept above/below the first error match when `exit_code != 0`. |
| `max_error_window_lines` | `15` | Maximum size of the error window around the first matched error line. |
| `max_line_chars` | `500` | Maximum characters per emitted line before appending `... [truncated]`. |
| `replay_dedup_mode` | `"reference"` | `"reference"` emits lightweight `[waymark:replay_hit ...]` pointers on repeat calls; `"full"` repeats the full cached response. |
| `enable_ndjson_log` | `false` | When `true`, appends each `event_log` entry as single-line UTF-8 JSON to `.waymark/logs/events.ndjson`. |
| `ui_host` | `"127.0.0.1"` | Default bind host for `waymark ui`. |
| `ui_port` | `8765` | Default starting port for `waymark ui` (auto-increments up to `+20` if occupied). |

### `.waymark/policy.json` Example

Customize allowed paths, executable command prefixes, and per-tool/per-command output limits in `.waymark/policy.json`:

```json
{
  "allow_read": ["**/*"],
  "allow_write": ["src/**", "tests/**"],
  "deny_globs": [".env", ".env*", "*.pem", "*.key", ".git", ".git/**", ".waymark", ".waymark/**"],
  "allow_exec": [
    "python",
    { "command": "pytest", "max_output_chars": 8000 },
    "git status",
    "git diff"
  ],
  "deny_exec_patterns": ["rm -rf", "rm -fr", "del /s", "git push", "curl", "wget", "ssh"],
  "tool_rules": {
    "waymark_diff_since": { "max_output_chars": 6000 }
  }
}
```

Per-rule and `tool_rules.*.max_output_chars` settings override `.waymark/config.json`'s `output_spool_chars`. Optional `auto_checkpoint_regex` and `rewind_on_nonzero` keys automatically snapshot before matching commands and rewind on non-zero exit. See [USER_GUIDE.md](USER_GUIDE.md) for additional policy recipes.

---

## 6. Common Troubleshooting

| Symptom | Cause | Solution |
| :--- | :--- | :--- |
| `waymark: command not found` / not recognized | Your `.venv` is not activated or not on `PATH`. | Activate `.venv` (`.\.venv\Scripts\Activate.ps1` on Windows or `source .venv/bin/activate` on Linux/macOS), or run via `.venv/bin/python -m waymark` / `.\.venv\Scripts\waymark.exe`. |
| IDE MCP client fails to start `waymark` | `"command": "python"` resolves to a missing system/Windows Store alias or lacks the package. | Point `"command"` directly to the `.venv` Python executable (`.../Scripts/python.exe` or `.../bin/python`) and keep `"PYTHONUTF8": "1"` in `"env"`. |
| Port `8765` is already in use when launching `waymark ui` | Another `waymark ui` instance or local app is listening on `8765`. | By default, `waymark ui` automatically increments from `8765` up to `8785` and prints the active URL. Pass `--port 8800` to pick a specific port, or `--strict-port` if you want it to fail instead of incrementing. |
| `Waymark is not initialized` on CLI commands | `.waymark/waymark.db` does not exist in the target directory. | Run `waymark init` inside the workspace (or pass `-C /path/to/initialized/workspace`). |
