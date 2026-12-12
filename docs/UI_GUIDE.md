# `waymark` v1.2.0 UI Guide (GitUp-Style Dashboard)

The **Waymark Localhost UI** turns your AI agent's execution history into a tactile, visual workspace—letting you explore every file change, read full spooled logs, compare checkpoints, rewind broken edits, and create experimental branches without needing to memorize Git commands.

---

## 1. Launching & Local Security Model

Start the dashboard from your workspace root (or pass `-C <path>`):

```bash
waymark ui
```

### Useful Flags

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--port PORT` | `8765` (or `ui_port` in `config.json`) | Starting localhost port. If busy, Waymark automatically checks the next `+20` ports (`8765`..`8785`). |
| `--host HOST` | `127.0.0.1` (or `ui_host` in `config.json`) | Local bind address. Keep `127.0.0.1` for local-only access. |
| `--no-open` | `false` | Print the URL in the terminal without opening a browser tab automatically. |
| `--strict-port` | `false` | Fail immediately if `--port` is occupied instead of auto-incrementing. |

### How Your Workspace Stays Protected

- **Localhost-Only + Per-Session Token:** The server binds to `127.0.0.1` and generates a random 32-character hex token at startup, printing a URL like `http://127.0.0.1:8765/?token=<32-char-token>`. The browser stores this token in `sessionStorage` and sends it via the `X-Waymark-Token` header on every mutating `POST` request. Requests without a valid token or from a foreign origin receive `403 Forbidden`.
- **Live Agent Concurrency Safety:** Every mutating UI action (**Checkout**, **Branch**, **Delete Branch**, **GC**) acquires a SQLite `BEGIN IMMEDIATE` write lock (`5000 ms` busy timeout). If a live MCP agent is mid-write, the UI leaves your files untouched and returns HTTP `409 Conflict` with a friendly banner: *"Agent is currently modifying the workspace—try again in a moment."*

> **Tip:** If you run `waymark ui` in a folder before running `waymark init`, the dashboard renders an empty-state onboarding guide with copyable commands and updates automatically as soon as you initialize or start an MCP agent.

---

## 2. Top Navigation Bar & Safety Controls

Across the top of the dashboard:

1. **Workspace & State Pills:** Displays your repository folder name, active branch (`Branch: main`), and current checkpoint (`HEAD: #N`).
2. **Live Sync Indicator:** Connects to `/api/events` via Server-Sent Events (SSE), polling SQLite every `0.5s`. When an autonomous agent adds checkpoints or edits files, the indicator pulses green (`Live Sync`), refreshes the dashboard automatically, and displays a dismissible activity banner.
3. **Interactive Mode vs. Read-Only Lock Toggle:**
   - **Interactive Mode (default):** Works like GitUp—you can click checkpoints to check out files, create branches, prune old branches, and run GC.
   - **Read-Only Lock:** One click locks all workspace-mutating buttons (`Checkout`, `Branch`, `Delete Branch`, `Clean Up Disk (GC)`). Use **Read-Only Lock** whenever an autonomous agent is actively driving the workspace so you can browse graphs, diffs, and logs safely without accidental clicks.
4. **Clean Up Disk (GC):** Opens a confirmation modal before pruning unreachable Merkle tree snapshots and unreferenced CAS blobs (for example, after deleting failed experiment branches). Live branches and their spooled outputs remain intact.

---

## 3. Understanding the 4 KPI Cards

The four hero cards give you an instant plain-English health check of your session:

| Card | What It Measures |
| :--- | :--- |
| **Tokens Saved** | Estimated tokens saved (`~N tokens`) and compression percentage (`(raw_chars - emitted_chars) / raw_chars`), showing raw vs. emitted character totals across CAS spooling, replay pointers, and Merkle deltas. |
| **Cache Replay Rate** | Percentage of intercepted calls satisfied by Waymark's `0ms` deterministic replay cache (`replay_hits / total_calls`), plus estimated execution time saved in milliseconds. |
| **Speed & Safety** | `p50 / p95` tool execution latency (`ms`), total **policy blocks** enforced by `.waymark/policy.json`, and **loop warnings** triggered when an identical command fails consecutively. |
| **Storage Footprint** | Combined disk usage of `.waymark/objects/` (CAS blobs) and `.waymark/waymark.db`, plus total CAS blob count, branch count, and total checkpoints. |

---

## 4. Tab 1 — Timeline & Graph (GitUp-Style Workflow)

*(Reference screenshot path: `docs/screenshots/01-dag-inspector.png` in [`docs/screenshots/`](screenshots/).)*

### Reading the SVG Branch-Lane Graph

- **Lanes:** `main` sits on the top lane, and each forked experiment branch (`feature/...`, `fix-...`) renders on its own horizontal lane connected by curved Bézier lines.
- **Color Legend:**
  - **Blue (`Fresh Run`):** Normal tool execution (`exit_code = 0`).
  - **Purple (`Cached Replay (0ms)`):** Skipped re-execution and restored cached state in `0ms`.
  - **Amber (`Loop Warning`):** Consecutive identical command failure flagged by the loop guard.
  - **Red (`Failed`):** Non-zero exit code (`exit_code != 0`) or failed file operation.
  - **Green Ring (`HEAD`):** The checkpoint your workspace files currently match.
- Click **Center HEAD** at any time to scroll the graph directly to your active `HEAD` node.

### Using the Checkpoint Inspector

Click any node circle in the SVG graph to open it in the right-hand **Checkpoint Inspector**:

- **Plain-English Summary & Metadata:** Shows what happened (e.g., `Wrote src/auth.py`, `Ran pytest`), tool name, exit status/duration, and timestamp.
- **Three One-Click Actions:**
  - **Restore Workspace Here (Checkout):** Atomically rewinds your workspace files to this checkpoint and moves `HEAD`.
  - **Start New Experiment From Here (Branch):** Prompts for a branch name and forks a new timeline from this checkpoint without overwriting existing branches.
  - **Diff vs. Previous Step:** Jumps straight to **Changes & Diffs** with this checkpoint and its parent pre-selected.
- **Arguments & Spooled Output Inspection:** Inspect JSON arguments, `stdout`, `stderr`, file contents, `Workspace Changes`, and any `Loop Warning`. If a large output was spooled to CAS, click **Load Full Output from CAS** to fetch the entire raw payload on demand.

### Managing Branches via the Pill Bar

The **Branches:** bar above the graph lists every branch with its tip node (`#N`):
- **Switch Branch:** Click any branch pill to check out its tip checkpoint (in **Interactive Mode**).
- **Create Branch:** Click **+ New Branch From HEAD** to branch from your current position.
- **Prune Inactive Branches:** Every inactive branch (other than protected `main` and your active branch) shows an **`×`** button. Clicking `×` opens a confirmation modal and deletes that branch's DAG nodes (`POST /api/branch/delete`) while keeping historical `token_ledger` telemetry intact. Follow up with **Clean Up Disk (GC)** to reclaim disk space from deleted blobs.

---

## 5. Tab 2 — Changes & Diffs

Compare any two points in time—or check uncommitted edits in your live folder—without running `git diff`:

1. Choose a **From:** checkpoint (or leave `(Parent of Target)` selected to inspect a single step's changes).
2. Choose a **To:** checkpoint, or pick **`WORKSPACE (Live Files)`** to inspect unsaved edits on disk relative to any checkpoint.
3. Optionally enter a path filter (such as `src/`) and click **Compare Changes**.
4. Browse the **Changed Files** sidebar (`Added`, `Mod`, `Del`, `Binary`) and click any filename to scroll directly to its color-coded unified diff (`+` green additions, `-` red deletions, `@@` blue hunk headers).

---

## 6. Tab 3 — Activity Logs & Breakdown

### Tool Breakdown Charts

At the top of the tab, two horizontal bar charts highlight:
- **Top Token-Saving Tools:** Which tools (`fs_read`, `shell_exec`, `fs_write`, etc.) are saving the most context tokens.
- **Slowest Tools (p95 Latency):** Which tools dominate tail execution time so you know where deterministic caching (`deterministic: true`) pays off most.

### Filtering the Live Event Feed

The **Structured Activity Log** table streams newest-first records from `event_log` across all 8 event types:

- **Filter Pills:**
  - `All` — Every recorded event
  - `Runs` (`tool_exec`) — Fresh tool executions
  - `Replays` (`replay_hit`) — `0ms` cached replays & replay reference pointers
  - `Blocked` (`policy_block`) — Access attempts blocked by `.waymark/policy.json`
  - `Warnings` (`loop_guard`) — Consecutive identical failure warnings
  - `Checkouts / GC` (`checkout`, `branch_create`, `branch_delete`, `gc`) — Time-travel, branch, and disk cleanup actions
- Filter further by **Branch** dropdown or type keywords into **Search logs...**.
- Click any `#N` checkpoint link in the **Checkpoint** column to jump back to **Timeline & Graph** with that node selected.

### Optional NDJSON Stream for Terminal Tailing

If you want to tail live events from a terminal (`tail -f` / `Get-Content -Wait`) alongside the browser UI, enable `enable_ndjson_log` in `.waymark/config.json`:

```json
{
  "enable_ndjson_log": true
}
```

Waymark will lazily create `.waymark/logs/events.ndjson` and append each structured event as a single-line UTF-8 JSON object:

```powershell
# PowerShell
Get-Content .waymark\logs\events.ndjson -Wait -Tail 20
```

```bash
# macOS / Linux
tail -f .waymark/logs/events.ndjson
```

You can also query logs and metrics anytime from the CLI with `waymark logs --limit 50` and `waymark metrics`.
