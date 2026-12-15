"""Comprehensive tests for Waymark v1.2 (Observability, Metrics & Localhost GitUp UI)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from waymark import __version__
from waymark.config import WaymarkConfig
from waymark.engine import WaymarkEngine
from waymark.merkle import open_waymark_db
from waymark.policy import PolicyViolationError
from waymark.ui_server import (
    create_ui_server,
    get_tokenized_url,
    load_dashboard_html,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _cli_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{_REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(_REPO_ROOT)
    )
    return env


def _run_cli(workspace: Path, *cli_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "waymark", "-C", str(workspace), *cli_args],
        cwd=_REPO_ROOT,
        env=_cli_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data: bytes | None = None
    req_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw)


class TestV12EventLogNdjsonAndMetrics(unittest.TestCase):
    """Tests for `event_log`, opt-in NDJSON streaming, config extensions, and `get_metrics`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_version_and_packaging_metadata(self) -> None:
        parts = tuple(int(p) for p in __version__.split("."))
        self.assertGreaterEqual(parts, (1, 2, 0))
        pyproject = (_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)
        self.assertIn('static/*.html', pyproject)

        html = load_dashboard_html()
        self.assertIn("Interactive Mode", html)
        self.assertIn("Tokens Saved", html)
        self.assertIn("Cache Replay Rate", html)
        self.assertIn("branch-del-btn", html)
        self.assertIn("laneLabelGutter", html)
        self.assertNotIn("https://cdn.", html)
        self.assertNotIn("http://cdn.", html)

    def test_config_v1_2_defaults_and_validation(self) -> None:
        default_cfg = WaymarkConfig.from_workspace(self.workspace)
        self.assertFalse(default_cfg.enable_ndjson_log)
        self.assertEqual(default_cfg.ui_host, "127.0.0.1")
        self.assertEqual(default_cfg.ui_port, 8765)

        cfg = WaymarkConfig.from_dict(
            {
                "enable_ndjson_log": True,
                "ui_host": "localhost",
                "ui_port": 9001,
            }
        )
        self.assertTrue(cfg.enable_ndjson_log)
        self.assertEqual(cfg.ui_host, "localhost")
        self.assertEqual(cfg.ui_port, 9001)
        self.assertEqual(cfg.to_dict()["ui_port"], 9001)

        with self.assertRaises(ValueError):
            WaymarkConfig.from_dict({"enable_ndjson_log": "yes"})
        with self.assertRaises(ValueError):
            WaymarkConfig.from_dict({"ui_port": 70000})
        with self.assertRaises(ValueError):
            WaymarkConfig.from_dict({"ui_host": "   "})

    def test_idempotent_v1_1_to_v1_2_schema_migration(self) -> None:
        db_path = self.workspace / ".waymark" / "waymark.db"
        conn = open_waymark_db(db_path)
        with conn:
            conn.execute(
                "CREATE TABLE stat_cache (rel_path TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL, size_bytes INTEGER NOT NULL, blob_sha256 TEXT NOT NULL);"
            )
            conn.execute(
                "CREATE TABLE trees (tree_hash TEXT PRIMARY KEY, entries_json TEXT NOT NULL, created_at REAL NOT NULL);"
            )
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);")
            conn.execute(
                "CREATE TABLE nodes (node_id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER, branch_name TEXT, created_at REAL NOT NULL, tool_name TEXT NOT NULL, args_json TEXT NOT NULL, args_hash TEXT NOT NULL, pre_tree_hash TEXT, post_tree_hash TEXT, output_json TEXT NOT NULL, exit_code INTEGER NOT NULL, effect_kind TEXT NOT NULL, is_deterministic INTEGER NOT NULL, duration_ms INTEGER NOT NULL, replayed INTEGER NOT NULL DEFAULT 0);"
            )
            conn.execute(
                "CREATE TABLE token_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, branch TEXT NOT NULL, checkpoint_id TEXT, tool_name TEXT NOT NULL, mechanism TEXT NOT NULL, raw_chars INTEGER NOT NULL, emitted_chars INTEGER NOT NULL, est_tokens_saved INTEGER NOT NULL);"
            )
        conn.close()

        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            tables = {
                r[0]
                for r in eng.dag.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table';"
                ).fetchall()
            }
            indexes = {
                r[0]
                for r in eng.dag.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index';"
                ).fetchall()
            }
            self.assertIn("event_log", tables)
            self.assertIn("idx_event_log_branch", indexes)
            self.assertIn("idx_event_log_type", indexes)

    def test_event_log_recording_and_opt_in_ndjson(self) -> None:
        with WaymarkEngine(self.workspace) as engine:
            engine.init()
            # Default enable_ndjson_log=False -> .waymark/logs/ must not exist
            self.assertFalse((self.workspace / ".waymark" / "logs").exists())

            # Enable NDJSON stream and small spool threshold
            (self.workspace / ".waymark" / "config.json").write_text(
                json.dumps(
                    {
                        "enable_ndjson_log": True,
                        "output_spool_chars": 250,
                        "spool_head_lines": 3,
                        "spool_tail_lines": 3,
                    }
                ),
                encoding="utf-8",
            )

            # 1. tool_exec (write + spooled read)
            big_text = "\n".join(f"line-{i:03d}-abcdef" for i in range(40)) + "\n"
            w_res = engine.fs_write("big.txt", big_text)
            r1 = engine.fs_read("big.txt")
            self.assertTrue(r1["spooled"])

            # 2. replay_hit
            r2 = engine.fs_read("big.txt")
            self.assertTrue(r2["replayed"])

            # 3. policy_block
            with self.assertRaises(PolicyViolationError):
                engine.fs_read(".env")
            with self.assertRaises(PolicyViolationError):
                engine.shell_exec("curl https://example.com")

            # 4. loop_guard (2 consecutive failures)
            fail_cmd = f'"{sys.executable}" -c "import sys; sys.stderr.write(\'fail\\n\'); sys.exit(2)"'
            engine.shell_exec(fail_cmd)
            engine.shell_exec(fail_cmd)

            # 5. branch_create, checkout, branch_delete, gc
            engine.create_branch("exp", from_checkpoint_id=w_res["node_id"])
            engine.fs_write("exp_only.txt", "temp\n")
            engine.checkout(w_res["node_id"], branch_name="main")
            engine.delete_branch("exp")
            engine.gc()

            events = engine.get_logs(limit=100)
            event_types = {ev["event_type"] for ev in events}
            for expected in (
                "tool_exec",
                "replay_hit",
                "policy_block",
                "loop_guard",
                "branch_create",
                "checkout",
                "branch_delete",
                "gc",
            ):
                self.assertIn(expected, event_types)

            # Verify policy_block rows have policy_verdict="deny"
            blocks = [ev for ev in events if ev["event_type"] == "policy_block"]
            self.assertEqual(len(blocks), 2)
            for b in blocks:
                self.assertEqual(b["policy_verdict"], "deny")

            # Verify replay_hit rows have duration_ms=0
            replays = [ev for ev in events if ev["event_type"] == "replay_hit"]
            self.assertGreaterEqual(len(replays), 1)
            for rp in replays:
                self.assertEqual(rp["duration_ms"], 0)

            # Verify NDJSON file exists and every line parses cleanly
            ndjson_path = self.workspace / ".waymark" / "logs" / "events.ndjson"
            self.assertTrue(ndjson_path.is_file())
            nd_lines = ndjson_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(nd_lines), 8)
            parsed_nd = [json.loads(line) for line in nd_lines]
            nd_types = {item["event_type"] for item in parsed_nd}
            self.assertIn("policy_block", nd_types)
            self.assertIn("loop_guard", nd_types)
            self.assertIn("gc", nd_types)

    def test_get_metrics_latency_percentiles_compression_and_storage(self) -> None:
        with WaymarkEngine(self.workspace) as engine:
            engine.init()
            (self.workspace / ".waymark" / "config.json").write_text(
                json.dumps(
                    {
                        "output_spool_chars": 200,
                        "spool_head_lines": 2,
                        "spool_tail_lines": 2,
                    }
                ),
                encoding="utf-8",
            )
            payload = "\n".join(f"row-{i:03d}-" + ("x" * 20) for i in range(40))
            engine.fs_write("data.txt", payload + "\n")
            engine.fs_read("data.txt")
            engine.fs_read("data.txt")  # replay_ref

            # Replace event_log durations with deterministic samples [10, 20, 30, 40, 100]
            # to verify exact avg, p50, and p95 latency math.
            with engine.dag.conn:
                engine.dag.conn.execute("DELETE FROM event_log;")
            for idx, dur in enumerate((10, 20, 30, 40, 100), start=1):
                engine.dag.record_event(
                    branch="main",
                    checkpoint_id=str(idx),
                    tool_name="shell_exec" if idx == 5 else "fs_read",
                    event_type="tool_exec",
                    duration_ms=dur,
                    exit_code=1 if idx == 5 else 0,
                    policy_verdict="allow",
                    summary=f"sample-{idx}",
                )
            engine.dag.record_event(
                branch="main",
                checkpoint_id=None,
                tool_name="shell_exec",
                event_type="policy_block",
                duration_ms=0,
                exit_code=None,
                policy_verdict="deny",
                summary="blocked curl",
            )

            m = engine.get_metrics()
            self.assertTrue(m["ok"])
            self.assertEqual(m["avg_duration_ms"], 40.0)
            self.assertEqual(m["p50_duration_ms"], 30.0)
            self.assertEqual(m["p95_duration_ms"], 88.0)
            self.assertEqual(m["error_count"], 1)
            self.assertEqual(m["error_rate"], 0.2)
            self.assertEqual(m["event_counts"]["tool_exec"], 5)
            self.assertEqual(m["event_counts"]["policy_block"], 1)

            expected_comp = round(
                (m["total_raw_chars"] - m["total_emitted_chars"])
                / m["total_raw_chars"]
                * 100.0,
                2,
            )
            self.assertEqual(m["compression_pct"], expected_comp)
            self.assertGreater(m["compression_pct"], 0.0)

            self.assertIn("fs_read", m["by_tool"])
            self.assertIn("shell_exec", m["by_tool"])
            self.assertEqual(m["by_tool"]["shell_exec"]["policy_blocks"], 1)
            self.assertEqual(m["by_tool"]["shell_exec"]["errors"], 1)

            self.assertGreater(m["cas_object_count"], 0)
            self.assertGreater(m["cas_total_bytes"], 0)
            self.assertGreater(m["db_bytes"], 0)
            self.assertEqual(m["active_branch"], "main")
            self.assertGreaterEqual(m["branch_count"], 1)
            self.assertGreaterEqual(m["node_count"], 3)


class TestV12LocalhostUIServerAndCLI(unittest.TestCase):
    """Live HTTP + SSE server and CLI tests for Waymark v1.2."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _start_server(
        self, *, port: int = 0, strict_port: bool = False, token: str | None = None
    ) -> tuple[Any, threading.Thread, str]:
        server = create_ui_server(
            self.workspace,
            host="127.0.0.1",
            port=port,
            strict_port=strict_port,
            token=token,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.port}"

        def _stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(_stop)
        return server, thread, base_url

    def test_uninitialized_empty_state_and_port_auto_increment(self) -> None:
        server1, _, base1 = self._start_server(port=0)
        # Port auto-increment finds server1.port + 1 when server1.port is occupied
        server2, _, _ = self._start_server(port=server1.port)
        self.assertEqual(server2.port, server1.port + 1)

        with self.assertRaises(OSError):
            create_ui_server(
                self.workspace, host="127.0.0.1", port=server1.port, strict_port=True
            )

        status_ov, ov = _http_json(f"{base1}/api/overview")
        self.assertEqual(status_ov, 200)
        self.assertFalse(ov["initialized"])
        self.assertEqual(ov["node_count"], 0)
        self.assertFalse((self.workspace / ".waymark").exists())

        url = get_tokenized_url(server1)
        self.assertIn(f"/?token={server1.token}", url)
        self.assertEqual(len(server1.token), 32)

    def test_http_endpoints_security_mutations_diff_blob_and_sse(self) -> None:
        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            (self.workspace / ".waymark" / "config.json").write_text(
                json.dumps(
                    {
                        "output_spool_chars": 220,
                        "spool_head_lines": 3,
                        "spool_tail_lines": 3,
                    }
                ),
                encoding="utf-8",
            )
            w1 = eng.fs_write("app.py", "ver = 1\n")
            big_lines = "\n".join(f"log-line-{i:03d}-payload" for i in range(1, 51))
            r_big = eng.shell_exec(
                f'"{sys.executable}" -c "print(\'\\n\'.join(f\'log-line-{{i:03d}}-payload\' for i in range(1, 51)))"',
                deterministic=True,
            )
            self.assertTrue(r_big["spooled"])
            blob_hash = r_big["blob_hash"]
            w2 = eng.fs_write("app.py", "ver = 2\n")
            w3 = eng.fs_write("extra.txt", "temp-only\n")

        server, _, base = self._start_server(port=0)

        # 1. GET / serves single-file HTML dashboard
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("Waymark", html)
            self.assertIn("/api/overview", html)

        # 2. GET /api/overview & /api/dag
        st_ov, ov = _http_json(f"{base}/api/overview")
        self.assertEqual(st_ov, 200)
        self.assertTrue(ov["initialized"])
        self.assertEqual(ov["head_node_id"], w3["node_id"])
        self.assertGreater(ov["total_est_tokens_saved"], 0)

        st_dag, dag = _http_json(f"{base}/api/dag?limit=250")
        self.assertEqual(st_dag, 200)
        self.assertEqual(len(dag["nodes"]), 5)
        head_nodes = [n for n in dag["nodes"] if n["is_head"]]
        self.assertEqual(len(head_nodes), 1)
        self.assertEqual(head_nodes[0]["id"], w3["node_id"])

        # 3. GET /api/logs with filters
        st_logs, logs = _http_json(f"{base}/api/logs?event_type=tool_exec&q=app.py")
        self.assertEqual(st_logs, 200)
        self.assertGreaterEqual(logs["count"], 2)

        # 4. GET /api/diff (explicit from..to, omitted from, and to=WORKSPACE)
        st_d1, d1 = _http_json(
            f"{base}/api/diff?from={w1['node_id']}&to={w2['node_id']}"
        )
        self.assertEqual(st_d1, 200)
        self.assertEqual(d1["modified"], ["app.py"])
        self.assertIn("+ver = 2", d1["diffs"]["app.py"])

        # Omitted `from` diffs against w3's parent (w2)
        st_d2, d2 = _http_json(f"{base}/api/diff?to={w3['node_id']}")
        self.assertEqual(st_d2, 200)
        self.assertEqual(d2["from"], str(w2["node_id"]))
        self.assertEqual(d2["added"], ["extra.txt"])

        # Live workspace diff (`to=WORKSPACE`)
        (self.workspace / "dirty_live.txt").write_text("uncommitted\n", encoding="utf-8")
        st_d3, d3 = _http_json(f"{base}/api/diff?from={w3['node_id']}&to=WORKSPACE")
        self.assertEqual(st_d3, 200)
        self.assertIn("dirty_live.txt", d3["added"])
        (self.workspace / "dirty_live.txt").unlink()

        # 5. GET /api/blob/<sha256> paginated and full
        st_b1, b1 = _http_json(f"{base}/api/blob/{blob_hash}?start_line=10&end_line=15")
        self.assertEqual(st_b1, 200)
        self.assertEqual(b1["start_line"], 10)
        self.assertEqual(b1["end_line"], 15)
        self.assertIn("log-line-010-payload", b1["content"])
        self.assertTrue(b1["truncated"])

        st_b2, b2 = _http_json(f"{base}/api/blob/{blob_hash}?full=1")
        self.assertEqual(st_b2, 200)
        self.assertEqual(b2["total_lines"], 50)
        self.assertFalse(b2["truncated"])
        self.assertEqual(b2["content"].strip(), big_lines)

        # 6. Security: POST without token or wrong token or bad Origin -> 403
        st_no_tok, _ = _http_json(
            f"{base}/api/checkout",
            method="POST",
            body={"checkpoint_id": w1["node_id"]},
        )
        self.assertEqual(st_no_tok, 403)

        st_bad_tok, _ = _http_json(
            f"{base}/api/checkout",
            method="POST",
            body={"checkpoint_id": w1["node_id"]},
            headers={"X-Waymark-Token": "0" * 32},
        )
        self.assertEqual(st_bad_tok, 403)

        st_bad_origin, _ = _http_json(
            f"{base}/api/checkout",
            method="POST",
            body={"checkpoint_id": w1["node_id"]},
            headers={
                "X-Waymark-Token": server.token,
                "Origin": "https://evil.example",
            },
        )
        self.assertEqual(st_bad_origin, 403)

        # 7. Valid POST /api/checkout restores workspace and updates HEAD
        valid_headers = {
            "X-Waymark-Token": server.token,
            "Origin": base,
        }
        st_co, co_resp = _http_json(
            f"{base}/api/checkout",
            method="POST",
            body={"checkpoint_id": w1["node_id"]},
            headers=valid_headers,
        )
        self.assertEqual(st_co, 200)
        self.assertEqual(co_resp["head_node_id"], w1["node_id"])
        self.assertEqual((self.workspace / "app.py").read_text(encoding="utf-8"), "ver = 1\n")
        self.assertFalse((self.workspace / "extra.txt").exists())

        # 8. POST /api/branch creates and switches branch, plus write on it, then delete & GC
        st_br, br_resp = _http_json(
            f"{base}/api/branch",
            method="POST",
            body={"name": "ui-exp", "from_checkpoint_id": w1["node_id"]},
            headers=valid_headers,
        )
        self.assertEqual(st_br, 200)
        self.assertEqual(br_resp["active_branch"], "ui-exp")

        with WaymarkEngine(self.workspace) as eng:
            eng.shell_exec(
                f'"{sys.executable}" -c "print(\'\\n\'.join(f\'exp-{{i:03d}}-abcdef\' for i in range(40)))"'
            )

        # Checkout back to main so ui-exp can be deleted
        st_co_main, _ = _http_json(
            f"{base}/api/checkout",
            method="POST",
            body={"checkpoint_id": w3["node_id"], "branch_name": "main"},
            headers=valid_headers,
        )
        self.assertEqual(st_co_main, 200)

        st_del, del_resp = _http_json(
            f"{base}/api/branch/delete",
            method="POST",
            body={"name": "ui-exp"},
            headers=valid_headers,
        )
        self.assertEqual(st_del, 200)
        self.assertEqual(del_resp["deleted_branch"], "ui-exp")
        self.assertGreaterEqual(del_resp["deleted_nodes"], 1)

        st_gc, gc_resp = _http_json(
            f"{base}/api/gc",
            method="POST",
            body={},
            headers=valid_headers,
        )
        self.assertEqual(st_gc, 200)
        self.assertGreaterEqual(gc_resp["gc"]["removed_blobs"], 1)

        # Check event_log recorded checkout, branch_create, branch_delete, gc
        _, after_logs = _http_json(f"{base}/api/logs?limit=50")
        ev_types = {e["event_type"] for e in after_logs["events"]}
        self.assertTrue(
            {"checkout", "branch_create", "branch_delete", "gc"}.issubset(ev_types)
        )

        # 9. SSE /api/events receives initial connected event and live update
        sse_req = urllib.request.Request(f"{base}/api/events", method="GET")
        with urllib.request.urlopen(sse_req, timeout=10) as sse_resp:
            self.assertEqual(sse_resp.status, 200)
            self.assertIn("text/event-stream", sse_resp.headers.get("Content-Type", ""))
            lines_initial: list[str] = []
            while True:
                ln = sse_resp.readline().decode("utf-8")
                if not ln.strip():
                    break
                lines_initial.append(ln.strip())
            self.assertTrue(any(ln == "event: connected" for ln in lines_initial))

            # Trigger new checkpoint in engine -> SSE should emit `event: update`
            with WaymarkEngine(self.workspace) as eng:
                eng.checkpoint(label="sse-ping")

            lines_update: list[str] = []
            while True:
                ln = sse_resp.readline().decode("utf-8")
                if not ln.strip():
                    if lines_update:
                        break
                    continue
                lines_update.append(ln.strip())
            self.assertTrue(any(ln == "event: update" for ln in lines_update))

    def test_sqlite_lock_contention_returns_409_conflict(self) -> None:
        with WaymarkEngine(self.workspace) as eng:
            eng.init()
            w1 = eng.fs_write("locked.txt", "before\n")
            n1 = w1["node_id"]
            eng.fs_write("locked.txt", "after\n")

        _, _, base = self._start_server(port=0, token="a" * 32)

        # Hold an exclusive write lock in an independent connection
        db_path = self.workspace / ".waymark" / "waymark.db"
        locker = sqlite3.connect(str(db_path), timeout=5.0)
        locker.execute("BEGIN IMMEDIATE;")
        try:
            # Speed up busy timeout for test so it returns 409 immediately instead of waiting 5s
            orig_open = open_waymark_db

            def _fast_timeout_open(path: Path | str, **kwargs: Any) -> sqlite3.Connection:
                kwargs["timeout"] = 0.05
                return orig_open(path, **kwargs)

            with mock.patch("waymark.merkle.open_waymark_db", side_effect=_fast_timeout_open):
                status, payload = _http_json(
                    f"{base}/api/checkout",
                    method="POST",
                    body={"checkpoint_id": n1},
                    headers={"X-Waymark-Token": "a" * 32, "Origin": base},
                )
            self.assertEqual(status, 409)
            self.assertEqual(payload["error"], "workspace_busy")
            self.assertIn("Agent is currently modifying the workspace", payload["message"])
            # Workspace file remained untouched
            self.assertEqual(
                (self.workspace / "locked.txt").read_text(encoding="utf-8"),
                "after\n",
            )
        finally:
            locker.rollback()
            locker.close()

    def test_cli_metrics_logs_and_ui_help(self) -> None:
        # Uninitialized fails cleanly
        self.assertEqual(_run_cli(self.workspace, "metrics").returncode, 1)
        self.assertEqual(_run_cli(self.workspace, "logs").returncode, 1)

        _run_cli(self.workspace, "init")
        _run_cli(
            self.workspace,
            "exec",
            "--deterministic",
            "--",
            sys.executable,
            "-c",
            "open('hello.txt', 'w').write('v1\\n'); print('ok')",
        )
        # Policy violation logged via CLI
        r_blk = _run_cli(self.workspace, "exec", "--", "curl https://example.com")
        self.assertEqual(r_blk.returncode, 2)

        # Branch + run on branch + checkout + delete + gc via CLI
        r_br = _run_cli(self.workspace, "branch", "cli-br")
        self.assertEqual(r_br.returncode, 0, r_br.stderr)
        r_br_exec = _run_cli(
            self.workspace,
            "exec",
            "--",
            sys.executable,
            "-c",
            "open('br.txt', 'w').write('br\\n')",
        )
        self.assertEqual(r_br_exec.returncode, 0, r_br_exec.stderr)
        r_co = _run_cli(self.workspace, "checkout", "1", "--branch", "main")
        self.assertEqual(r_co.returncode, 0, r_co.stderr)
        r_del = _run_cli(self.workspace, "branch", "-d", "cli-br")
        self.assertEqual(r_del.returncode, 0, r_del.stderr)
        r_gc = _run_cli(self.workspace, "gc")
        self.assertEqual(r_gc.returncode, 0, r_gc.stderr)

        r_metrics = _run_cli(self.workspace, "metrics", "--json")
        self.assertEqual(r_metrics.returncode, 0, r_metrics.stderr)
        m_json = json.loads(r_metrics.stdout)
        self.assertTrue(m_json["ok"])
        self.assertIn("p50_duration_ms", m_json)
        self.assertIn("p95_duration_ms", m_json)
        self.assertIn("compression_pct", m_json)
        self.assertEqual(m_json["event_counts"]["policy_block"], 1)
        self.assertEqual(m_json["event_counts"]["branch_create"], 1)
        self.assertEqual(m_json["event_counts"]["branch_delete"], 1)
        self.assertEqual(m_json["event_counts"]["checkout"], 1)
        self.assertEqual(m_json["event_counts"]["gc"], 1)

        r_metrics_human = _run_cli(self.workspace, "metrics")
        self.assertEqual(r_metrics_human.returncode, 0, r_metrics_human.stderr)
        self.assertIn("Waymark Metrics (all branches):", r_metrics_human.stdout)

        r_logs_json = _run_cli(
            self.workspace, "logs", "--type", "policy_block", "--limit", "10", "--json"
        )
        self.assertEqual(r_logs_json.returncode, 0, r_logs_json.stderr)
        l_json = json.loads(r_logs_json.stdout)
        self.assertEqual(l_json["count"], 1)
        self.assertEqual(l_json["events"][0]["event_type"], "policy_block")

        r_logs_human = _run_cli(self.workspace, "logs", "--branch", "main", "--limit", "5")
        self.assertEqual(r_logs_human.returncode, 0, r_logs_human.stderr)
        self.assertIn("[main]", r_logs_human.stdout)

        r_ui_help = _run_cli(self.workspace, "ui", "--help")
        self.assertEqual(r_ui_help.returncode, 0, r_ui_help.stderr)
        self.assertIn("--port", r_ui_help.stdout)
        self.assertIn("--host", r_ui_help.stdout)
        self.assertIn("--no-open", r_ui_help.stdout)


if __name__ == "__main__":
    unittest.main()
