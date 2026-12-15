"""Phase 3 end-to-end tests for the `waymark` CLI and stdio JSON-RPC 2.0 MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from waymark.cas import ContentAddressableStore
from waymark.merkle import WorkspaceMerkle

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


def _read_cl_frame(stream: Any) -> dict[str, Any]:
    """Read one Content-Length framed JSON-RPC message from a binary pipe."""
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            raise EOFError("Unexpected EOF reading Content-Length headers")
        text = line.decode("ascii").strip()
        if not text:
            break
        key, val = text.split(":", 1)
        headers[key.strip().lower()] = val.strip()

    length = int(headers["content-length"])
    body = stream.read(length)
    assert len(body) == length
    return json.loads(body.decode("utf-8"))


def _write_cl_frame(stream: Any, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    stream.write(header + body)
    stream.flush()


class TestWaymarkCLI(unittest.TestCase):
    """End-to-end subprocess tests for all `waymark` CLI commands."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_uninitialized_workspace_returns_error_without_creating_db(self) -> None:
        res = _run_cli(self.workspace, "status")
        self.assertEqual(res.returncode, 1)
        self.assertIn("not initialized", res.stderr.lower())
        self.assertFalse((self.workspace / ".waymark").exists())

    def test_full_cli_workflow_init_exec_checkout_diff_branch_replay_gc(self) -> None:
        # 1. init & status
        r_init = _run_cli(self.workspace, "init")
        self.assertEqual(r_init.returncode, 0, r_init.stderr)
        self.assertIn("HEAD:    #1 (init)", r_init.stdout)

        r_init_again = _run_cli(self.workspace, "init")
        self.assertEqual(r_init_again.returncode, 0)
        self.assertIn("already initialized", r_init_again.stdout.lower())

        r_status = _run_cli(self.workspace, "status")
        self.assertEqual(r_status.returncode, 0, r_status.stderr)
        self.assertIn("Active branch: main", r_status.stdout)
        self.assertIn("HEAD node:     #1 (init)", r_status.stdout)

        # 2. exec deterministic steps -> nodes 2 and 3
        r_exec1 = _run_cli(
            self.workspace,
            "exec",
            "--deterministic",
            "--",
            sys.executable,
            "-c",
            "open('app.py', 'w', encoding='utf-8').write('ver = 1\\n'); print('café 🚀')",
        )
        self.assertEqual(r_exec1.returncode, 0, r_exec1.stderr)
        self.assertIn("café 🚀", r_exec1.stdout)

        r_exec2 = _run_cli(
            self.workspace,
            "exec",
            "--deterministic",
            "--",
            sys.executable,
            "-c",
            "open('app.py', 'w', encoding='utf-8').write('ver = 2\\n'); open('notes.txt', 'w', encoding='utf-8').write('hi\\n')",
        )
        self.assertEqual(r_exec2.returncode, 0, r_exec2.stderr)

        # 3. Policy violation via exec returns code 2
        r_blocked = _run_cli(self.workspace, "exec", "--", "curl https://example.com")
        self.assertEqual(r_blocked.returncode, 2)
        self.assertIn("Policy blocked", r_blocked.stderr)

        # 4. diff between node 2 and node 3
        r_diff = _run_cli(self.workspace, "diff", "2", "3")
        self.assertEqual(r_diff.returncode, 0, r_diff.stderr)
        self.assertIn("Added (1): notes.txt", r_diff.stdout)
        self.assertIn("Modified (1): app.py", r_diff.stdout)
        self.assertIn("-ver = 1", r_diff.stdout)
        self.assertIn("+ver = 2", r_diff.stdout)

        # 5. checkout node 2 on branch fork-2
        r_co = _run_cli(self.workspace, "checkout", "2", "--branch", "fork-2")
        self.assertEqual(r_co.returncode, 0, r_co.stderr)
        self.assertEqual(
            (self.workspace / "app.py").read_text(encoding="utf-8"),
            "ver = 1\n",
        )
        self.assertFalse((self.workspace / "notes.txt").exists())

        # 6. branch listing & branch creation
        r_branches = _run_cli(self.workspace, "branch")
        self.assertEqual(r_branches.returncode, 0, r_branches.stderr)
        self.assertIn("main", r_branches.stdout)

        r_new_br = _run_cli(self.workspace, "branch", "from-root", "--at", "1")
        self.assertEqual(r_new_br.returncode, 0, r_new_br.stderr)
        self.assertFalse((self.workspace / "app.py").exists())

        # 7. replay node 3 from node 1 (must hit cache for nodes 2 and 3!)
        r_replay = _run_cli(self.workspace, "replay", "3", "--from", "1")
        self.assertEqual(r_replay.returncode, 0, r_replay.stderr)
        self.assertIn("total_steps:   2", r_replay.stdout)
        self.assertIn("cache_hits:    2", r_replay.stdout)
        self.assertIn("re_executions: 0", r_replay.stdout)
        self.assertEqual(
            (self.workspace / "app.py").read_text(encoding="utf-8"),
            "ver = 2\n",
        )
        self.assertTrue((self.workspace / "notes.txt").is_file())

        # 8. log --all renders ASCII DAG with branch tags, HEAD, replayed, latency
        r_log = _run_cli(self.workspace, "log", "--all")
        self.assertEqual(r_log.returncode, 0, r_log.stderr)
        self.assertIn("#1 [main] init", r_log.stdout)
        self.assertIn("[HEAD]", r_log.stdout)
        self.assertIn("[replayed]", r_log.stdout)
        self.assertIn("[replay-3]", r_log.stdout)
        self.assertIn("0ms", r_log.stdout)

        # 9. gc prunes unreferenced trees & blobs
        orphan_blob = ContentAddressableStore.from_waymark_dir(
            self.workspace / ".waymark"
        ).put_bytes(b"unreachable orphan payload" * 10)
        with WorkspaceMerkle(self.workspace) as merkle:
            (self.workspace / "temp_orphan.txt").write_text("orphan", encoding="utf-8")
            merkle.snapshot()
            (self.workspace / "temp_orphan.txt").unlink()

        r_gc = _run_cli(self.workspace, "gc")
        self.assertEqual(r_gc.returncode, 0, r_gc.stderr)
        self.assertIn("GC complete:", r_gc.stdout)
        self.assertIn("removed_trees:   1", r_gc.stdout)
        self.assertFalse(
            ContentAddressableStore.from_waymark_dir(
                self.workspace / ".waymark"
            ).exists(orphan_blob)
        )


class TestWaymarkMCPServer(unittest.TestCase):
    """Subprocess stdin/stdout pipe tests for the JSON-RPC 2.0 MCP server."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _start_mcp(self) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [sys.executable, "-m", "waymark", "-C", str(self.workspace), "mcp"],
            cwd=_REPO_ROOT,
            env=_cli_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_newline_framed_mcp_lifecycle_tools_and_replay(self) -> None:
        proc = self._start_mcp()
        assert proc.stdin is not None and proc.stdout is not None

        def send(msg: dict[str, Any]) -> None:
            raw = (
                json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n"
            ).encode("utf-8")
            proc.stdin.write(raw)
            proc.stdin.flush()

        def recv() -> dict[str, Any]:
            line = proc.stdout.readline()
            self.assertTrue(line, "Expected JSON-RPC response line on stdout")
            # Ensure Windows binary framing emits clean \n without \r\n corruption
            self.assertFalse(line.endswith(b"\r\n"))
            return json.loads(line.decode("utf-8"))

        try:
            # 1. initialize
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "1.0"},
                    },
                }
            )
            init_resp = recv()
            self.assertEqual(init_resp["id"], 1)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "waymark")
            self.assertEqual(init_resp["result"]["protocolVersion"], "2024-11-05")

            # 2. notifications/initialized (must produce NO response!) + ping
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            ping_resp = recv()
            self.assertEqual(ping_resp["id"], 2)
            self.assertEqual(ping_resp["result"], {})

            # 3. tools/list exposes all 16 tools (9 v1.0 + 3 v1.1 + 4 v1.3)
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            list_resp = recv()
            tool_names = [t["name"] for t in list_resp["result"]["tools"]]
            self.assertEqual(
                tool_names,
                [
                    "waymark_read",
                    "waymark_write",
                    "waymark_patch",
                    "waymark_delete",
                    "waymark_exec",
                    "waymark_checkpoint",
                    "waymark_checkout",
                    "waymark_diff",
                    "waymark_log",
                    "waymark_read_slice",
                    "waymark_diff_since",
                    "waymark_stats",
                    "waymark_config",
                    "waymark_find",
                    "waymark_grep",
                    "waymark_batch_edit",
                ],
            )

            # 4. checkpoint -> write -> patch -> read -> exec -> diff
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_checkpoint",
                        "arguments": {"label": "start"},
                    },
                }
            )
            r_ckpt = recv()["result"]
            self.assertFalse(r_ckpt["isError"])
            n_start = r_ckpt["structuredContent"]["node_id"]

            # Checkpoint supports optional verbose flag without failing schema validation
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 401,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_checkpoint",
                        "arguments": {"label": "start-verbose", "verbose": True},
                    },
                }
            )
            r_ckpt_v = recv()["result"]
            self.assertFalse(r_ckpt_v["isError"])
            n_start = r_ckpt_v["structuredContent"]["node_id"]

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_write",
                        "arguments": {
                            "path": "hello.py",
                            "content": "greeting = 'hello café'\n",
                        },
                    },
                }
            )
            r_write = recv()["result"]
            self.assertFalse(r_write["isError"])
            n_write = r_write["structuredContent"]["node_id"]

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_patch",
                        "arguments": {
                            "path": "hello.py",
                            "search": "hello",
                            "replace": "bonjour",
                        },
                    },
                }
            )
            r_patch = recv()["result"]
            self.assertFalse(r_patch["isError"])
            self.assertNotIn("\n  ", r_patch["content"][0]["text"])
            self.assertEqual(
                json.loads(r_patch["content"][0]["text"]),
                r_patch["structuredContent"],
            )
            n_patch = r_patch["structuredContent"]["node_id"]

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_read",
                        "arguments": {"path": "hello.py"},
                    },
                }
            )
            r_read = recv()["result"]
            self.assertEqual(
                r_read["structuredContent"]["content"],
                "greeting = 'bonjour café'\n",
            )

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_exec",
                        "arguments": {
                            "command": f'"{sys.executable}" -c "open(\'gen.txt\', \'w\').write(\'done\')"',
                            "deterministic": True,
                        },
                    },
                }
            )
            r_exec = recv()["result"]
            self.assertFalse(r_exec["isError"])
            self.assertTrue((self.workspace / "gen.txt").is_file())

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_diff",
                        "arguments": {"node_a": n_write, "node_b": n_patch},
                    },
                }
            )
            r_diff = recv()["result"]
            self.assertEqual(r_diff["structuredContent"]["modified"], ["hello.py"])
            self.assertIn("+greeting = 'bonjour café'", r_diff["structuredContent"]["diffs"]["hello.py"])

            # 5. Rewind via waymark_checkout & verify 0ms replay hits via MCP
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_checkout",
                        "arguments": {"node_id": n_start, "branch_name": "mcp-fork"},
                    },
                }
            )
            r_co = recv()["result"]
            self.assertFalse(r_co["isError"])
            self.assertFalse((self.workspace / "hello.py").exists())

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_write",
                        "arguments": {
                            "path": "hello.py",
                            "content": "greeting = 'hello café'\n",
                        },
                    },
                }
            )
            hit_write = recv()["result"]["structuredContent"]
            self.assertTrue(hit_write["replayed"])
            self.assertEqual(hit_write["duration_ms"], 0)

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_delete",
                        "arguments": {"path": "hello.py"},
                    },
                }
            )
            r_del = recv()["result"]
            self.assertFalse(r_del["isError"])
            self.assertFalse((self.workspace / "hello.py").exists())

            # 6. waymark_log reports branches & ASCII graph
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "waymark_log", "arguments": {"all": True}},
                }
            )
            r_log = recv()["result"]["structuredContent"]
            self.assertEqual(r_log["active_branch"], "mcp-fork")
            self.assertIn("[replayed]", r_log["ascii"])

            # 7. Policy violations return isError=True without crashing the server
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_read",
                        "arguments": {"path": "../outside.txt"},
                    },
                }
            )
            r_pol = recv()["result"]
            self.assertTrue(r_pol["isError"])
            self.assertEqual(
                r_pol["structuredContent"]["error"], "policy_violation"
            )

            proc.stdin.close()
            rc = proc.wait(timeout=10)
            stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            self.assertEqual(rc, 0, stderr_out)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_content_length_framed_mcp_session(self) -> None:
        proc = self._start_mcp()
        assert proc.stdin is not None and proc.stdout is not None
        try:
            _write_cl_frame(
                proc.stdin,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"},
                },
            )
            resp1 = _read_cl_frame(proc.stdout)
            self.assertEqual(resp1["id"], 1)
            self.assertEqual(resp1["result"]["serverInfo"]["name"], "waymark")

            _write_cl_frame(
                proc.stdin,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "waymark_write",
                        "arguments": {"path": "cl.txt", "content": "framed ok\n"},
                    },
                },
            )
            resp2 = _read_cl_frame(proc.stdout)
            self.assertEqual(resp2["id"], 2)
            self.assertFalse(resp2["result"]["isError"])
            self.assertEqual(
                (self.workspace / "cl.txt").read_text(encoding="utf-8"),
                "framed ok\n",
            )

            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
