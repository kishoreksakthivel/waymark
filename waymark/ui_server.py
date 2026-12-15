"""Zero-dependency localhost HTTP + SSE dashboard server for Waymark v1.3."""

from __future__ import annotations

import errno
import http.server
import importlib.resources
import json
import os
import secrets
import sqlite3
import threading
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from waymark.cas import ContentAddressableStore, ObjectNotFoundError, validate_sha256
from waymark.config import WaymarkConfig
from waymark.dag import NodeNotFoundError
from waymark.engine import WaymarkEngine, parse_checkpoint_id
from waymark.merkle import TreeNotFoundError, open_waymark_db

DEFAULT_UI_PORT_SCAN_LIMIT = 20
_LOCALHOST_NAMES = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def load_dashboard_html() -> str:
    """Load the embedded single-file HTML/CSS/JS dashboard cleanly across wheel/editable installs."""
    try:
        resource = importlib.resources.files("waymark").joinpath("static/index.html")
        return resource.read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        fallback = Path(__file__).resolve().parent / "static" / "index.html"
        return fallback.read_text(encoding="utf-8")


def _plain_node_summary(node: dict[str, Any]) -> str:
    tool = str(node.get("tool_name", ""))
    args = node.get("args") or {}
    out = node.get("output") or {}
    exit_code = int(node.get("exit_code", 0))

    if tool == "init":
        return f"Initialized workspace ({out.get('total_files', 0)} files)"
    if tool == "checkpoint":
        return f"Checkpoint: {args.get('label', 'checkpoint')}"
    if tool == "fs_read":
        path = args.get("path", out.get("path", ""))
        return f"Read {path}" if exit_code == 0 else f"Failed read: {path}"
    if tool == "fs_write":
        path = args.get("path", out.get("path", ""))
        return f"Wrote {path}" if exit_code == 0 else f"Failed write: {path}"
    if tool == "fs_patch":
        path = args.get("path", out.get("path", ""))
        return f"Patched {path}" if exit_code == 0 else f"Failed patch: {path}"
    if tool == "fs_delete":
        path = args.get("path", out.get("path", ""))
        return f"Deleted {path}" if exit_code == 0 else f"Failed delete: {path}"
    if tool == "waymark_batch_edit":
        count = len(args.get("edits") or [])
        return (
            f"Batch edited {out.get('files_modified', count)} file(s)"
            if exit_code == 0
            else f"Failed batch edit: {out.get('error', '')}"
        )
    if tool == "shell_exec":
        cmd = str(args.get("command", out.get("command", ""))).strip()
        short = (cmd[:52] + "...") if len(cmd) > 55 else cmd
        return f"Ran {short}" if exit_code == 0 else f"Failed ({exit_code}): {short}"
    return tool


def _serialize_dag_node(node: dict[str, Any], head_id: int | None) -> dict[str, Any]:
    out = node.get("output") or {}
    created_at = float(node.get("created_at", 0.0))
    ts_iso = datetime.fromtimestamp(created_at, tz=timezone.utc).isoformat()
    blob_hash = out.get("blob_hash") or out.get("delta_blob_hash")
    return {
        "id": int(node["node_id"]),
        "node_id": int(node["node_id"]),
        "parent_id": node.get("parent_id"),
        "branch": node.get("branch_name") or "main",
        "ts": ts_iso,
        "created_at": created_at,
        "tool_name": str(node["tool_name"]),
        "summary": _plain_node_summary(node),
        "args": node.get("args") or {},
        "output": out,
        "exit_code": int(node["exit_code"]),
        "duration_ms": int(node["duration_ms"]),
        "replayed": bool(node["replayed"]),
        "spooled": bool(out.get("spooled") or out.get("delta_blob_hash")),
        "blob_hash": blob_hash if isinstance(blob_hash, str) else None,
        "delta_blob_hash": out.get("delta_blob_hash"),
        "tree_hash": node.get("post_tree_hash"),
        "pre_tree_hash": node.get("pre_tree_hash"),
        "post_tree_hash": node.get("post_tree_hash"),
        "effect_kind": node.get("effect_kind"),
        "is_head": head_id is not None and int(node["node_id"]) == int(head_id),
        "has_loop_guard": bool(out.get("loop_guard")),
    }


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


class WaymarkHTTPServer(http.server.ThreadingHTTPServer):
    """Multi-threaded localhost HTTP + SSE server carrying workspace & session token state."""

    daemon_threads = True
    # On Windows, SO_REUSEADDR allows binding an already-listening port, masking collisions.
    allow_reuse_address = os.name != "nt"

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        *,
        workspace_root: Path,
        token: str,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self.token = token
        self.host = server_address[0]
        self.shutdown_event = threading.Event()
        super().__init__(server_address, RequestHandlerClass)
        self.port = int(self.server_address[1])

    def shutdown(self) -> None:
        """Signal SSE listeners to exit cleanly before stopping the accept loop."""
        self.shutdown_event.set()
        super().shutdown()


class WaymarkUIHandler(http.server.BaseHTTPRequestHandler):
    """HTTP + SSE request handler for the Waymark local dashboard."""

    server: WaymarkHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress noisy stderr access logging during CLI & test runs."""
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self._send_bytes(status, "application/json; charset=utf-8", encoded)

    def _send_html(self, status: int, html_text: str) -> None:
        self._send_bytes(
            status, "text/html; charset=utf-8", html_text.encode("utf-8")
        )

    def _db_exists(self) -> bool:
        return (self.server.workspace_root / ".waymark" / "waymark.db").is_file()

    def _empty_overview(self) -> dict[str, Any]:
        return {
            "ok": True,
            "initialized": False,
            "repo_name": self.server.workspace_root.resolve().name,
            "workspace_root": str(self.server.workspace_root.resolve()),
            "branch": None,
            "total_calls": 0,
            "by_mechanism": {
                "cas_spool": 0,
                "replay_ref": 0,
                "merkle_diff": 0,
                "passthrough": 0,
            },
            "mechanism_details": {},
            "replay_hits": 0,
            "replay_ref_hits": 0,
            "replay_hit_rate": 0.0,
            "total_raw_chars": 0,
            "total_emitted_chars": 0,
            "total_est_tokens_saved": 0,
            "compression_pct": 0.0,
            "avg_duration_ms": 0.0,
            "p50_duration_ms": 0.0,
            "p95_duration_ms": 0.0,
            "est_time_saved_ms": 0,
            "by_tool": {},
            "event_counts": {},
            "total_events": 0,
            "error_count": 0,
            "error_rate": 0.0,
            "cas_object_count": 0,
            "cas_total_bytes": 0,
            "db_bytes": 0,
            "active_branch": "main",
            "branch_count": 0,
            "node_count": 0,
            "branches": [],
            "head_node_id": None,
            "head": None,
        }

    def _build_overview_payload(
        self, engine: WaymarkEngine, *, branch: str | None = None
    ) -> dict[str, Any]:
        metrics = engine.get_metrics(branch=branch)
        branches = engine.dag.get_branch_details()
        head_id = engine.dag.get_head_id()
        head_node = engine.dag.get_head_node()
        return {
            **metrics,
            "ok": True,
            "initialized": True,
            "repo_name": self.server.workspace_root.resolve().name,
            "workspace_root": str(self.server.workspace_root.resolve()),
            "branches": branches,
            "head_node_id": head_id,
            "head": _serialize_dag_node(head_node, head_id) if head_node else None,
        }

    def _is_allowed_origin_url(self, raw_url: str) -> bool:
        try:
            parsed = urlparse(raw_url)
        except ValueError:
            return False
        if parsed.scheme != "http" or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        allowed_hosts = set(_LOCALHOST_NAMES)
        if self.server.host:
            allowed_hosts.add(self.server.host.lower())
        if host not in allowed_hosts:
            return False
        expected_port = self.server.port
        return parsed.port == expected_port

    def _validate_post_security(self) -> bool:
        # 1. Host header check against DNS rebinding
        host_hdr = self.headers.get("Host")
        if host_hdr:
            parsed_host = urlparse(f"http://{host_hdr}")
            hostname = (parsed_host.hostname or "").lower()
            allowed_hosts = set(_LOCALHOST_NAMES)
            if self.server.host:
                allowed_hosts.add(self.server.host.lower())
            if hostname not in allowed_hosts or (
                parsed_host.port is not None and parsed_host.port != self.server.port
            ):
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "forbidden",
                        "message": "Invalid Host header.",
                    },
                )
                return False

        # 2. Fetch metadata / Origin / Referer validation
        sec_fetch = self.headers.get("Sec-Fetch-Site")
        if sec_fetch and sec_fetch.lower() not in ("same-origin", "none"):
            self._send_json(
                403,
                {
                    "ok": False,
                    "error": "forbidden",
                    "message": "Cross-site POST request rejected.",
                },
            )
            return False

        origin = self.headers.get("Origin")
        if origin is not None:
            if origin == "null" or not self._is_allowed_origin_url(origin):
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "forbidden",
                        "message": "Cross-origin POST request rejected.",
                    },
                )
                return False
        else:
            referer = self.headers.get("Referer")
            if referer is not None and not self._is_allowed_origin_url(referer):
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "forbidden",
                        "message": "Cross-origin Referer rejected.",
                    },
                )
                return False

        # 3. Per-session CSRF token validation
        provided = self.headers.get("X-Waymark-Token", "")
        if not provided or not secrets.compare_digest(provided, self.server.token):
            self._send_json(
                403,
                {
                    "ok": False,
                    "error": "forbidden",
                    "message": "Missing or invalid X-Waymark-Token.",
                },
            )
            return False

        return True

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > 2 * 1024 * 1024:
            raise ValueError("Request body size out of bounds")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        if not raw.strip():
            return {}
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object")
        return payload

    def _read_sse_watermark(self) -> dict[str, Any]:
        db_path = self.server.workspace_root / ".waymark" / "waymark.db"
        if not db_path.is_file():
            return {
                "initialized": False,
                "max_node_id": 0,
                "max_event_id": 0,
                "head_node_id": None,
                "active_branch": "main",
            }
        conn = open_waymark_db(db_path, timeout=2.0)
        try:
            max_node = conn.execute(
                "SELECT COALESCE(MAX(node_id), 0) FROM nodes;"
            ).fetchone()[0]
            try:
                max_event = conn.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM event_log;"
                ).fetchone()[0]
            except sqlite3.OperationalError:
                max_event = 0
            head_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'head_node_id';"
            ).fetchone()
            branch_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'active_branch';"
            ).fetchone()
            return {
                "initialized": True,
                "max_node_id": int(max_node),
                "max_event_id": int(max_event),
                "head_node_id": int(head_row[0]) if head_row and head_row[0] else None,
                "active_branch": str(branch_row[0]) if branch_row and branch_row[0] else "main",
            }
        finally:
            conn.close()

    def _handle_sse(self) -> None:
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            last_wm = self._read_sse_watermark()
            init_data = json.dumps(last_wm, separators=(",", ":"))
            self.wfile.write(f"event: connected\ndata: {init_data}\n\n".encode("utf-8"))
            self.wfile.flush()

            ticks = 0
            while not self.server.shutdown_event.wait(0.5):
                ticks += 1
                try:
                    current_wm = self._read_sse_watermark()
                except sqlite3.Error:
                    current_wm = last_wm

                if current_wm != last_wm:
                    last_wm = current_wm
                    payload = json.dumps(current_wm, separators=(",", ":"))
                    self.wfile.write(
                        f"event: update\ndata: {payload}\n\n".encode("utf-8")
                    )
                    self.wfile.flush()
                elif ticks % 30 == 0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=False)

        def _q(name: str) -> str | None:
            vals = qs.get(name)
            if not vals:
                return None
            v = vals[0].strip()
            return v if v else None

        try:
            if path == "/":
                self._send_html(200, load_dashboard_html())
                return

            if path == "/api/events":
                self._handle_sse()
                return

            if path.startswith("/api/blob/"):
                raw_hash = path[len("/api/blob/") :].strip("/")
                clean_hash = validate_sha256(raw_hash)
                cas = ContentAddressableStore.from_waymark_dir(
                    self.server.workspace_root / ".waymark"
                )
                full_flag = (_q("full") or "").lower() in ("1", "true", "yes")
                if full_flag:
                    text = cas.get_text(clean_hash)
                    total_lines = len(text.splitlines())
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "blob_hash": clean_hash,
                            "content": text,
                            "total_lines": total_lines,
                            "start_line": 1 if total_lines > 0 else 0,
                            "end_line": total_lines,
                            "truncated": False,
                        },
                    )
                    return

                start_raw = _q("start_line")
                end_raw = _q("end_line")
                start_line = int(start_raw) if start_raw is not None else 1
                end_line = int(end_raw) if end_raw is not None else 200
                if start_line < 1:
                    raise ValueError("start_line must be >= 1")
                if end_line < start_line:
                    raise ValueError("end_line must be >= start_line")
                slice_data = cas.read_lines(
                    clean_hash, start_line=start_line, end_line=end_line
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "blob_hash": slice_data["blob_hash"],
                        "content": slice_data["content"],
                        "total_lines": slice_data["total_lines"],
                        "start_line": slice_data["start_line"],
                        "end_line": slice_data["end_line"],
                        "truncated": slice_data["end_line"] < slice_data["total_lines"],
                    },
                )
                return

            if path == "/api/overview":
                branch = _q("branch")
                if not self._db_exists():
                    self._send_json(200, self._empty_overview())
                    return
                with WaymarkEngine(self.server.workspace_root) as engine:
                    self._send_json(
                        200, self._build_overview_payload(engine, branch=branch)
                    )
                return

            if path == "/api/dag":
                branch = _q("branch")
                limit_raw = _q("limit")
                limit = int(limit_raw) if limit_raw is not None else 250
                limit = max(1, min(2000, limit))
                if not self._db_exists():
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "initialized": False,
                            "active_branch": "main",
                            "head_node_id": None,
                            "head": None,
                            "branches": [],
                            "nodes": [],
                        },
                    )
                    return
                with WaymarkEngine(self.server.workspace_root) as engine:
                    head_id = engine.dag.get_head_id()
                    head_node = engine.dag.get_head_node()
                    all_nodes = engine.dag.get_all_nodes()
                    if branch is not None:
                        all_nodes = [
                            n for n in all_nodes if (n.get("branch_name") or "main") == branch
                        ]
                    if len(all_nodes) > limit:
                        all_nodes = all_nodes[-limit:]
                    serialized = [_serialize_dag_node(n, head_id) for n in all_nodes]
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "initialized": True,
                            "active_branch": engine.dag.get_active_branch(),
                            "head_node_id": head_id,
                            "head": _serialize_dag_node(head_node, head_id)
                            if head_node
                            else None,
                            "branches": engine.dag.get_branch_details(),
                            "nodes": serialized,
                        },
                    )
                return

            if path == "/api/logs":
                branch = _q("branch")
                event_type = _q("event_type")
                tool = _q("tool")
                query = _q("q")
                limit_raw = _q("limit")
                limit = int(limit_raw) if limit_raw is not None else 150
                if not self._db_exists():
                    self._send_json(200, {"ok": True, "events": [], "count": 0})
                    return
                with WaymarkEngine(self.server.workspace_root) as engine:
                    events = engine.get_logs(
                        branch=branch,
                        event_type=event_type,
                        tool_name=tool,
                        query=query,
                        limit=limit,
                    )
                self._send_json(200, {"ok": True, "events": events, "count": len(events)})
                return

            if path == "/api/diff":
                if not self._db_exists():
                    raise NodeNotFoundError("Waymark is not initialized in this workspace.")
                from_param = _q("from")
                to_param = _q("to")
                path_prefix = _q("path_prefix")
                if to_param is None:
                    if from_param is None:
                        raise ValueError("Query parameter 'to' (or 'from') is required.")
                    to_param = "WORKSPACE"

                with WaymarkEngine(self.server.workspace_root) as engine:
                    to_node: dict[str, Any] | None = None
                    if to_param.upper() == "WORKSPACE":
                        tree_b = engine.merkle.snapshot()
                        to_label = "WORKSPACE"
                    else:
                        to_id = parse_checkpoint_id(to_param)
                        to_node = engine.dag.get_node(to_id)
                        tree_b = str(to_node["post_tree_hash"])
                        to_label = str(to_id)

                    if from_param is not None:
                        if from_param.upper() == "WORKSPACE":
                            tree_a = engine.merkle.snapshot()
                            from_label = "WORKSPACE"
                        else:
                            from_id = parse_checkpoint_id(from_param)
                            from_node = engine.dag.get_node(from_id)
                            tree_a = str(from_node["post_tree_hash"])
                            from_label = str(from_id)
                    else:
                        if to_node is not None:
                            parent_id = to_node.get("parent_id")
                            if parent_id is not None:
                                parent_node = engine.dag.get_node(int(parent_id))
                                tree_a = str(parent_node["post_tree_hash"])
                                from_label = str(parent_id)
                            else:
                                tree_a = str(to_node["pre_tree_hash"])
                                from_label = "root"
                        else:
                            head_node = engine.dag.get_head_node()
                            if head_node is None:
                                raise NodeNotFoundError("No HEAD checkpoint exists to diff against.")
                            tree_a = str(head_node["post_tree_hash"])
                            from_label = str(head_node["node_id"])

                    diff = engine.merkle.diff_trees(
                        tree_a, tree_b, path_prefix=path_prefix
                    )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "from": from_label,
                        "to": to_label,
                        "path_prefix": path_prefix,
                        **diff,
                    },
                )
                return

            self._send_json(
                404, {"ok": False, "error": "not_found", "message": f"Unknown path: {path}"}
            )
        except sqlite3.OperationalError as exc:
            if _is_sqlite_lock_error(exc):
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "error": "workspace_busy",
                        "message": "Agent is currently modifying the workspace—try again in a moment",
                    },
                )
            else:
                self._send_json(500, {"ok": False, "error": "db_error", "message": str(exc)})
        except (NodeNotFoundError, TreeNotFoundError, ObjectNotFoundError) as exc:
            self._send_json(404, {"ok": False, "error": "not_found", "message": str(exc)})
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"ok": False, "error": "bad_request", "message": str(exc)})

    def do_POST(self) -> None:
        if not self._validate_post_security():
            return

        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if not self._db_exists():
                self._send_json(
                    400,
                    {
                        "ok": False,
                        "error": "not_initialized",
                        "message": "Waymark is not initialized in this workspace. Run 'waymark init' first.",
                    },
                )
                return

            body = self._read_json_body()

            if path == "/api/checkout":
                raw_ckpt = body.get("checkpoint_id", body.get("node_id"))
                if raw_ckpt is None:
                    raise ValueError("'checkpoint_id' is required")
                branch_name = body.get("branch_name")
                if branch_name is not None and not isinstance(branch_name, str):
                    raise ValueError("'branch_name' must be a string")
                with WaymarkEngine(self.server.workspace_root) as engine:
                    res = engine.checkout(raw_ckpt, branch_name=branch_name)
                    overview = self._build_overview_payload(engine)
                self._send_json(200, {**overview, "checkout": res})
                return

            if path == "/api/branch":
                name = body.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("'name' is required")
                from_ckpt = body.get("from_checkpoint_id")
                with WaymarkEngine(self.server.workspace_root) as engine:
                    res = engine.create_branch(name, from_checkpoint_id=from_ckpt)
                    overview = self._build_overview_payload(engine)
                self._send_json(200, {**overview, "branch_info": res})
                return

            if path == "/api/branch/delete":
                name = body.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("'name' is required")
                with WaymarkEngine(self.server.workspace_root) as engine:
                    deleted_nodes = engine.delete_branch(name)
                    overview = self._build_overview_payload(engine)
                self._send_json(
                    200,
                    {
                        **overview,
                        "deleted_branch": name.strip(),
                        "deleted_nodes": deleted_nodes,
                    },
                )
                return

            if path == "/api/gc":
                with WaymarkEngine(self.server.workspace_root) as engine:
                    gc_stats = engine.gc()
                    overview = self._build_overview_payload(engine)
                self._send_json(200, {**overview, "gc": gc_stats})
                return

            self._send_json(
                404, {"ok": False, "error": "not_found", "message": f"Unknown path: {path}"}
            )
        except sqlite3.OperationalError as exc:
            if _is_sqlite_lock_error(exc):
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "error": "workspace_busy",
                        "message": "Agent is currently modifying the workspace—try again in a moment",
                    },
                )
            else:
                self._send_json(500, {"ok": False, "error": "db_error", "message": str(exc)})
        except (NodeNotFoundError, TreeNotFoundError) as exc:
            self._send_json(404, {"ok": False, "error": "not_found", "message": str(exc)})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send_json(400, {"ok": False, "error": "bad_request", "message": str(exc)})


def create_ui_server(
    workspace_root: Path | str,
    *,
    host: str | None = None,
    port: int | None = None,
    strict_port: bool = False,
    token: str | None = None,
) -> WaymarkHTTPServer:
    """Create and bind `WaymarkHTTPServer` with optional port auto-increment."""
    root = Path(workspace_root)
    cfg = WaymarkConfig.from_workspace(root)
    target_host = host if host is not None else cfg.ui_host
    target_port = int(port) if port is not None else cfg.ui_port
    session_token = token if token is not None else secrets.token_hex(16)

    if target_port == 0 or strict_port:
        return WaymarkHTTPServer(
            (target_host, target_port),
            WaymarkUIHandler,
            workspace_root=root,
            token=session_token,
        )

    last_err: OSError | None = None
    for offset in range(DEFAULT_UI_PORT_SCAN_LIMIT + 1):
        candidate = target_port + offset
        if candidate > 65535:
            break
        try:
            return WaymarkHTTPServer(
                (target_host, candidate),
                WaymarkUIHandler,
                workspace_root=root,
                token=session_token,
            )
        except OSError as exc:
            last_err = exc
            if exc.errno not in (errno.EADDRINUSE, 10048, 10013):
                raise
    assert last_err is not None
    raise last_err


def get_tokenized_url(server: WaymarkHTTPServer) -> str:
    """Return the local tokenized URL (`http://127.0.0.1:<port>/?token=<token>`)."""
    display_host = "127.0.0.1" if server.host in ("0.0.0.0", "") else server.host
    return f"http://{display_host}:{server.port}/?token={server.token}"


def serve_ui(
    workspace_root: Path | str,
    *,
    host: str | None = None,
    port: int | None = None,
    strict_port: bool = False,
    no_open: bool = False,
) -> int:
    """Start the local UI HTTP/SSE server, open the browser, and block until Ctrl+C."""
    server = create_ui_server(
        workspace_root,
        host=host,
        port=port,
        strict_port=strict_port,
    )
    url = get_tokenized_url(server)
    print(f"Waymark UI running at {url}", flush=True)
    print(f"Workspace: {Path(workspace_root).resolve()}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)

    if not no_open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0
