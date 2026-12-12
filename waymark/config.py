"""Repository-level configuration loader for `.waymark/config.json`."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from waymark.cas import atomic_write_bytes

DEFAULT_OUTPUT_SPOOL_CHARS = 4000
DEFAULT_SPOOL_HEAD_LINES = 25
DEFAULT_SPOOL_TAIL_LINES = 35
DEFAULT_ERROR_WINDOW_RADIUS = 5
DEFAULT_MAX_ERROR_WINDOW_LINES = 15
DEFAULT_MAX_LINE_CHARS = 500
DEFAULT_REPLAY_DEDUP_MODE = "reference"
DEFAULT_ENABLE_NDJSON_LOG = False
DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 8765

VALID_REPLAY_DEDUP_MODES = frozenset({"reference", "full"})


def _parse_int_setting(
    data: dict[str, Any],
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int | None = None,
) -> int:
    if key not in data or data[key] is None:
        return default
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Config '{key}' must be an integer, got {type(val).__name__}")
    if val < minimum:
        raise ValueError(f"Config '{key}' must be >= {minimum}, got {val}")
    if maximum is not None and val > maximum:
        raise ValueError(f"Config '{key}' must be <= {maximum}, got {val}")
    return val


def _parse_bool_setting(
    data: dict[str, Any],
    key: str,
    default: bool,
) -> bool:
    if key not in data or data[key] is None:
        return default
    val = data[key]
    if not isinstance(val, bool):
        raise ValueError(f"Config '{key}' must be a boolean, got {type(val).__name__}")
    return val


def _parse_str_setting(
    data: dict[str, Any],
    key: str,
    default: str,
) -> str:
    if key not in data or data[key] is None:
        return default
    val = data[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Config '{key}' must be a non-empty string")
    return val.strip()


@dataclass(frozen=True)
class WaymarkConfig:
    """Token-saving, slicing, and UI observability config loaded from `.waymark/config.json`."""

    output_spool_chars: int = DEFAULT_OUTPUT_SPOOL_CHARS
    spool_head_lines: int = DEFAULT_SPOOL_HEAD_LINES
    spool_tail_lines: int = DEFAULT_SPOOL_TAIL_LINES
    error_window_radius: int = DEFAULT_ERROR_WINDOW_RADIUS
    max_error_window_lines: int = DEFAULT_MAX_ERROR_WINDOW_LINES
    max_line_chars: int = DEFAULT_MAX_LINE_CHARS
    replay_dedup_mode: str = DEFAULT_REPLAY_DEDUP_MODE
    enable_ndjson_log: bool = DEFAULT_ENABLE_NDJSON_LOG
    ui_host: str = DEFAULT_UI_HOST
    ui_port: int = DEFAULT_UI_PORT

    def __post_init__(self) -> None:
        if self.output_spool_chars < 1:
            raise ValueError("output_spool_chars must be >= 1")
        if self.spool_head_lines < 0:
            raise ValueError("spool_head_lines must be >= 0")
        if self.spool_tail_lines < 0:
            raise ValueError("spool_tail_lines must be >= 0")
        if self.error_window_radius < 0:
            raise ValueError("error_window_radius must be >= 0")
        if self.max_error_window_lines < 0:
            raise ValueError("max_error_window_lines must be >= 0")
        if self.max_line_chars < 1:
            raise ValueError("max_line_chars must be >= 1")
        if self.replay_dedup_mode not in VALID_REPLAY_DEDUP_MODES:
            raise ValueError(
                f"replay_dedup_mode must be one of {sorted(VALID_REPLAY_DEDUP_MODES)}, "
                f"got {self.replay_dedup_mode!r}"
            )
        if not isinstance(self.enable_ndjson_log, bool):
            raise ValueError("enable_ndjson_log must be a boolean")
        if not isinstance(self.ui_host, str) or not self.ui_host.strip():
            raise ValueError("ui_host must be a non-empty string")
        if (
            isinstance(self.ui_port, bool)
            or not isinstance(self.ui_port, int)
            or not (0 <= self.ui_port <= 65535)
        ):
            raise ValueError("ui_port must be an integer between 0 and 65535")

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> WaymarkConfig:
        """Construct a `WaymarkConfig` from a dictionary, applying safe defaults."""
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise ValueError("Config payload must be a JSON object")

        mode_raw = data.get("replay_dedup_mode", DEFAULT_REPLAY_DEDUP_MODE)
        if mode_raw is None:
            mode_raw = DEFAULT_REPLAY_DEDUP_MODE
        if not isinstance(mode_raw, str):
            raise ValueError(
                f"Config 'replay_dedup_mode' must be a string, got {type(mode_raw).__name__}"
            )

        return cls(
            output_spool_chars=_parse_int_setting(
                data, "output_spool_chars", DEFAULT_OUTPUT_SPOOL_CHARS, minimum=1
            ),
            spool_head_lines=_parse_int_setting(
                data, "spool_head_lines", DEFAULT_SPOOL_HEAD_LINES, minimum=0
            ),
            spool_tail_lines=_parse_int_setting(
                data, "spool_tail_lines", DEFAULT_SPOOL_TAIL_LINES, minimum=0
            ),
            error_window_radius=_parse_int_setting(
                data, "error_window_radius", DEFAULT_ERROR_WINDOW_RADIUS, minimum=0
            ),
            max_error_window_lines=_parse_int_setting(
                data, "max_error_window_lines", DEFAULT_MAX_ERROR_WINDOW_LINES, minimum=0
            ),
            max_line_chars=_parse_int_setting(
                data, "max_line_chars", DEFAULT_MAX_LINE_CHARS, minimum=1
            ),
            replay_dedup_mode=mode_raw,
            enable_ndjson_log=_parse_bool_setting(
                data, "enable_ndjson_log", DEFAULT_ENABLE_NDJSON_LOG
            ),
            ui_host=_parse_str_setting(data, "ui_host", DEFAULT_UI_HOST),
            ui_port=_parse_int_setting(
                data, "ui_port", DEFAULT_UI_PORT, minimum=0, maximum=65535
            ),
        )

    @classmethod
    def from_workspace(cls, workspace_root: Path | str) -> WaymarkConfig:
        """Lazily load `<workspace_root>/.waymark/config.json`, returning defaults if missing."""
        config_file = Path(workspace_root) / ".waymark" / "config.json"
        if not config_file.is_file():
            return cls()
        raw_text = config_file.read_text(encoding="utf-8")
        if not raw_text.strip():
            return cls()
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError(f"Config file must be a JSON object: {config_file}")
        return cls.from_dict(data)

    @classmethod
    def write_default_config(
        cls, workspace_root: Path | str, force: bool = False
    ) -> Path:
        """Write `.waymark/config.json` with default values unless it already exists."""
        config_file = Path(workspace_root) / ".waymark" / "config.json"
        if force or not config_file.is_file():
            payload = (json.dumps(cls().to_dict(), indent=2) + "\n").encode("utf-8")
            atomic_write_bytes(config_file, payload)
        return config_file

    def to_dict(self) -> dict[str, Any]:
        """Return the active configuration as a plain JSON-serializable dict."""
        return {
            "output_spool_chars": self.output_spool_chars,
            "spool_head_lines": self.spool_head_lines,
            "spool_tail_lines": self.spool_tail_lines,
            "error_window_radius": self.error_window_radius,
            "max_error_window_lines": self.max_error_window_lines,
            "max_line_chars": self.max_line_chars,
            "replay_dedup_mode": self.replay_dedup_mode,
            "enable_ndjson_log": self.enable_ndjson_log,
            "ui_host": self.ui_host,
            "ui_port": self.ui_port,
        }
