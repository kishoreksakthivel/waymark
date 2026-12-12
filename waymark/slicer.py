"""Error-weighted output slicing, CAS spooling, and slice-reading helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from waymark.cas import ContentAddressableStore
from waymark.config import WaymarkConfig

ERROR_LINE_RE = re.compile(
    r"ERROR|FATAL|Exception:|Traceback|FAILURES|Caused by:",
    re.IGNORECASE,
)
TRUNCATED_MARKER = "... [truncated]"


@dataclass(frozen=True)
class SpoolResult:
    """Result of evaluating or applying CAS output spooling."""

    spooled: bool
    text: str
    blob_hash: str | None
    raw_chars: int
    emitted_chars: int
    est_tokens_saved: int
    total_lines: int
    ranges: str


def truncate_line(line: str, max_line_chars: int) -> str:
    """Truncate a single line exceeding *max_line_chars* with `... [truncated]`."""
    if len(line) <= max_line_chars:
        return line
    if max_line_chars > len(TRUNCATED_MARKER):
        return line[: max_line_chars - len(TRUNCATED_MARKER)] + TRUNCATED_MARKER
    return line[:max_line_chars] + TRUNCATED_MARKER


def _compute_error_window(
    lines: list[str],
    *,
    error_window_radius: int,
    max_error_window_lines: int,
) -> range | tuple[int, ...]:
    """Find the first error line and return a capped index range around it."""
    if max_error_window_lines <= 0 or not lines:
        return ()

    first_idx: int | None = None
    for idx, line in enumerate(lines):
        if ERROR_LINE_RE.search(line):
            first_idx = idx
            break
    if first_idx is None:
        return ()

    total = len(lines)
    raw_start = max(0, first_idx - error_window_radius)
    raw_end = min(total, first_idx + error_window_radius + 1)

    if raw_end - raw_start > max_error_window_lines:
        half_before = (max_error_window_lines - 1) // 2
        win_start = max(raw_start, first_idx - half_before)
        win_end = win_start + max_error_window_lines
        if win_end > raw_end:
            win_end = raw_end
            win_start = max(raw_start, win_end - max_error_window_lines)
        raw_start, raw_end = win_start, win_end

    return range(raw_start, raw_end)


def select_line_indices(
    lines: list[str],
    *,
    exit_code: int = 0,
    config: WaymarkConfig | None = None,
) -> list[int]:
    """Select sorted, deduplicated 0-based line indices (head, optional error window, tail)."""
    cfg = config if config is not None else WaymarkConfig()
    total = len(lines)
    if total == 0:
        return []

    selected: set[int] = set()
    if cfg.spool_head_lines > 0:
        selected.update(range(0, min(total, cfg.spool_head_lines)))
    if cfg.spool_tail_lines > 0:
        selected.update(range(max(0, total - cfg.spool_tail_lines), total))

    if exit_code != 0:
        selected.update(
            _compute_error_window(
                lines,
                error_window_radius=cfg.error_window_radius,
                max_error_window_lines=cfg.max_error_window_lines,
            )
        )

    return sorted(selected)


def _group_contiguous_runs(indices: list[int]) -> list[tuple[int, int]]:
    """Collapse sorted 0-based indices into inclusive `(start, end)` intervals."""
    if not indices:
        return []
    runs: list[tuple[int, int]] = []
    start = prev = indices[0]
    for idx in indices[1:]:
        if idx == prev + 1:
            prev = idx
        else:
            runs.append((start, prev))
            start = prev = idx
    runs.append((start, prev))
    return runs


def render_sliced_lines(
    lines: list[str],
    selected_indices: list[int],
    *,
    max_line_chars: int = 500,
) -> tuple[str, str]:
    """Render selected lines with gap markers and return `(body_text, ranges_str)`."""
    total_lines = len(lines)
    if total_lines == 0:
        return "", "0"
    if not selected_indices:
        return f"... [{total_lines} lines omitted] ...", "0"

    runs = _group_contiguous_runs(selected_indices)
    parts: list[str] = []
    range_tokens: list[str] = []

    if runs[0][0] > 0:
        parts.append(f"... [{runs[0][0]} lines omitted] ...")

    prev_end: int | None = None
    for s0, e0 in runs:
        if prev_end is not None:
            omitted = s0 - prev_end - 1
            if omitted > 0:
                parts.append(f"... [{omitted} lines omitted] ...")
        for i in range(s0, e0 + 1):
            parts.append(truncate_line(lines[i], max_line_chars))
        range_tokens.append(f"{s0 + 1}" if s0 == e0 else f"{s0 + 1}-{e0 + 1}")
        prev_end = e0

    if runs[-1][1] < total_lines - 1:
        omitted_tail = total_lines - 1 - runs[-1][1]
        parts.append(f"... [{omitted_tail} lines omitted] ...")

    return "\n".join(parts), ",".join(range_tokens)


def spool_output(
    raw_text: str,
    cas: ContentAddressableStore,
    *,
    effective_spool_chars: int,
    exit_code: int = 0,
    config: WaymarkConfig | None = None,
    force: bool = False,
) -> SpoolResult:
    """Spool *raw_text* into *cas* if it exceeds *effective_spool_chars* and return slice."""
    cfg = config if config is not None else WaymarkConfig()
    raw_chars = len(raw_text)
    if not force and raw_chars <= effective_spool_chars:
        lines_count = len(raw_text.splitlines())
        return SpoolResult(
            spooled=False,
            text=raw_text,
            blob_hash=None,
            raw_chars=raw_chars,
            emitted_chars=raw_chars,
            est_tokens_saved=0,
            total_lines=lines_count,
            ranges=f"1-{lines_count}/{lines_count}" if lines_count > 0 else "0/0",
        )

    lines = raw_text.splitlines()
    total_lines = len(lines)
    selected = select_line_indices(lines, exit_code=exit_code, config=cfg)
    any_truncated = any(len(lines[i]) > cfg.max_line_chars for i in selected)

    # If every line is already selected and none require truncation, appending the
    # cas_spool footer would inflate the output; fall back to unspooled passthrough.
    if not force and len(selected) == total_lines and not any_truncated:
        return SpoolResult(
            spooled=False,
            text=raw_text,
            blob_hash=None,
            raw_chars=raw_chars,
            emitted_chars=raw_chars,
            est_tokens_saved=0,
            total_lines=total_lines,
            ranges=f"1-{total_lines}/{total_lines}" if total_lines > 0 else "0/0",
        )

    blob_hash = cas.put_text(raw_text)
    body, ranges_str = render_sliced_lines(
        lines, selected, max_line_chars=cfg.max_line_chars
    )

    ranges_label = f"{ranges_str}/{total_lines}"
    est = 0
    rendered = ""
    for _ in range(3):
        footer = (
            f'[waymark:cas_spool hash="{blob_hash}" ranges="{ranges_label}" '
            f'saved_tokens=~{est} — call waymark_read_slice(hash, start_line, end_line) to inspect]'
        )
        rendered = f"{body}\n{footer}" if body else footer
        new_est = max(0, (raw_chars - len(rendered)) // 4)
        if new_est == est:
            break
        est = new_est

    return SpoolResult(
        spooled=True,
        text=rendered,
        blob_hash=blob_hash,
        raw_chars=raw_chars,
        emitted_chars=len(rendered),
        est_tokens_saved=est,
        total_lines=total_lines,
        ranges=ranges_label,
    )


def read_cas_slice(
    cas: ContentAddressableStore,
    blob_hash: str,
    *,
    start_line: int = 1,
    end_line: int = 100,
    max_output_chars: int = 4000,
) -> dict[str, Any]:
    """Read a clamped 1-based inclusive line slice from CAS, capped at *max_output_chars*."""
    if max_output_chars < 1:
        raise ValueError("max_output_chars must be >= 1")
    if start_line < 1:
        raise ValueError("start_line must be >= 1")
    if end_line < 1:
        raise ValueError("end_line must be >= 1")
    if end_line < start_line:
        raise ValueError("end_line must be >= start_line")

    slice_data = cas.read_lines(blob_hash, start_line=start_line, end_line=end_line)
    total_lines = slice_data["total_lines"]
    actual_start = slice_data["start_line"]
    actual_end = slice_data["end_line"]
    selected_lines: list[str] = slice_data["lines"]
    clean_hash = slice_data["blob_hash"]

    if not selected_lines:
        return {
            "ok": True,
            "blob_hash": clean_hash,
            "start_line": actual_start,
            "end_line": actual_end,
            "total_lines": total_lines,
            "content": "",
            "truncated": False,
        }

    joined = "\n".join(selected_lines)
    if len(joined) <= max_output_chars:
        return {
            "ok": True,
            "blob_hash": clean_hash,
            "start_line": actual_start,
            "end_line": actual_end,
            "total_lines": total_lines,
            "content": joined,
            "truncated": False,
        }

    # Cap output strictly within max_output_chars while preserving complete lines when possible.
    marker_template = (
        f"[waymark:slice_capped shown=\"{actual_start}-{{end}}/{total_lines}\" "
        f"max_output_chars={max_output_chars} — call waymark_read_slice with start_line={{next_line}}]"
    )
    sample_marker = marker_template.format(end=actual_end, next_line=actual_end + 1)
    reserve = len(sample_marker) + 1  # +1 for newline before marker
    budget = max(0, max_output_chars - reserve)

    kept: list[str] = []
    used = 0
    for line in selected_lines:
        sep = 1 if kept else 0
        if used + sep + len(line) <= budget:
            kept.append(line)
            used += sep + len(line)
        else:
            break

    if not kept:
        # Even a single line exceeds budget; fit truncated prefix + marker inside max_output_chars.
        end_shown = actual_start
        note = marker_template.format(end=end_shown, next_line=end_shown + 1)
        if len(note) + 1 < max_output_chars:
            avail = max_output_chars - len(note) - 1
            first_prefix = truncate_line(selected_lines[0], avail)
            if len(first_prefix) > avail:
                first_prefix = first_prefix[:avail]
            content = f"{first_prefix}\n{note}" if first_prefix else note
        else:
            content = selected_lines[0][:max_output_chars]
        return {
            "ok": True,
            "blob_hash": clean_hash,
            "start_line": actual_start,
            "end_line": end_shown,
            "total_lines": total_lines,
            "content": content[:max_output_chars],
            "truncated": True,
        }

    end_shown = actual_start + len(kept) - 1
    note = marker_template.format(end=end_shown, next_line=end_shown + 1)
    content = "\n".join(kept) + "\n" + note
    if len(content) > max_output_chars:
        # Re-trim last line if exact digit width made note 1-2 chars longer
        while kept and len("\n".join(kept) + "\n" + note) > max_output_chars:
            kept.pop()
        if kept:
            end_shown = actual_start + len(kept) - 1
            note = marker_template.format(end=end_shown, next_line=end_shown + 1)
            content = "\n".join(kept) + "\n" + note
        else:
            content = note[:max_output_chars]
            end_shown = actual_start

    return {
        "ok": True,
        "blob_hash": clean_hash,
        "start_line": actual_start,
        "end_line": end_shown,
        "total_lines": total_lines,
        "content": content,
        "truncated": True,
    }


def format_replay_hit_pointer(
    *,
    checkpoint_id: int | str,
    raw_chars: int,
    status: str = "unchanged",
) -> tuple[str, int]:
    """Build the lightweight replay reference pointer and its converged `saved_tokens`."""
    est = 0
    pointer = ""
    for _ in range(3):
        pointer = (
            f'[waymark:replay_hit checkpoint="{checkpoint_id}" status="{status}" '
            f"raw_chars={raw_chars} saved_tokens=~{est} — pass expand=true if full output is needed]"
        )
        new_est = max(0, (raw_chars - len(pointer)) // 4)
        if new_est == est:
            break
        est = new_est
    return pointer, est
