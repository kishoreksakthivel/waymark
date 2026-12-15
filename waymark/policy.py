"""Capability manifest (`.waymark/policy.json`) and pre-execution security firewall."""

from __future__ import annotations

import copy
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from waymark.cas import atomic_write_bytes
from waymark.merkle import _glob_to_regex

DEFAULT_POLICY: dict[str, list[str]] = {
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
        ".waymark/**",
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
        "echo",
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
        "scp",
    ],
}


class PolicyViolationError(Exception):
    """Raised before tool execution when an operation violates `.waymark/policy.json`."""

    def __init__(
        self,
        *,
        action: str,
        target: str,
        rule: str,
        reason: str,
    ) -> None:
        self.action = action
        self.target = target
        self.rule = rule
        self.reason = reason
        super().__init__(f"[{action}] Policy violation ({rule}): {reason}")

    def to_dict(self) -> dict[str, str]:
        """Return a structured representation suitable for JSON logs or MCP errors."""
        return {
            "error": "policy_violation",
            "action": self.action,
            "target": self.target,
            "rule": self.rule,
            "reason": self.reason,
        }


def _compile_policy_globs(
    patterns: Sequence[str],
) -> list[tuple[str, bool, re.Pattern[str]]]:
    """Compile globs into `(raw_pattern, has_slash, compiled_regex)` tuples."""
    compiled: list[tuple[str, bool, re.Pattern[str]]] = []
    for raw in patterns:
        norm = raw.strip().replace("\\", "/")
        if not norm:
            continue
        if norm.startswith("/"):
            norm = norm.lstrip("/")
            has_slash = True
        else:
            has_slash = "/" in norm
        compiled.append((norm, has_slash, _glob_to_regex(norm)))
    return compiled


def _matches_compiled_globs(
    rel_posix: str,
    compiled_globs: Sequence[tuple[str, bool, re.Pattern[str]]],
    *,
    match_ancestors: bool = False,
) -> str | None:
    """Return the first matching raw pattern if *rel_posix* matches any glob, else None."""
    parts = rel_posix.split("/")
    for raw, has_slash, regex in compiled_globs:
        if has_slash:
            if regex.match(rel_posix):
                return raw
            # Treat `dir/**` as also matching `dir` itself.
            if raw.endswith("/**") and rel_posix == raw[:-3]:
                return raw
            if match_ancestors:
                prefix = ""
                for segment in parts[:-1]:
                    prefix = f"{prefix}/{segment}" if prefix else segment
                    if regex.match(prefix):
                        return raw
        else:
            if match_ancestors:
                if any(regex.match(segment) for segment in parts):
                    return raw
            elif regex.match(parts[-1]):
                return raw
    return None


def _compile_deny_exec_regex(pattern: str) -> re.Pattern[str]:
    """Compile a case-insensitive boundary-aware regex for a denied exec pattern."""
    escaped = re.escape(pattern.strip())
    left = r"(?<![a-z0-9_])" if pattern[0].isalnum() else ""
    right = r"(?:\.exe)?(?![a-z0-9_])" if pattern[-1].isalnum() else ""
    return re.compile(f"{left}{escaped}{right}", re.IGNORECASE)


def _split_shell_segments(command: str) -> list[str]:
    """Split *command* on unquoted `;`, `&&`, `||`, `|`, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and command[i + 1] == '"':
                buf.append(command[i + 1])
                i += 1
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch == "\n" or ch == "\r" or ch == ";":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf.clear()
            i += 1
            continue

        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue

        if ch == "|":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf.clear()
            if i + 1 < n and command[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_leading_token(segment: str) -> tuple[str, str]:
    """Return `(first_token, remainder)` from a trimmed shell segment."""
    s = segment.lstrip()
    if not s:
        return "", ""
    if s[0] in ('"', "'"):
        quote = s[0]
        end = s.find(quote, 1)
        if end != -1:
            return s[1:end], s[end + 1 :].lstrip()
    parts = s.split(None, 1)
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], parts[1]


_TOOL_NAME_ALIASES: dict[str, tuple[str, ...]] = {
    "fs_read": ("fs_read", "waymark_read"),
    "waymark_read": ("waymark_read", "fs_read"),
    "fs_write": ("fs_write", "waymark_write"),
    "waymark_write": ("waymark_write", "fs_write"),
    "fs_patch": ("fs_patch", "waymark_patch"),
    "waymark_patch": ("waymark_patch", "fs_patch"),
    "fs_delete": ("fs_delete", "waymark_delete"),
    "waymark_delete": ("waymark_delete", "fs_delete"),
    "waymark_batch_edit": ("waymark_batch_edit", "batch_edit"),
    "batch_edit": ("batch_edit", "waymark_batch_edit"),
    "shell_exec": ("shell_exec", "waymark_exec", "waymark_run"),
    "waymark_exec": ("waymark_exec", "shell_exec", "waymark_run"),
    "waymark_run": ("waymark_run", "waymark_exec", "shell_exec"),
    "checkpoint": ("checkpoint", "waymark_checkpoint"),
    "waymark_checkpoint": ("waymark_checkpoint", "checkpoint"),
    "diff": ("diff", "waymark_diff"),
    "waymark_diff": ("waymark_diff", "diff"),
    "diff_since": ("diff_since", "waymark_diff_since"),
    "waymark_diff_since": ("waymark_diff_since", "diff_since"),
    "read_slice": ("read_slice", "waymark_read_slice"),
    "waymark_read_slice": ("waymark_read_slice", "read_slice"),
}


@dataclass(frozen=True)
class PolicyRule:
    """Single capability policy rule with optional per-rule `max_output_chars` override."""

    pattern: str
    max_output_chars: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.pattern, str) or not self.pattern.strip():
            raise ValueError(f"Policy rule pattern must be a non-empty string: {self.pattern!r}")
        if self.max_output_chars is not None:
            if isinstance(self.max_output_chars, bool) or not isinstance(
                self.max_output_chars, int
            ):
                raise ValueError(
                    f"max_output_chars must be an integer or None, got {self.max_output_chars!r}"
                )
            if self.max_output_chars < 1:
                raise ValueError(
                    f"max_output_chars must be >= 1, got {self.max_output_chars}"
                )


def _validate_max_output_chars(value: Any, *, context: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{context} max_output_chars must be an integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{context} max_output_chars must be >= 1, got {value}")
    return value


def _parse_policy_rule(item: Any, *, list_name: str) -> PolicyRule:
    if isinstance(item, PolicyRule):
        return item
    if isinstance(item, str):
        return PolicyRule(pattern=item, max_output_chars=None)
    if isinstance(item, dict):
        pattern: str | None = None
        for key in ("pattern", "command", "prefix", "glob", "path", "rule", "match"):
            raw_val = item.get(key)
            if isinstance(raw_val, str) and raw_val.strip():
                pattern = raw_val
                break
        if pattern is None:
            raise ValueError(
                f"Policy rule dict in '{list_name}' must define 'pattern', 'command', or 'glob': {item!r}"
            )
        max_chars = _validate_max_output_chars(
            item.get("max_output_chars"), context=f"{list_name}[{pattern!r}]"
        )
        return PolicyRule(pattern=pattern, max_output_chars=max_chars)
    raise ValueError(
        f"Invalid entry in '{list_name}': expected str or rule object, got {type(item).__name__}"
    )


def _parse_tool_rules(raw_rules: Any) -> dict[str, int | None]:
    if raw_rules is None:
        return {}
    parsed: dict[str, int | None] = {}
    if isinstance(raw_rules, dict):
        for tool_key, spec in raw_rules.items():
            name = str(tool_key).strip()
            if not name:
                continue
            if isinstance(spec, dict):
                parsed[name] = _validate_max_output_chars(
                    spec.get("max_output_chars"), context=f"tool_rules[{name!r}]"
                )
            elif isinstance(spec, int) and not isinstance(spec, bool):
                parsed[name] = _validate_max_output_chars(
                    spec, context=f"tool_rules[{name!r}]"
                )
            elif spec is None:
                parsed[name] = None
            else:
                raise ValueError(
                    f"Invalid tool_rules spec for {name!r}: {spec!r}"
                )
        return parsed
    if isinstance(raw_rules, list):
        for entry in raw_rules:
            if not isinstance(entry, dict):
                raise ValueError(f"tool_rules list items must be objects, got {entry!r}")
            name = str(entry.get("tool") or entry.get("name") or "").strip()
            if not name:
                raise ValueError(f"tool_rules entry missing 'tool' name: {entry!r}")
            parsed[name] = _validate_max_output_chars(
                entry.get("max_output_chars"), context=f"tool_rules[{name!r}]"
            )
        return parsed
    raise ValueError(f"tool_rules must be an object or list, got {type(raw_rules).__name__}")


def _serialize_rules(rules: Sequence[PolicyRule]) -> list[str | dict[str, Any]]:
    serialized: list[str | dict[str, Any]] = []
    for rule in rules:
        if rule.max_output_chars is None:
            serialized.append(rule.pattern)
        else:
            serialized.append(
                {
                    "pattern": rule.pattern,
                    "max_output_chars": rule.max_output_chars,
                }
            )
    return serialized


class CapabilityPolicy:
    """Pre-execution path and command capability firewall loaded from `.waymark/policy.json`."""

    def __init__(
        self,
        workspace_root: Path | str,
        policy_data: dict[str, Any] | None = None,
    ) -> None:
        """Initialize policy rules anchored to *workspace_root*."""
        self.workspace_root = Path(workspace_root)
        self._workspace_resolved = self.workspace_root.resolve()
        self._workspace_abs = Path(os.path.abspath(self.workspace_root))
        self.policy_path = self.workspace_root / ".waymark" / "policy.json"

        raw: dict[str, Any] = copy.deepcopy(DEFAULT_POLICY)
        if policy_data is not None:
            for key in (
                "allow_read",
                "allow_write",
                "deny_globs",
                "allow_exec",
                "deny_exec_patterns",
            ):
                if key in policy_data:
                    raw[key] = list(policy_data[key])

        self.read_rules = [
            _parse_policy_rule(item, list_name="allow_read") for item in raw["allow_read"]
        ]
        self.write_rules = [
            _parse_policy_rule(item, list_name="allow_write") for item in raw["allow_write"]
        ]
        self.exec_rules = [
            _parse_policy_rule(item, list_name="allow_exec") for item in raw["allow_exec"]
        ]

        self.allow_read = [rule.pattern for rule in self.read_rules]
        self.allow_write = [rule.pattern for rule in self.write_rules]
        self.deny_globs = [str(item) for item in raw["deny_globs"]]
        self.allow_exec = [rule.pattern for rule in self.exec_rules]
        self.deny_exec_patterns = [str(item) for item in raw["deny_exec_patterns"]]

        raw_tool_rules = None
        raw_max_output_chars = None
        raw_auto_ckpt_regex = None
        raw_rewind_on_nonzero = False
        if policy_data is not None:
            raw_tool_rules = (
                policy_data.get("tool_rules")
                or policy_data.get("tools")
                or policy_data.get("rules")
            )
            raw_max_output_chars = policy_data.get("max_output_chars")
            raw_auto_ckpt_regex = policy_data.get("auto_checkpoint_regex")
            if "rewind_on_nonzero" in policy_data and policy_data["rewind_on_nonzero"] is not None:
                raw_rewind_val = policy_data["rewind_on_nonzero"]
                if not isinstance(raw_rewind_val, bool):
                    raise ValueError(
                        f"policy 'rewind_on_nonzero' must be a boolean, got {type(raw_rewind_val).__name__}"
                    )
                raw_rewind_on_nonzero = raw_rewind_val

        self.auto_checkpoint_regex: str | None = None
        self._auto_checkpoint_compiled: re.Pattern[str] | None = None
        if raw_auto_ckpt_regex is not None:
            if not isinstance(raw_auto_ckpt_regex, str) or not raw_auto_ckpt_regex.strip():
                raise ValueError("policy 'auto_checkpoint_regex' must be a non-empty string")
            try:
                self._auto_checkpoint_compiled = re.compile(raw_auto_ckpt_regex)
            except re.error as exc:
                raise ValueError(
                    f"Invalid 'auto_checkpoint_regex' pattern {raw_auto_ckpt_regex!r}: {exc}"
                ) from exc
            self.auto_checkpoint_regex = raw_auto_ckpt_regex
        self.rewind_on_nonzero: bool = raw_rewind_on_nonzero

        self.tool_rules: dict[str, int | None] = _parse_tool_rules(raw_tool_rules)
        self.max_output_chars: int | None = _validate_max_output_chars(
            raw_max_output_chars, context="policy"
        )

        self._allow_read_compiled = _compile_policy_globs(self.allow_read)
        self._allow_write_compiled = _compile_policy_globs(self.allow_write)
        self._deny_globs_compiled = _compile_policy_globs(self.deny_globs)
        self._deny_exec_compiled = [
            (pat, _compile_deny_exec_regex(pat))
            for pat in self.deny_exec_patterns
            if pat.strip()
        ]
        self._sys_exe_resolved = Path(sys.executable).resolve()

    @classmethod
    def default_policy_dict(cls) -> dict[str, list[str]]:
        """Return a deep copy of the default capability policy manifest."""
        return copy.deepcopy(DEFAULT_POLICY)

    @classmethod
    def write_default_policy(
        cls, workspace_root: Path | str, force: bool = False
    ) -> Path:
        """Write `.waymark/policy.json` with default rules unless it already exists."""
        policy_file = Path(workspace_root) / ".waymark" / "policy.json"
        if force or not policy_file.is_file():
            payload = (json.dumps(DEFAULT_POLICY, indent=2) + "\n").encode("utf-8")
            atomic_write_bytes(policy_file, payload)
        return policy_file

    @classmethod
    def from_workspace(
        cls, workspace_root: Path | str, auto_create: bool = False
    ) -> CapabilityPolicy:
        """Load `.waymark/policy.json` if present (optionally creating it) or use defaults."""
        root = Path(workspace_root)
        policy_file = root / ".waymark" / "policy.json"
        if not policy_file.is_file():
            if auto_create:
                cls.write_default_policy(root, force=False)
            else:
                return cls(root, None)

        data = json.loads(policy_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Policy file must be a JSON object: {policy_file}")
        return cls(root, data)

    def to_dict(self) -> dict[str, Any]:
        """Return the active policy configuration as a plain dictionary."""
        data: dict[str, Any] = {
            "allow_read": _serialize_rules(self.read_rules),
            "allow_write": _serialize_rules(self.write_rules),
            "deny_globs": list(self.deny_globs),
            "allow_exec": _serialize_rules(self.exec_rules),
            "deny_exec_patterns": list(self.deny_exec_patterns),
        }
        if self.tool_rules:
            data["tool_rules"] = {
                name: {"max_output_chars": limit}
                for name, limit in self.tool_rules.items()
            }
        if self.max_output_chars is not None:
            data["max_output_chars"] = self.max_output_chars
        if self.auto_checkpoint_regex is not None:
            data["auto_checkpoint_regex"] = self.auto_checkpoint_regex
        if self.rewind_on_nonzero:
            data["rewind_on_nonzero"] = self.rewind_on_nonzero
        return data

    def should_auto_checkpoint(self, command: str) -> bool:
        """Return True if *command* matches configured `auto_checkpoint_regex`."""
        return bool(
            self._auto_checkpoint_compiled is not None
            and self._auto_checkpoint_compiled.search(command)
        )

    def is_read_allowed_rel(self, rel_posix: str) -> bool:
        """Fast check for whether a known-confined *rel_posix* path is readable."""
        if (
            _matches_compiled_globs(
                rel_posix, self._deny_globs_compiled, match_ancestors=True
            )
            is not None
        ):
            return False
        return (
            _matches_compiled_globs(
                rel_posix, self._allow_read_compiled, match_ancestors=False
            )
            is not None
        )

    def _resolve_confined_path(
        self, raw_path: str, action: str
    ) -> tuple[Path, str, str | None]:
        """Resolve *raw_path* and verify strict containment inside `workspace_root`."""
        if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
            raise PolicyViolationError(
                action=action,
                target=repr(raw_path),
                rule="invalid_path",
                reason="Path must be a non-empty string without NUL bytes.",
            )

        candidate = Path(raw_path)
        unresolved = (
            candidate if candidate.is_absolute() else (self.workspace_root / candidate)
        )
        resolved = unresolved.resolve(strict=False)

        if not resolved.is_relative_to(self._workspace_resolved):
            raise PolicyViolationError(
                action=action,
                target=raw_path,
                rule="workspace_confinement",
                reason=(
                    f"Path {raw_path!r} resolves to {resolved}, outside workspace root "
                    f"{self._workspace_resolved}."
                ),
            )

        if resolved == self._workspace_resolved:
            raise PolicyViolationError(
                action=action,
                target=raw_path,
                rule="workspace_confinement",
                reason="Cannot target the workspace root directory directly.",
            )

        rel_posix = resolved.relative_to(self._workspace_resolved).as_posix()

        # Also inspect the lexical path inside the workspace so internal symlinks
        # cannot masquerade denied paths or vice versa.
        raw_rel_posix: str | None = None
        unresolved_abs = Path(os.path.abspath(unresolved))
        if unresolved_abs.is_relative_to(self._workspace_abs):
            if unresolved_abs != self._workspace_abs:
                raw_rel_posix = unresolved_abs.relative_to(
                    self._workspace_abs
                ).as_posix()

        return resolved, rel_posix, raw_rel_posix

    def _check_path_globs(
        self,
        *,
        raw_path: str,
        action: str,
        allow_compiled: Sequence[tuple[str, bool, re.Pattern[str]]],
        allow_rule_name: str,
    ) -> tuple[Path, str]:
        resolved, rel_posix, raw_rel_posix = self._resolve_confined_path(
            raw_path, action
        )

        # Deny rules always take precedence over allow rules.
        for candidate_rel in (rel_posix, raw_rel_posix):
            if candidate_rel is None:
                continue
            matched_deny = _matches_compiled_globs(
                candidate_rel, self._deny_globs_compiled, match_ancestors=True
            )
            if matched_deny is not None:
                raise PolicyViolationError(
                    action=action,
                    target=raw_path,
                    rule=f"deny_globs:{matched_deny}",
                    reason=(
                        f"Path {candidate_rel!r} matches denied pattern "
                        f"{matched_deny!r}."
                    ),
                )

        if (
            _matches_compiled_globs(
                rel_posix, allow_compiled, match_ancestors=False
            )
            is None
        ):
            raise PolicyViolationError(
                action=action,
                target=raw_path,
                rule=allow_rule_name,
                reason=(
                    f"Path {rel_posix!r} is not permitted by {allow_rule_name}."
                ),
            )

        return resolved, rel_posix

    def check_read(self, path: str) -> tuple[Path, str]:
        """Verify *path* is confined and permitted for reading; return `(resolved, rel_posix)`."""
        return self._check_path_globs(
            raw_path=path,
            action="read",
            allow_compiled=self._allow_read_compiled,
            allow_rule_name="allow_read",
        )

    def check_write(self, path: str) -> tuple[Path, str]:
        """Verify *path* is confined and permitted for writing/patching/deleting."""
        return self._check_path_globs(
            raw_path=path,
            action="write",
            allow_compiled=self._allow_write_compiled,
            allow_rule_name="allow_write",
        )

    def _matching_exec_rules(self, segment: str) -> list[PolicyRule]:
        """Return all `exec_rules` matching a single parsed shell segment."""
        candidates = [segment]
        token, remainder = _extract_leading_token(segment)
        if token:
            try:
                if Path(token).resolve(strict=False) == self._sys_exe_resolved:
                    candidates.append(
                        f"python {remainder}".strip() if remainder else "python"
                    )
            except OSError:
                pass

        matched: list[PolicyRule] = []
        for rule in self.exec_rules:
            clean_prefix = rule.pattern.strip()
            if not clean_prefix:
                continue
            if clean_prefix == "*":
                matched.append(rule)
                continue
            if " " not in clean_prefix:
                pattern = re.compile(
                    rf"^{re.escape(clean_prefix)}(?:\.exe)?(?:\s|$)"
                )
            else:
                pattern = re.compile(rf"^{re.escape(clean_prefix)}(?:\s|$)")
            if any(pattern.match(cand) for cand in candidates):
                matched.append(rule)
        return matched

    def _segment_matches_allow_exec(self, segment: str) -> bool:
        return bool(self._matching_exec_rules(segment))

    def get_max_output_chars(
        self,
        *,
        tool_name: str | None = None,
        command: str | None = None,
        path: str | None = None,
    ) -> int | None:
        """Resolve the most specific policy `max_output_chars` override, or None."""
        if command is not None and command.strip():
            segments = _split_shell_segments(command.strip())
            seg_limits: list[int] = []
            for seg in segments:
                matching = [
                    r for r in self._matching_exec_rules(seg) if r.max_output_chars is not None
                ]
                if matching:
                    best = max(
                        matching,
                        key=lambda r: (r.pattern.strip() != "*", len(r.pattern.strip())),
                    )
                    assert best.max_output_chars is not None
                    seg_limits.append(best.max_output_chars)
            if seg_limits:
                return min(seg_limits)

        if path is not None and path.strip():
            try:
                _, rel_posix, _ = self._resolve_confined_path(path, "read")
            except PolicyViolationError:
                rel_posix = path.replace("\\", "/").lstrip("/")
            is_write_tool = tool_name in (
                "fs_write",
                "fs_patch",
                "fs_delete",
                "waymark_write",
                "waymark_patch",
                "waymark_delete",
                "waymark_batch_edit",
                "batch_edit",
            )
            rule_list = self.write_rules if is_write_tool else self.read_rules
            compiled = _compile_policy_globs([r.pattern for r in rule_list])
            matched_rules: list[PolicyRule] = []
            for rule, (_, has_slash, regex) in zip(rule_list, compiled):
                if rule.max_output_chars is None:
                    continue
                if _matches_compiled_globs(
                    rel_posix, [(rule.pattern.strip().replace("\\", "/").lstrip("/"), has_slash, regex)], match_ancestors=False
                ) is not None:
                    matched_rules.append(rule)
            if matched_rules:
                best_path_rule = max(
                    matched_rules,
                    key=lambda r: (
                        r.pattern.strip() not in ("*", "**", "**/*"),
                        len(r.pattern.strip()),
                    ),
                )
                return best_path_rule.max_output_chars

        if tool_name is not None:
            candidates = _TOOL_NAME_ALIASES.get(tool_name, (tool_name,))
            for candidate in candidates:
                if candidate in self.tool_rules and self.tool_rules[candidate] is not None:
                    return self.tool_rules[candidate]

        return self.max_output_chars

    def check_exec(self, command: str) -> str:
        """Verify *command* passes `deny_exec_patterns` and `allow_exec` prefixes."""
        if not isinstance(command, str) or not command.strip() or "\x00" in command:
            raise PolicyViolationError(
                action="exec",
                target=repr(command),
                rule="invalid_command",
                reason="Command must be a non-empty string without NUL bytes.",
            )

        stripped = command.strip()
        for raw_pattern, regex in self._deny_exec_compiled:
            if regex.search(stripped):
                raise PolicyViolationError(
                    action="exec",
                    target=command,
                    rule=f"deny_exec_patterns:{raw_pattern}",
                    reason=(
                        f"Command matches denied pattern {raw_pattern!r}."
                    ),
                )

        segments = _split_shell_segments(stripped)
        if not segments:
            raise PolicyViolationError(
                action="exec",
                target=command,
                rule="invalid_command",
                reason="Command contains no executable statements.",
            )

        for segment in segments:
            if not self._segment_matches_allow_exec(segment):
                raise PolicyViolationError(
                    action="exec",
                    target=command,
                    rule="allow_exec",
                    reason=(
                        f"Command segment {segment!r} does not match any allowed "
                        f"prefix in allow_exec."
                    ),
                )

        return stripped
