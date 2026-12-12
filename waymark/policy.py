"""Capability manifest (`.waymark/policy.json`) and pre-execution security firewall."""

from __future__ import annotations

import copy
import json
import os
import re
import sys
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

        raw = copy.deepcopy(DEFAULT_POLICY)
        if policy_data is not None:
            for key in (
                "allow_read",
                "allow_write",
                "deny_globs",
                "allow_exec",
                "deny_exec_patterns",
            ):
                if key in policy_data:
                    raw[key] = [str(item) for item in policy_data[key]]

        self.allow_read = list(raw["allow_read"])
        self.allow_write = list(raw["allow_write"])
        self.deny_globs = list(raw["deny_globs"])
        self.allow_exec = list(raw["allow_exec"])
        self.deny_exec_patterns = list(raw["deny_exec_patterns"])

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

    def to_dict(self) -> dict[str, list[str]]:
        """Return the active policy configuration as a plain dictionary."""
        return {
            "allow_read": list(self.allow_read),
            "allow_write": list(self.allow_write),
            "deny_globs": list(self.deny_globs),
            "allow_exec": list(self.allow_exec),
            "deny_exec_patterns": list(self.deny_exec_patterns),
        }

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

    def _segment_matches_allow_exec(self, segment: str) -> bool:
        if "*" in self.allow_exec:
            return True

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

        for cand in candidates:
            for prefix in self.allow_exec:
                clean_prefix = prefix.strip()
                if not clean_prefix:
                    continue
                if " " not in clean_prefix:
                    pattern = re.compile(
                        rf"^{re.escape(clean_prefix)}(?:\.exe)?(?:\s|$)"
                    )
                else:
                    pattern = re.compile(rf"^{re.escape(clean_prefix)}(?:\s|$)")
                if pattern.match(cand):
                    return True
        return False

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
