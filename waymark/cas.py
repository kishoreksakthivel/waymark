"""Content-Addressable Storage (CAS) for Waymark objects."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import zlib
from pathlib import Path
from typing import Any

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_FANOUT_DIR_RE = re.compile(r"^[0-9a-f]{2}$")
_FANOUT_FILE_RE = re.compile(r"^[0-9a-f]{62}$")


class WaymarkStorageError(Exception):
    """Base error raised by the Waymark storage layer."""


class CorruptObjectError(WaymarkStorageError):
    """Raised when a CAS object fails decompression or SHA-256 verification."""


class ObjectNotFoundError(WaymarkStorageError, FileNotFoundError):
    """Raised when a requested CAS object does not exist on disk."""


def validate_sha256(sha256: str) -> str:
    """Validate and normalize a 64-character SHA-256 hex digest."""
    if not isinstance(sha256, str) or not _SHA256_HEX_RE.match(sha256):
        raise ValueError(f"Invalid SHA-256 digest: {sha256!r}")
    return sha256.lower()


def _make_writable(path: Path) -> None:
    """Clear read-only bits on Windows/POSIX so overwrite or delete can proceed."""
    try:
        current_mode = path.stat().st_mode
        os.chmod(path, current_mode | stat.S_IWUSR | stat.S_IRUSR)
    except OSError:
        try:
            os.chmod(path, 0o666)
        except OSError:
            pass


def safe_unlink(path: Path) -> bool:
    """Delete a file if it exists, handling Windows read-only bits gracefully."""
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except PermissionError:
        _make_writable(path)
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False


def atomic_write_bytes(dest: Path, data: bytes) -> None:
    """Atomically write bytes to *dest* using a same-directory temp file and os.replace."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=".tmp_",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()

        try:
            os.replace(tmp_path, dest)
        except PermissionError:
            if dest.exists():
                _make_writable(dest)
                os.replace(tmp_path, dest)
            else:
                raise
    except BaseException:
        if tmp_path is not None:
            safe_unlink(tmp_path)
        raise


class ContentAddressableStore:
    """Zlib-compressed, SHA-256 content-addressable blob store."""

    ZLIB_LEVEL = 3

    def __init__(self, objects_dir: Path | str) -> None:
        """Initialize the store rooted at *objects_dir* (e.g. `.waymark/objects`)."""
        self.objects_dir = Path(objects_dir)

    @classmethod
    def from_waymark_dir(cls, waymark_dir: Path | str) -> ContentAddressableStore:
        """Construct a store under `<waymark_dir>/objects`."""
        return cls(Path(waymark_dir) / "objects")

    def object_path(self, sha256: str) -> Path:
        """Return the fanout storage path `<objects_dir>/<sha[:2]>/<sha[2:]>`."""
        digest = validate_sha256(sha256)
        return self.objects_dir / digest[:2] / digest[2:]

    def put_bytes(self, data: bytes) -> str:
        """Store *data* compressed with zlib and return its SHA-256 hex digest."""
        digest = hashlib.sha256(data).hexdigest()
        obj_path = self.object_path(digest)
        if obj_path.is_file():
            return digest

        compressed = zlib.compress(data, level=self.ZLIB_LEVEL)
        atomic_write_bytes(obj_path, compressed)
        return digest

    def get_bytes(self, sha256: str) -> bytes:
        """Read, decompress, and SHA-256 verify the blob for *sha256*."""
        digest = validate_sha256(sha256)
        obj_path = self.object_path(digest)
        if not obj_path.is_file():
            raise ObjectNotFoundError(f"CAS object not found: {digest}")

        compressed = obj_path.read_bytes()
        try:
            data = zlib.decompress(compressed)
        except zlib.error as exc:
            raise CorruptObjectError(
                f"Failed to decompress CAS object {digest}: {exc}"
            ) from exc

        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise CorruptObjectError(
                f"CAS object integrity mismatch for {digest}: got {actual}"
            )
        return data

    def put_text(self, text: str, encoding: str = "utf-8") -> str:
        """Encode *text* and store it in the CAS, returning its SHA-256 hex digest."""
        return self.put_bytes(text.encode(encoding, errors="replace"))

    def get_text(self, sha256: str, encoding: str = "utf-8") -> str:
        """Read, decompress, verify, and decode a UTF-8 text blob from CAS."""
        return self.get_bytes(sha256).decode(encoding, errors="replace")

    def read_lines(
        self,
        sha256: str,
        start_line: int = 1,
        end_line: int = 100,
        *,
        encoding: str = "utf-8",
    ) -> dict[str, Any]:
        """Read a 1-based inclusive line range from a CAS text blob (clamped to bounds)."""
        if end_line < start_line:
            raise ValueError("end_line must be >= start_line")

        text = self.get_text(sha256, encoding=encoding)
        lines = text.splitlines()
        total_lines = len(lines)
        if total_lines == 0 or start_line > total_lines:
            return {
                "blob_hash": validate_sha256(sha256),
                "content": "",
                "total_lines": total_lines,
                "start_line": 0,
                "end_line": 0,
                "lines": [],
            }

        clamped_start = max(1, start_line)
        clamped_end = min(end_line, total_lines)
        if clamped_end < clamped_start:
            return {
                "blob_hash": validate_sha256(sha256),
                "content": "",
                "total_lines": total_lines,
                "start_line": 0,
                "end_line": 0,
                "lines": [],
            }

        selected = lines[clamped_start - 1 : clamped_end]
        return {
            "blob_hash": validate_sha256(sha256),
            "content": "\n".join(selected),
            "total_lines": total_lines,
            "start_line": clamped_start,
            "end_line": clamped_end,
            "lines": selected,
        }

    def exists(self, sha256: str) -> bool:
        """Return True if a blob for *sha256* exists on disk."""
        digest = validate_sha256(sha256)
        return self.object_path(digest).is_file()

    def delete(self, sha256: str) -> None:
        """Delete the blob for *sha256* if present and prune empty fanout directories."""
        digest = validate_sha256(sha256)
        obj_path = self.object_path(digest)
        if safe_unlink(obj_path):
            try:
                obj_path.parent.rmdir()
            except OSError:
                pass

    def object_disk_size(self, sha256: str) -> int:
        """Return the compressed size on disk in bytes for *sha256*, or 0 if missing."""
        digest = validate_sha256(sha256)
        obj_path = self.object_path(digest)
        try:
            return obj_path.stat().st_size
        except FileNotFoundError:
            return 0

    def list_objects(self) -> list[str]:
        """Return a sorted list of all SHA-256 object digests currently stored on disk."""
        if not self.objects_dir.is_dir():
            return []

        digests: list[str] = []
        with os.scandir(self.objects_dir) as top_entries:
            for prefix_entry in top_entries:
                if not prefix_entry.is_dir(follow_symlinks=False):
                    continue
                if not _FANOUT_DIR_RE.match(prefix_entry.name):
                    continue
                with os.scandir(prefix_entry.path) as obj_entries:
                    for obj_entry in obj_entries:
                        if not obj_entry.is_file(follow_symlinks=False):
                            continue
                        if _FANOUT_FILE_RE.match(obj_entry.name):
                            digests.append(f"{prefix_entry.name}{obj_entry.name}")
        digests.sort()
        return digests
