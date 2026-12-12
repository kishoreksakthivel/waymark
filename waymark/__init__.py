"""Content-addressed, deterministic execution & time-travel sandbox for AI agents."""

from __future__ import annotations

from waymark.cas import (
    ContentAddressableStore,
    CorruptObjectError,
    ObjectNotFoundError,
    WaymarkStorageError,
)
from waymark.config import WaymarkConfig
from waymark.dag import ExecutionDAG, NodeNotFoundError
from waymark.engine import WaymarkEngine, canonicalize_args
from waymark.merkle import (
    IgnoreMatcher,
    SnapshotStats,
    TreeNotFoundError,
    WorkspaceMerkle,
)
from waymark.policy import CapabilityPolicy, PolicyRule, PolicyViolationError
from waymark.slicer import SpoolResult, read_cas_slice, spool_output

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "CapabilityPolicy",
    "ContentAddressableStore",
    "CorruptObjectError",
    "ExecutionDAG",
    "IgnoreMatcher",
    "NodeNotFoundError",
    "ObjectNotFoundError",
    "PolicyRule",
    "PolicyViolationError",
    "SnapshotStats",
    "SpoolResult",
    "TreeNotFoundError",
    "WaymarkConfig",
    "WaymarkEngine",
    "WaymarkStorageError",
    "WorkspaceMerkle",
    "canonicalize_args",
    "read_cas_slice",
    "spool_output",
]
