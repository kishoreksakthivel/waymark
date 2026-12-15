"""Benchmark snapshot latency, stat_cache speed, checkout restore, and 0ms replay speedup."""

from __future__ import annotations

import argparse
import platform
import sys
import tempfile
import time
from pathlib import Path

# Allow running directly as `python benchmarks/bench_snapshot.py` from repo root.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from waymark.engine import WaymarkEngine  # noqa: E402


def _populate_synthetic_workspace(root: Path, file_count: int = 500) -> list[Path]:
    """Generate *file_count* realistic text/code files across nested packages."""
    created: list[Path] = []
    packages = 10
    per_pkg = file_count // packages
    remainder = file_count % packages

    idx = 0
    for pkg_idx in range(packages):
        pkg_dir = root / "src" / f"pkg_{pkg_idx:02d}"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        count = per_pkg + (1 if pkg_idx < remainder else 0)
        for mod_idx in range(count):
            file_path = pkg_dir / f"module_{mod_idx:03d}.py"
            body = (
                f'"""Synthetic module {idx} in pkg_{pkg_idx:02d}."""\n\n'
                + "\n".join(
                    f"CONST_{k} = 'waymark-benchmark-payload-{idx}-{k}'"
                    for k in range(25)
                )
                + "\n"
            )
            file_path.write_text(body, encoding="utf-8")
            created.append(file_path)
            idx += 1
    return created


def run_benchmark(file_count: int = 500) -> dict[str, float | int]:
    """Execute the full benchmark suite in an isolated temporary workspace."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        workspace = Path(tmp_dir)
        files = _populate_synthetic_workspace(workspace, file_count=file_count)

        with WaymarkEngine(workspace) as engine:
            # 1. Cold snapshot (empty CAS + empty stat_cache)
            t0 = time.perf_counter()
            cold_init = engine.init()
            cold_ms = (time.perf_counter() - t0) * 1000.0
            n_base = cold_init["node_id"]

            # 2. Warm snapshot (stat_cache 100% hit, averaged over 5 runs)
            warm_runs = 5
            warm_times: list[float] = []
            warm_stats = None
            for _ in range(warm_runs):
                tw0 = time.perf_counter()
                warm_stats = engine.merkle.snapshot_with_stats()
                warm_times.append((time.perf_counter() - tw0) * 1000.0)
            warm_ms = sum(warm_times) / len(warm_times)
            assert warm_stats is not None
            assert warm_stats.cache_hits == warm_stats.total_files

            # 3. Checkout restore (mutate 20, add 5, delete 5, then restore to n_base)
            for p in files[:20]:
                p.write_text("# modified for checkout benchmark\n", encoding="utf-8")
            for p in files[20:25]:
                p.unlink()
            for extra_i in range(5):
                (workspace / f"extra_{extra_i}.txt").write_text(
                    "temporary file\n", encoding="utf-8"
                )
            engine.checkpoint(label="mutated-state")

            tc0 = time.perf_counter()
            checkout_res = engine.dag.checkout(n_base, branch_name="restored")
            checkout_ms = (time.perf_counter() - tc0) * 1000.0

            # 4. 0ms Deterministic Replay Speedup
            script = (
                "import ast, pathlib; "
                "files = list(pathlib.Path('src').rglob('*.py')); "
                "nodes = sum(len(ast.parse(p.read_text(encoding='utf-8')).body) for p in files); "
                "pathlib.Path('report.txt').write_text(f'files={len(files)} nodes={nodes}\\n', encoding='utf-8'); "
                "print(f'checked {len(files)} modules ({nodes} AST nodes)')"
            )
            cmd = f'"{sys.executable}" -c "{script}"'

            te0 = time.perf_counter()
            exec_res = engine.shell_exec(cmd, deterministic=True)
            exec_wall_ms = (time.perf_counter() - te0) * 1000.0
            assert exec_res["ok"] and not exec_res["replayed"]

            engine.dag.checkout(n_base, branch_name="replay-bench")
            tr0 = time.perf_counter()
            replay_res = engine.shell_exec(cmd, deterministic=True)
            replay_wall_ms = (time.perf_counter() - tr0) * 1000.0
            assert replay_res["replayed"]
            assert replay_res["duration_ms"] == 0

            warm_speedup = cold_ms / warm_ms if warm_ms > 0 else 0.0
            replay_speedup = exec_wall_ms / replay_wall_ms if replay_wall_ms > 0 else 0.0

            print(
                f"Waymark v1.3 Benchmark — {file_count} files "
                f"({platform.system()} {platform.release()}, Python {platform.python_version()})\n"
            )
            print("| Benchmark | Workload | Elapsed (ms) | Details / Speedup |")
            print("| --- | --- | ---: | --- |")
            print(
                f"| Cold Snapshot (`init`) | {file_count} files hashed + zlib CAS | "
                f"{cold_ms:.2f} | 0 cache hits, {file_count} blobs written |"
            )
            print(
                f"| Warm Snapshot (`stat_cache`) | {file_count} files (avg of {warm_runs}) | "
                f"{warm_ms:.2f} | {warm_stats.cache_hits} hits ({warm_speedup:.1f}x faster) |"
            )
            print(
                f"| Checkout Restore | 20 modified, 5 added, 5 deleted | "
                f"{checkout_ms:.2f} | written={len(checkout_res['restore']['written'])}, "
                f"deleted={len(checkout_res['restore']['deleted'])}, "
                f"unchanged={checkout_res['restore']['unchanged']} |"
            )
            print(
                f"| Fresh `shell_exec` | Subprocess scan + delta capture | "
                f"{exec_wall_ms:.2f} | reported={exec_res['duration_ms']}ms, replayed=False |"
            )
            print(
                f"| Cached Replay Hit | Same `pre_tree_hash` + args | "
                f"{replay_wall_ms:.2f} | reported={replay_res['duration_ms']}ms "
                f"({replay_speedup:.1f}x faster wall-clock) |"
            )

            return {
                "file_count": file_count,
                "cold_ms": cold_ms,
                "warm_ms": warm_ms,
                "checkout_ms": checkout_ms,
                "exec_wall_ms": exec_wall_ms,
                "replay_wall_ms": replay_wall_ms,
                "warm_speedup": warm_speedup,
                "replay_speedup": replay_speedup,
            }


def run_53k_benchmark() -> dict[str, float | int]:
    """Benchmark warm `checkpoint` and `exec` latency on a 53,400-file workspace."""
    total_files = 53_400
    tracked_count = 3_400
    ignored_count = total_files - tracked_count

    with tempfile.TemporaryDirectory() as tmp_dir:
        workspace = Path(tmp_dir)
        tracked_files = _populate_synthetic_workspace(workspace, file_count=tracked_count)

        # Populate 50,000 generated/build/cache files under built-in & nested-.gitignore dirs
        (workspace / "bench").mkdir(parents=True, exist_ok=True)
        (workspace / "bench" / ".gitignore").write_text("secret_out/\n", encoding="utf-8")
        ignored_roots = [
            workspace / "build" / "generated",
            workspace / ".gradle" / "caches",
            workspace / "bench" / "secret_out",
        ]
        per_root = ignored_count // len(ignored_roots)
        rem = ignored_count % len(ignored_roots)
        for r_idx, i_root in enumerate(ignored_roots):
            n_here = per_root + (1 if r_idx < rem else 0)
            subdirs = 25
            for k in range(n_here):
                sub = i_root / f"d_{k % subdirs:02d}"
                sub.mkdir(parents=True, exist_ok=True)
                (sub / f"art_{k:05d}.bin").write_bytes(b"x")

        with WaymarkEngine(workspace) as engine:
            t_cold = time.perf_counter()
            init_res = engine.init()
            cold_ms = (time.perf_counter() - t_cold) * 1000.0

            # Warm 0-change checkpoint (avg of 3)
            clean_times: list[float] = []
            for _ in range(3):
                t0 = time.perf_counter()
                engine.checkpoint(label="warm-clean")
                clean_times.append((time.perf_counter() - t0) * 1000.0)
            warm_clean_ms = sum(clean_times) / len(clean_times)

            # Warm <10-file-delta checkpoint (mutate 5 files)
            for idx in range(5):
                tracked_files[idx].write_text(f"# mutated {idx}\n", encoding="utf-8")
            t_delta = time.perf_counter()
            ckpt_delta = engine.checkpoint(label="warm-5-edits")
            warm_delta_ms = (time.perf_counter() - t_delta) * 1000.0

            # Warm shell_exec modifying 3 files
            exec_script = (
                "import pathlib; "
                "for i in range(5, 8): "
                "pathlib.Path(f'src/pkg_00/module_{i:03d}.py').write_text(f'# exec {i}\\n', encoding='utf-8')"
            )
            t_exec = time.perf_counter()
            exec_res = engine.shell_exec(f'"{sys.executable}" -c "{exec_script}"')
            warm_exec_ms = (time.perf_counter() - t_exec) * 1000.0

            print(
                f"Waymark v1.3 53,400-File Benchmark "
                f"(tracked={init_res['total_files']}, ignored={ignored_count}, "
                f"{platform.system()} {platform.release()}, Python {platform.python_version()})\n"
            )
            print(f"  cold init:            {cold_ms:.2f} ms")
            print(f"  warm clean ckpt:      {warm_clean_ms:.2f} ms")
            print(f"  warm 5-edit ckpt:     {warm_delta_ms:.2f} ms (node #{ckpt_delta['node_id']})")
            print(f"  warm 3-edit exec:     {warm_exec_ms:.2f} ms (reported={exec_res['duration_ms']} ms)")

            return {
                "total_files": total_files,
                "tracked_files": init_res["total_files"],
                "ignored_files": ignored_count,
                "cold_ms": cold_ms,
                "warm_clean_ms": warm_clean_ms,
                "warm_delta_ms": warm_delta_ms,
                "warm_exec_ms": warm_exec_ms,
            }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Waymark snapshot benchmarks.")
    parser.add_argument(
        "--53k",
        dest="scale_53k",
        action="store_true",
        help="Run the 53,400-file warm checkpoint & exec benchmark.",
    )
    ns = parser.parse_args()
    if ns.scale_53k:
        run_53k_benchmark()
    else:
        run_benchmark()
