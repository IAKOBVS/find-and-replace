#!/usr/bin/env python3
"""Throughput microbenchmark for the full binary. Results printed as JSON."""

import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROG = ROOT / "find-and-replace"
BASE = ROOT / "bench" / ".throughput"
TS = BASE / "small_template"
WS = BASE / "small_work"
TL = BASE / "large_template"
WL = BASE / "large_work"
ITER = int(os.environ.get("FAR_BENCH_ITER", "7"))
WARM = 2


def make_small(path: Path, count: int) -> None:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    for i in range(count):
        with (path / f"f{i:05d}").open("w", encoding="utf-8") as handle:
            handle.write("foo hit foo bar\n")


def make_large(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    chunk = b"foo hit foo bar " * 8192
    for i in range(8):
        with (path / f"f{i:03d}").open("wb") as handle:
            handle.write(chunk)


def restore(src: Path, dst: Path) -> None:
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)


def build(name: str, workers: int | str) -> tuple[list[str], tuple[Path, Path] | None]:
    extra = [] if workers == "default" else ["-j", str(workers)]
    prog = str(PROG)
    if name == "small_inplace":
        return [prog, "foo", "bar", "-i", "-q", "-r", str(WS)] + extra, (TS, WS)
    if name == "small_stdout":
        return [prog, "foo", "bar", "-r", str(TS)] + extra, None
    if name == "grep_fixed":
        return [prog, "hit", "x", "--grep", "-r", str(TS)] + extra, None
    if name == "grep_regex":
        return [prog, "fo+", "x", "-R", "-E", "--grep", "-r", str(TS)] + extra, None
    if name == "explicit_batch":
        batch = [f"{WS}/f{i:05d}" for i in range(2000)]
        return [prog, "foo", "bar", "-i", "-q"] + extra + batch, (TS, WS)
    if name == "large_inplace":
        return [prog, "foo", "bar", "-i", "-q", "-r", str(WL)] + extra, (TL, WL)
    raise ValueError(name)


def main() -> int:
    os.environ.pop("FAR_THREADS", None)
    make_small(TS, 5000)
    make_large(TL)
    shutil.rmtree(WS, ignore_errors=True)
    shutil.rmtree(WL, ignore_errors=True)

    workloads = [
        "small_inplace",
        "small_stdout",
        "grep_fixed",
        "grep_regex",
        "explicit_batch",
        "large_inplace",
    ]
    workers_env = os.environ.get("FAR_BENCH_WORKERS")
    if workers_env:
        workers = [int(value) for value in workers_env.split(",") if value]
    else:
        workers = [1, os.cpu_count() or 1]

    results: dict[str, dict[str, dict[str, float]]] = {}
    output: dict[str, object] = {
        "iterations": ITER,
        "nproc": os.cpu_count() or 1,
        "workers": workers,
        "results": results,
    }

    for workload in workloads:
        results[workload] = {}
        for workers_count in workers:
            args, prep = build(workload, workers_count)
            for _ in range(WARM):
                if prep:
                    restore(*prep)
                subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            times: list[float] = []
            for _ in range(ITER):
                if prep:
                    restore(*prep)
                start = time.perf_counter_ns()
                process = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                times.append((time.perf_counter_ns() - start) / 1e6)
                if process.returncode:
                    print(f"{workload} j={workers_count} failed rc={process.returncode}", file=sys.stderr)
                    return 1
            results[workload][str(workers_count)] = {
                "median_ms": statistics.median(times),
                "min_ms": min(times),
                "max_ms": max(times),
            }

    shutil.rmtree(BASE, ignore_errors=True)
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
