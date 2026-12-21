#!/usr/bin/env python3
"""Aggregate gcov JSON reports from several object trees into one summary.

The coverage script produces gcov data in more than one place: the main
coverage build holds one object per production source, while the coverage
unit cases each recompile a production source into their own object. gcov
cannot merge those data files, so this helper runs gcov per .gcno, parses the
JSON output, and unions line/branch hits per source file.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--object-dir", type=Path, action="append", default=[])
    parser.add_argument("--source", action="append", default=[])
    parser.add_argument("--missing", action="store_true", help="list uncovered line numbers")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args()


def gcno_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(directory.rglob("*.gcno"))


def gcov_json(gcno: Path) -> dict | None:
    with tempfile.TemporaryDirectory(prefix="far-gcov-") as tmp:
        proc = subprocess.run(
            ("gcov", "-b", "-j", str(gcno.resolve())),
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode != 0:
            return None
        reports = sorted(Path(tmp).glob("*.json.gz"))
        if not reports:
            return None
        with gzip.open(reports[0], "rt", encoding="utf-8") as stream:
            return json.load(stream)


class SourceData:
    def __init__(self) -> None:
        self.lines: dict[int, int] = {}
        self.branches: dict[tuple[int, int, int, bool, bool], int] = {}

    def add(self, report: dict) -> None:
        for line in report.get("lines", []):
            number = line["line_number"]
            count = line.get("count", 0)
            self.lines[number] = max(self.lines.get(number, 0), count)
            for branch in line.get("branches", []):
                key = (
                    number,
                    branch["source_block_id"],
                    branch["destination_block_id"],
                    branch["fallthrough"],
                    branch["throw"],
                )
                self.branches[key] = max(self.branches.get(key, 0), branch.get("count", 0))

    def line_stats(self) -> tuple[int, int]:
        executed = sum(1 for count in self.lines.values() if count > 0)
        return executed, len(self.lines)

    def branch_stats(self) -> tuple[int, int, int]:
        executed = 0
        taken = 0
        for (line, source_block, _dst, _ft, _th), count in self.branches.items():
            if count > 0:
                taken += 1
                executed += 1
            elif any(
                other > 0
                for (ol, os_, _od, _of, _ot), other in self.branches.items()
                if ol == line and os_ == source_block
            ):
                executed += 1
        return executed, taken, len(self.branches)


def source_key(root: Path, cwd: str, name: str) -> Path:
    path = Path(name)
    if not path.is_absolute():
        path = Path(cwd) / path
    return Path(os.path.normpath(path))


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    wanted = {root / source for source in args.source}
    data: dict[Path, SourceData] = {source: SourceData() for source in wanted}

    for directory in args.object_dir:
        for gcno in gcno_files(directory):
            report = gcov_json(gcno)
            if report is None:
                continue
            cwd = report.get("current_working_directory", str(root))
            for entry in report.get("files", []):
                key = source_key(root, cwd, entry["file"])
                if key in data:
                    data[key].add(entry)

    line_exec = line_total = 0
    br_exec = br_taken = br_total = 0
    for source in sorted(data):
        lines_done, lines_all = data[source].line_stats()
        branches_done, branches_taken, branches_all = data[source].branch_stats()
        line_exec += lines_done
        line_total += lines_all
        br_exec += branches_done
        br_taken += branches_taken
        br_total += branches_all
        print(
            f"  {source.relative_to(root).as_posix():16} lines {lines_done}/{lines_all}"
            f"   branches {branches_done}/{branches_all}"
            f"   taken {branches_taken}/{branches_all}"
        )
        if args.missing:
            missing = sorted(number for number, count in data[source].lines.items() if count == 0)
            if missing:
                print(f"    uncovered lines: {' '.join(str(number) for number in missing)}")

    def pct(done: int, total: int) -> str:
        return f"{100 * done / total:.1f}" if total else "0.0"

    print(f"  Line coverage       : {pct(line_exec, line_total)}% ({line_exec}/{line_total} executed)")
    print(f"  Branch coverage     : {pct(br_exec, br_total)}% ({br_exec}/{br_total} branches executed)")
    print(f"  Both-paths coverage : {pct(br_taken, br_total)}% ({br_taken}/{br_total} branches taken)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
