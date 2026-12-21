#!/usr/bin/env python3
"""Python and Ninja build driver for find-and-replace."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence, TypedDict, cast

ROOT = Path(__file__).resolve().parent
NINJA_FILE = ROOT / "build.ninja"
COVERAGE_DIR = ROOT / ".coverage"
DEFAULT_FUZZ: int = int(os.environ.get("FZ", "250"))

SOURCE_NAMES = (
    "main",
    "io",
    "traverse",
    "process",
    "terminal",
    "vim",
    "procfs",
    "grep_worker",
    "pipeline",
    "ui",
)
SRCS = tuple(ROOT / "src" / f"{name}.c" for name in SOURCE_NAMES)
INCLUDES = (ROOT / "include",)

TEST_ROOT = ROOT / "test"
TEST_INCLUDE = TEST_ROOT / "include"
TEST_SUPPORT = TEST_ROOT / "support"
TEST_BUILD = TEST_ROOT / "build"
UNIT_BIN_DIR = TEST_BUILD / "unit"
INTEGRATION_BIN_DIR = TEST_BUILD / "integration"
GENERATED_DIR = TEST_BUILD / "generated"

PIPELINE_SUITES = (
    "spsc_unit",
    "spmc_unit",
    "pipeline_unit",
    "tsan_stress",
)
INTEGRATION_GROUPS = (
    "main",
    "traverse",
    "process",
    "ui",
    "io",
    "pipeline",
    "terminal",
    "unit",
)

BENCHES = (
    "bench_grep_counter",
    "bench_match_pushback",
    "bench_fwrite",
    "bench_grep_collect",
    "bench_confirm_scan",
    "bench_process_buffer",
    "bench_terminal",
    "bench_unescape",
    "bench_poll",
    "bench_grep_render_offset",
)

CC = os.environ.get("CC", "cc")
CCACHE = shutil.which("ccache")
CC_COMPILE = f"{shlex.quote(CCACHE)} {shlex.quote(CC)}" if CCACHE else shlex.quote(CC)
JSTRING_INC = "/usr/local/include"
JSTRING_LIB = "/usr/local/lib"
OPT = os.environ.get("OPT", "-O2 -march=native")
WARN = " ".join(
    (
        "-Wpedantic",
        "-pedantic",
        "-Wall",
        "-Wextra",
        "-Wuninitialized",
        "-Wshadow",
        "-Warray-bounds",
        "-Wnull-dereference",
        "-Wformat",
        "-Wunused",
        "-Wwrite-strings",
    )
)
EXTRA_CFLAGS = os.environ.get("EXTRA_CFLAGS", "")
DEFAULT_LDFLAGS = os.environ.get("LDFLAGS", f"-L{JSTRING_LIB} -pthread")
ASAN_LDFLAGS = f"-L{JSTRING_LIB} -pthread -fsanitize=address,undefined"
TSAN_LDFLAGS = f"-L{JSTRING_LIB} -pthread -fsanitize=thread,undefined"
ASAN_OPT = "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DENABLE_ASSERTS"
TSAN_EXTRA = "-O1 -g -fsanitize=thread,undefined -DFAR_USE_PTHREAD=1 -fno-omit-frame-pointer -DENABLE_ASSERTS"
ANALYZE_CHECKS = "-*,clang-analyzer-*"
HELPER_CFLAGS = f"{WARN} -O2"
COMMON_TEST_CFLAGS = " ".join(
    (
        "-Iinclude",
        f"-I{JSTRING_INC}",
        "-Itest/include",
        "-O0",
        "-g",
        "-pthread",
        "-Wno-unused-function",
        "-Wno-unused-variable",
        "-Wno-unused-but-set-variable",
        "-DENABLE_ASSERTS",
    )
)
UNIT_CFLAGS = f"-Itest/unit {COMMON_TEST_CFLAGS}"
INTEGRATION_CFLAGS = COMMON_TEST_CFLAGS
UNIT_LDFLAGS = f"-L{JSTRING_LIB}"
BENCH_CFLAGS = "-march=native -O2 -Wall -Wextra -Wpedantic"
BENCH_LDFLAGS = "-lm"


class BuildError(RuntimeError):
    """Raised when an external build or test command fails."""


@dataclass(frozen=True)
class BuildArgs:
    """Typed command arguments extracted from argparse."""

    jobs: int = 0
    build_dir: str | None = None
    coverage: bool = False
    fuzz: int = DEFAULT_FUZZ
    kind: str = ""
    throughput: bool = False
    output: str | None = None


class CompileCommandEntry(TypedDict):
    """One compile_commands.json entry."""

    directory: str
    file: str
    output: str
    command: str


Handler = Callable[[BuildArgs], int]


@dataclass(frozen=True)
class Variant:
    """One complete set of compiled outputs and flags."""

    name: str
    build_dir: Path
    test_bin_dir: Path
    opt: str
    extra_cflags: str
    ldflags: str
    coverage: bool = False

    @property
    def cflags(self) -> str:
        flags = [f"-I{path.relative_to(ROOT).as_posix()}" for path in INCLUDES]
        flags.extend((f"-I{JSTRING_INC}", self.opt, WARN, "-pthread"))
        if self.extra_cflags:
            flags.append(self.extra_cflags)
        if self.coverage:
            flags.extend(("-O0", "--coverage", "-DENABLE_ASSERTS"))
        return " ".join(flags)

    @property
    def link_flags(self) -> str:
        return f"{self.ldflags} --coverage" if self.coverage else self.ldflags

    @property
    def objects(self) -> tuple[Path, ...]:
        return tuple(self.build_dir / f"{name}.o" for name in SOURCE_NAMES)

    @property
    def binary(self) -> Path:
        return self.build_dir / "find-and-replace"

    @property
    def pipeline_runner(self) -> Path:
        if self.name == "normal":
            return ROOT / "test" / "build" / "integration" / "pipeline"
        return self.test_bin_dir / "pipeline_group"

    @property
    def pipeline_bin_dir(self) -> Path:
        return self.test_bin_dir / "pipeline_bin"

    @property
    def outputs(self) -> tuple[Path, ...]:
        return (self.binary, self.pipeline_runner)


NORMAL = Variant("normal", ROOT, TEST_BUILD, OPT, EXTRA_CFLAGS, DEFAULT_LDFLAGS)
ASAN = Variant("asan", ROOT / "build-asan", ROOT / "build-asan" / "tests", ASAN_OPT, "", ASAN_LDFLAGS)
TSAN = Variant("tsan", ROOT / "build-tsan", ROOT / "build-tsan" / "tests", OPT, TSAN_EXTRA, TSAN_LDFLAGS)
VARIANTS = (NORMAL, ASAN, TSAN)

HELPER_SOURCES = (
    ("pty_drive.c", TEST_BUILD / "support" / "pty_drive"),
    ("pty_drive_selftest.c", TEST_BUILD / "support" / "pty_drive_selftest"),
)
HELPER_BINS = tuple(output for _, output in HELPER_SOURCES)
BENCH_BINS = tuple(ROOT / "bench" / name for name in BENCHES)
MALLOC_COUNT = ROOT / "bench" / "malloc_count.so"


def ninja_path(path: Path) -> str:
    text = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.as_posix()
    return text.replace("$", "$$").replace(" ", "$ ").replace(":", "$:")


def paths_text(paths: Iterable[Path]) -> str:
    return " ".join(ninja_path(path) for path in paths)


def custom_variant(build_dir: Path, test_bin_dir: Path, coverage: bool) -> Variant:
    return Variant(
        "coverage" if coverage else "custom",
        build_dir,
        test_bin_dir,
        OPT,
        EXTRA_CFLAGS,
        DEFAULT_LDFLAGS,
        coverage,
    )


def unit_sources() -> tuple[tuple[Path, str, str], ...]:
    found: list[tuple[Path, str, str]] = []
    for kind in ("src", "include"):
        for source in sorted(TEST_ROOT.glob(f"unit/{kind}_*/*/*.c")):
            group = source.relative_to(TEST_ROOT / "unit").parts[0]
            module = source.parent.name
            found.append((source, group, module))
    return tuple(found)


def integration_sources() -> tuple[tuple[Path, str, str], ...]:
    found: list[tuple[Path, str, str]] = []
    root = TEST_ROOT / "integration"
    for group in INTEGRATION_GROUPS:
        for source in sorted((root / group).glob("*/*.c")):
            found.append((source, group, source.parent.name))
    return tuple(found)


def integration_case_symbol(source: Path, suite: str) -> str:
    if source.stem.startswith("t_"):
        return f"{source.stem}_case"
    if suite in PIPELINE_SUITES:
        return f"{suite}_{source.stem}_case"
    raise BuildError(f"unexpected integration case {source}")


def unit_output(source: Path, group: str, module: str) -> Path:
    return UNIT_BIN_DIR / "cases" / group / module / source.stem


def unit_exclude_module(source: Path, group: str) -> str:
    if group.startswith("include_"):
        return ""
    return source.parent.name


def unit_binary(group: str) -> Path:
    return UNIT_BIN_DIR / group


def coverage_unit_output(source: Path, group: str, module: str, variant: Variant) -> Path:
    return variant.test_bin_dir / "unit" / "cases" / group / module / source.stem


def integration_output(source: Path, group: str, suite: str, variant: Variant) -> Path:
    if variant.name == "normal":
        return TEST_BUILD / "integration" / "obj" / group / suite / f"{source.stem}.o"
    return variant.test_bin_dir / "cases" / group / suite / f"{source.stem}.o"


def integration_harness_object(variant: Variant) -> Path:
    return variant.test_bin_dir / "integration_harness.o"


def integration_runner_source(group: str) -> Path:
    return GENERATED_DIR / f"integration_{group}.c"


def integration_runner_object(group: str, variant: Variant) -> Path:
    if variant.name == "normal":
        return GENERATED_DIR / f"integration_{group}.o"
    return variant.test_bin_dir / f"integration_{group}.o"


def integration_binary(group: str, variant: Variant) -> Path:
    if variant.name == "normal":
        return INTEGRATION_BIN_DIR / group
    return variant.test_bin_dir / f"{group}_group"


def non_main_objects(variant: Variant, exclude: str | None = None) -> tuple[Path, ...]:
    return tuple(
        obj
        for name, obj in zip(SOURCE_NAMES, variant.objects)
        if name != "main" and name != exclude
    )


def write_if_changed(path: Path, text: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    changed = True
    if path.exists() and path.read_bytes() == data:
        changed = False
    if changed:
        path.write_bytes(data)
    if executable:
        mode = path.stat().st_mode | 0o111
        path.chmod(mode)


def write_generated_files(variants: Sequence[Variant]) -> None:
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    for group in sorted({group for _, group, _ in unit_sources()}):
        cases = sorted(
            (
                (source, module)
                for source, case_group, module in unit_sources()
                if case_group == group
            ),
            key=lambda item: (item[0].parent.name, item[0].stem),
        )
        lines = ["#!/bin/sh", "# Generated by build.py; do not edit.", "passed=0", "failed=0"]
        for source, module in cases:
            binary = unit_output(source, group, module)
            label = f"{source.parent.name}/{source.stem}"
            lines.extend(
                (
                    f'if timeout 10 {shlex.quote(str(binary))} >/dev/null; then',
                    "\tpassed=$((passed + 1))",
                    "else",
                    f'\techo "FAIL {label}" >&2',
                    "\tfailed=$((failed + 1))",
                    "fi",
                )
            )
        lines.extend(
            (
                f'printf "\\n=== {group}: %s passed, %s failed ===\\n" "$passed" "$failed"',
                '[ "$failed" -eq 0 ]',
                "",
            )
        )
        write_if_changed(unit_binary(group), "\n".join(lines), executable=True)

    all_integration = integration_sources()
    for group in INTEGRATION_GROUPS:
        cases = sorted(
            (source for source, case_group, _ in all_integration if case_group == group),
            key=lambda path: (path.parent.name, path.stem),
        )
        lines = [
            "/* Generated by build.py; do not edit. */",
            '#include "integration_case.h"',
            '#include "common.h"',
            "",
            "global_ty G = { .output_mode = OUT_STDOUT };",
            "",
        ]
        lines.extend(
            f"extern int {integration_case_symbol(source, source.parent.name)}(int, char **);"
            for source in cases
        )
        lines.extend(("", "const far_case_entry_ty far_cases[] = {"))
        for source in cases:
            suite = source.parent.name
            lines.append(
                f'\t{{ "{source.stem}", "{suite}", {integration_case_symbol(source, suite)} }},'
            )
        lines.extend(
            (
                "\t{ NULL, NULL, NULL }",
                "};",
                "",
                "int",
                "main(int argc, char **argv)",
                "{",
                f'\treturn far_run_cases("{group} integration", argc, argv);',
                "}",
                "",
            )
        )
        write_if_changed(integration_runner_source(group), "\n".join(lines))

    normal_binary = integration_binary("pipeline", NORMAL)
    for variant in variants:
        target = normal_binary if variant.name == "normal" else variant.pipeline_runner
        for name in PIPELINE_SUITES:
            wrapper = variant.pipeline_bin_dir / name
            text = f'#!/bin/sh\nexec "{target}" {name} "$@"\n'
            write_if_changed(wrapper, text, executable=True)


def write_compile_commands(out: Path) -> int:
    """Write the clangd/LSP compile database for the primary variant."""
    entries: list[CompileCommandEntry] = []
    for source, obj in zip(SRCS, NORMAL.objects):
        command = f"{CC_COMPILE} {NORMAL.cflags} -MMD -MP -c {source} -o {obj}"
        entries.append(
            {
                "directory": str(ROOT),
                "file": str(source),
                "output": str(obj),
                "command": command,
            }
        )
    text = json.dumps(entries, indent=2) + "\n"
    if not out.exists() or out.read_text(encoding="utf-8") != text:
        out.write_text(text, encoding="utf-8")
    print(f"wrote {out} ({len(entries)} entries)")
    return 0


def generate_ninja(variants: Sequence[Variant]) -> tuple[Variant, ...]:
    write_generated_files(variants)
    write_compile_commands(ROOT / "compile_commands.json")
    lines: list[str] = [
        "# Generated by build.py; do not edit.",
        f"cc = {shlex.quote(CC)}",
        f"cc_compile = {CC_COMPILE}",
        f"helper_cflags = {HELPER_CFLAGS}",
        f"unit_cflags = {UNIT_CFLAGS}",
        f"integration_cflags = {INTEGRATION_CFLAGS}",
        f"unit_ldflags = {UNIT_LDFLAGS}",
        "unit_ldlibs = -ljstr",
        f"bench_cflags = {BENCH_CFLAGS}",
        "bench_includes = -Iinclude",
        f"bench_ldflags = {BENCH_LDFLAGS}",
        "",
        "rule cc_compile",
        "  command = $cc_compile $cflags -MMD -MP -MF $out.d -c $in -o $out",
        "  depfile = $out.d",
        "  deps = gcc",
        "  description = CC $out",
        "",
        "rule link",
        "  command = $cc $in -o $out $ldflags $ldlibs",
        "  description = LD $out",
        "",
        "rule helper",
        "  command = $cc_compile $helper_cflags $in -o $out",
        "  description = CC $out",
        "",
        "rule unit_case",
        "  command = $cc $unit_cflags -MMD -MP -MF $out.d -c $in -o $out",
        "  depfile = $out.d",
        "  deps = gcc",
        "  description = UNIT CASE $out",
        "",
        "rule unit",
        "  command = $cc $unit_cflags $in -o $out $unit_ldflags $unit_ldlibs",
        "  description = UNIT $out",
        "",
        "rule integration_case",
        "  command = $cc $integration_cflags $cflags $defines -MMD -MP -MF $out.d -c $in -o $out",
        "  depfile = $out.d",
        "  deps = gcc",
        "  description = INTEGRATION CASE $out",
        "",
        "rule bench",
        "  command = $cc $bench_cflags $bench_includes -o $out $srcs $bench_ldflags",
        "  description = BENCH $out",
        "",
        "rule shared",
        "  command = $cc -shared -fPIC -O2 -pthread -o $out $in -ldl",
        "  description = SHARED $out",
        "",
    ]

    def emit(output: Path, rule: str, inputs: Iterable[Path], variables: dict[str, str] | None = None) -> None:
        lines.append(f"build {ninja_path(output)}: {rule} {paths_text(inputs)}")
        if variables:
            for key, value in variables.items():
                lines.append(f"  {key} = {value}")

    for name, output in HELPER_SOURCES:
        emit(output, "helper", (TEST_SUPPORT / name,))

    emit(
        integration_harness_object(NORMAL),
        "integration_case",
        (TEST_SUPPORT / "integration_harness.c",),
        {"cflags": NORMAL.cflags},
    )

    for variant in variants:
        for source, obj in zip(SRCS, variant.objects):
            emit(obj, "cc_compile", (source,), {"cflags": variant.cflags})
        emit(
            variant.binary,
            "link",
            variant.objects,
            {"ldflags": variant.link_flags, "ldlibs": "-ljstr"},
        )

        harness_obj = integration_harness_object(variant)
        if variant.name != "normal":
            emit(
                harness_obj,
                "integration_case",
                (TEST_SUPPORT / "integration_harness.c",),
                {"cflags": variant.cflags},
            )
        runner = integration_runner_object("pipeline", variant)
        emit(runner, "unit_case", (integration_runner_source("pipeline"),))
        pipeline_case_objs: list[Path] = []
        for source, group, suite in integration_sources():
            if group != "pipeline":
                continue
            obj = integration_output(source, group, suite, variant)
            pipeline_case_objs.append(obj)
            emit(obj, "integration_case", (source,), {"cflags": variant.cflags})
        emit(
            variant.pipeline_runner,
            "link",
            (runner, harness_obj, *pipeline_case_objs, *non_main_objects(variant)),
            {"ldflags": variant.link_flags, "ldlibs": "-ljstr"},
        )

    unit_binaries: list[Path] = []
    for source, group, module in unit_sources():
        exclude = unit_exclude_module(source, group)
        emit(
            unit_output(source, group, module),
            "unit",
            (source, *non_main_objects(NORMAL, exclude)),
        )
    for group in sorted({group for _, group, _ in unit_sources()}):
        binary = unit_binary(group)
        case_bins = tuple(
            unit_output(source, case_group, module)
            for source, case_group, module in unit_sources()
            if case_group == group
        )
        lines.append(f"build {ninja_path(binary)}: phony {paths_text(case_bins)}")
        unit_binaries.append(binary)

    if variants[0].coverage:
        coverage_variant = variants[0]
        coverage_units: list[Path] = []
        for source, group, module in unit_sources():
            exclude = unit_exclude_module(source, group)
            output = coverage_unit_output(source, group, module, coverage_variant)
            emit(
                output,
                "unit",
                (source, *non_main_objects(coverage_variant, exclude)),
                {
                    "unit_cflags": f"{UNIT_CFLAGS} {coverage_variant.cflags}",
                    "unit_ldflags": f"{UNIT_LDFLAGS} --coverage",
                },
            )
            coverage_units.append(output)
        lines.append(f"build unit-coverage-build: phony {paths_text(coverage_units)}")

    integration_binaries: list[Path] = []
    normal_variant_emitted = any(variant.name == "normal" for variant in variants)
    for group in INTEGRATION_GROUPS:
        binary = integration_binary(group, NORMAL)
        integration_binaries.append(binary)
        if group == "pipeline" and normal_variant_emitted:
            continue
        sources = [source for source, case_group, _ in integration_sources() if case_group == group]
        case_objs: list[Path] = []
        for source in sources:
            obj = integration_output(source, group, source.parent.name, NORMAL)
            case_objs.append(obj)
            emit(obj, "integration_case", (source,), {})
        emit(integration_runner_object(group, NORMAL), "unit_case", (integration_runner_source(group),))
        emit(
            binary,
            "link",
            (
                integration_runner_object(group, NORMAL),
                integration_harness_object(NORMAL),
                *case_objs,
            ),
            {"ldflags": UNIT_LDFLAGS, "ldlibs": "-ljstr"},
        )

    for name in BENCHES:
        source = ROOT / "bench" / f"{name}.c"
        srcs = [source]
        inputs: list[Path] = [source, ROOT / "bench" / "common.h"]
        if name == "bench_poll":
            srcs.append(ROOT / "src" / "spsc.c")
            inputs.extend((ROOT / "include" / "spsc.h", ROOT / "src" / "spsc.c"))
        emit(ROOT / "bench" / name, "bench", tuple(inputs), {"srcs": paths_text(srcs)})
    emit(MALLOC_COUNT, "shared", (ROOT / "bench" / "malloc_count.c",))

    lines.append("")
    primary_outputs: list[Path] = [*variants[0].outputs]
    default_outputs: list[Path] = [*HELPER_BINS, *primary_outputs, *unit_binaries, *integration_binaries]
    lines.append(f"default {paths_text(default_outputs)}")
    lines.append("")

    all_outputs: list[Path] = [*HELPER_BINS]
    for variant in variants:
        all_outputs.extend(variant.outputs)
    all_outputs.extend(unit_binaries)
    all_outputs.extend(integration_binaries)
    all_outputs.extend(BENCH_BINS)
    all_outputs.append(MALLOC_COUNT)
    lines.append(f"build compile: phony {paths_text((*HELPER_BINS, *NORMAL.outputs))}")
    lines.append(f"build tests-build: phony {paths_text((*HELPER_BINS, *NORMAL.outputs))}")
    lines.append(f"build unit-build: phony {paths_text(unit_binaries)}")
    lines.append(f"build integration-build: phony {paths_text(integration_binaries)}")
    lines.append(f"build bench-build: phony {paths_text((*BENCH_BINS, MALLOC_COUNT))}")
    lines.append(f"build all-build: phony {paths_text(all_outputs)}")
    lines.append("")

    text = "\n".join(lines)
    temporary = NINJA_FILE.parent / f"{NINJA_FILE.name}.tmp"
    temporary.write_text(text, encoding="utf-8")
    if not NINJA_FILE.exists() or NINJA_FILE.read_text(encoding="utf-8") != text:
        temporary.replace(NINJA_FILE)
    else:
        temporary.unlink()
    return tuple(variants)


def run_command(
    command: Sequence[str | Path],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> int:
    argv = [str(item) for item in command]
    result = subprocess.run(argv, cwd=ROOT, env=env, check=False, text=True)
    if check and result.returncode != 0:
        raise BuildError(f"command failed ({result.returncode}): {' '.join(argv)}")
    return result.returncode


def run_captured(
    command: Sequence[str | Path],
    *,
    timeout: float | None = None,
) -> tuple[int, str]:
    argv = [str(item) for item in command]
    try:
        result = subprocess.run(
            argv,
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raw = cast(str | bytes | None, exc.output)
        if isinstance(raw, bytes):
            output = raw.decode(errors="replace")
        elif isinstance(raw, str):
            output = raw
        else:
            output = ""
        return 124, output
    return result.returncode, result.stdout


def ninja_command(targets: Sequence[str], jobs: int | None = None) -> int:
    executable = shutil.which("ninja")
    if executable is None:
        raise BuildError("ninja is not installed or not in PATH")
    count = jobs if jobs and jobs > 0 else os.cpu_count() or 1
    argv = [executable, "-j", str(count)]
    argv.extend(targets)
    return run_command(argv)


def prepare(jobs: int | None = None, build_dir: Path | None = None, coverage: bool = False) -> Variant:
    if build_dir is None:
        variants = generate_ninja(VARIANTS)
        primary = variants[0]
        targets = []
    else:
        test_dir = build_dir / "tests"
        primary = custom_variant(build_dir, test_dir, coverage)
        variants = generate_ninja((primary,))
        targets = [*paths_text((*HELPER_BINS, *primary.outputs)).split()]
    ninja_command(targets, jobs)
    return primary


def command_build(args: BuildArgs) -> int:
    build_dir = Path(args.build_dir) if args.build_dir else None
    if build_dir is not None and not build_dir.is_absolute():
        build_dir = ROOT / build_dir
    if build_dir is None and args.coverage:
        build_dir = COVERAGE_DIR / "build"
    prepare(args.jobs if args.jobs else None, build_dir, args.coverage)
    return 0


def command_test(args: BuildArgs) -> int:
    prepare(args.jobs if args.jobs else None)
    fail = run_command((ROOT / "test" / "run.sh",), check=False)
    fuzz = run_command((ROOT / "test" / "fuzz.sh", str(args.fuzz)), check=False)
    return 1 if fail != 0 or fuzz != 0 else 0


def unit_jobs(jobs: int) -> int:
    if jobs > 0:
        return jobs
    try:
        configured = int(os.environ.get("FAR_UNIT_JOBS", "8"))
    except ValueError:
        configured = 8
    return max(1, min(configured, os.cpu_count() or 1))


def run_unit_binaries(binaries: Sequence[Path], jobs: int) -> int:
    def run(binary: Path) -> tuple[Path, int, str]:
        code, output = run_captured((binary,), timeout=30)
        return binary, code, output

    parallel = jobs > 1 and os.environ.get("FAR_UNIT_PARALLEL", "1") != "0"
    if parallel:
        with ThreadPoolExecutor(max_workers=jobs) as executor:
            results = list(executor.map(run, binaries))
    else:
        results = [run(binary) for binary in binaries]
    passed = 0
    failed = 0
    for binary, code, output in results:
        if code == 0:
            passed += 1
        else:
            failed += 1
            print(f"FAIL run {binary.name} (rc={code})")
            for line in output.splitlines()[:10]:
                print(line)
    print(f"\n=== per-function units: {passed} passed, {failed} failed ===")
    return 1 if failed else 0


def command_unit(args: BuildArgs) -> int:
    prepare(args.jobs if args.jobs else None)
    ninja_command(("unit-build",), args.jobs if args.jobs else None)
    binaries = sorted(path for path in UNIT_BIN_DIR.iterdir() if path.is_file())
    return run_unit_binaries(binaries, unit_jobs(args.jobs if args.jobs else 0))


def command_spec_check(args: BuildArgs) -> int:
    del args
    fail = run_command((sys.executable, ROOT / "docs" / "spec_check.py"), check=False)
    executable = shutil.which("doxygen")
    if executable is None:
        print("spec-check: doxygen is not installed or not in PATH", file=sys.stderr)
        return 1
    doxygen = run_command((executable, ROOT / "docs" / "Doxyfile"), check=False)
    return 1 if fail != 0 or doxygen != 0 else 0


def variant_for(kind: str) -> Variant:
    for variant in VARIANTS:
        if variant.name == kind:
            return variant
    raise BuildError(f"unknown sanitizer: {kind}")


def sanitizer_env(kind: str) -> dict[str, str]:
    env = os.environ.copy()
    if kind == "tsan":
        env["TSAN_OPTIONS"] = "halt_on_error=1"
    else:
        env["ASAN_OPTIONS"] = "halt_on_error=1:detect_leaks=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    return env


def command_sanitizer(args: BuildArgs) -> int:
    kind = args.kind
    variant = variant_for(kind)
    generate_ninja(VARIANTS)
    targets = [*paths_text((*HELPER_BINS, *variant.outputs)).split()]
    ninja_command(targets, args.jobs if args.jobs else None)
    env = sanitizer_env(kind)
    failed = 0
    for name in PIPELINE_SUITES:
        print(f"=== {kind}+ubsan unit: {name}")
        if run_command((variant.pipeline_bin_dir / name,), env=env, check=False) != 0:
            failed += 1
    return 1 if failed else 0


def command_safety(args: BuildArgs) -> int:
    del args
    executable = shutil.which("clang-tidy")
    if executable is None:
        raise BuildError("clang-tidy is not installed or not in PATH")
    write_compile_commands(ROOT / "compile_commands.json")
    return run_command(
        (executable, "-p", str(ROOT), f"--checks={ANALYZE_CHECKS}", *SRCS),
        check=False,
    )


def command_sanitized_integration(args: BuildArgs) -> int:
    kind = args.kind
    kinds = ("tsan", "asan") if kind == "all" else (kind,)
    failed = 0
    for name in kinds:
        variant = variant_for(name)
        generate_ninja(VARIANTS)
        targets = [*paths_text((*HELPER_BINS, *variant.outputs)).split()]
        ninja_command(targets, args.jobs if args.jobs else None)
        env = sanitizer_env(name)
        env["PROG"] = str(variant.binary)
        env["PIPELINE_TEST_BIN_DIR"] = str(variant.pipeline_bin_dir)
        env["FAR_SKIP_UNIT_SHELL"] = "1"
        env["FAR_SKIP_TESTS"] = (
            "t_confirm_interactive_garbage_preview_cleared "
            "t_confirm_interactive_scroll_past_visend "
            "t_confirm_interactive_files_filter "
            "t_grep_interactive_vim_mode"
            if name == "tsan"
            else "t_pipeline_prompt_write_error t_grep_interactive_vim_mode"
        )
        if run_command((ROOT / "test" / "run.sh",), env=env, check=False) != 0:
            failed += 1
    return 1 if failed else 0


def command_all(args: BuildArgs) -> int:
    failed = 0
    if command_spec_check(args) != 0:
        failed += 1
    if command_test(args) != 0:
        failed += 1
    if command_unit(args) != 0:
        failed += 1
    generate_ninja(VARIANTS)
    ninja_command(("all-build",), args.jobs if args.jobs else None)
    if run_command((ROOT / "bench" / "run.sh",), check=False) != 0:
        failed += 1
    if failed:
        print("all: FAILED", file=sys.stderr)
        return 1
    print("all: PASSED")
    return 0


def command_bench(args: BuildArgs) -> int:
    generate_ninja(VARIANTS)
    ninja_command(("bench-build",), args.jobs if args.jobs else None)
    if run_command((ROOT / "bench" / "run.sh",), check=False) != 0:
        return 1
    if args.throughput:
        prepare(args.jobs if args.jobs else None)
        return run_command((sys.executable, ROOT / "bench" / "throughput.py"), check=False)
    return 0


def command_bench_throughput(args: BuildArgs) -> int:
    prepare(args.jobs if args.jobs else None)
    return run_command((sys.executable, ROOT / "bench" / "throughput.py"), check=False)


def command_compile_commands(args: BuildArgs) -> int:
    out = Path(args.output) if args.output else ROOT / "compile_commands.json"
    if not out.is_absolute():
        out = ROOT / out
    return write_compile_commands(out)


def remove_paths(paths: Iterable[Path]) -> int:
    removed = 0
    for path in paths:
        if path.is_dir():
            shutil.rmtree(path)
            removed += 1
        elif path.exists() or path.is_symlink():
            path.unlink()
            removed += 1
    return removed


def normal_artifacts() -> list[Path]:
    paths: list[Path] = [ROOT / f"{name}.o" for name in SOURCE_NAMES]
    paths.extend(ROOT / f"{name}.d" for name in SOURCE_NAMES)
    paths.append(ROOT / "find-and-replace")
    paths.extend(HELPER_BINS)
    paths.extend((NINJA_FILE, ROOT / ".ninja_log", ROOT / ".ninja_deps", TEST_BUILD))
    paths.append(COVERAGE_DIR)
    paths.extend(ROOT.glob("*.gcda"))
    paths.extend(ROOT.glob("*.gcno"))
    paths.extend(ROOT.glob("*.gcov"))
    return paths


def command_clean(args: BuildArgs) -> int:
    del args
    removed = remove_paths(normal_artifacts())
    print(f"clean: removed {removed} artifacts")
    return 0


def command_distclean(args: BuildArgs) -> int:
    del args
    paths = normal_artifacts()
    paths.extend((ROOT / "build-asan", ROOT / "build-tsan", ROOT / "build-coverage", ROOT / "build"))
    paths.extend(BENCH_BINS)
    paths.extend((MALLOC_COUNT, ROOT / "compile_commands.json"))
    removed = remove_paths(paths)
    print(f"distclean: removed {removed} artifacts")
    return 0


def add_jobs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-j", "--jobs", type=int, default=0, help="ninja parallelism")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build.py", description="Build and test find-and-replace")
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser("build", help="compile the default targets")
    add_jobs(build)
    build.add_argument("--build-dir", help="override the object and binary output directory")
    build.add_argument("--coverage", action="store_true", help="build with coverage instrumentation")

    test = commands.add_parser("test", help="run integration suites and fuzz")
    add_jobs(test)
    test.add_argument("--fuzz", type=int, default=DEFAULT_FUZZ)

    add_jobs(commands.add_parser("unit", help="run the per-function unit tests"))
    commands.add_parser("spec-check", help="validate specs and build documentation")
    commands.add_parser("doc-check", help="alias for spec-check")

    all_command = commands.add_parser("all", help="run the full build, test, unit, spec, and bench matrix")
    add_jobs(all_command)
    all_command.add_argument("--fuzz", type=int, default=DEFAULT_FUZZ)

    for name, kind in (
        ("asan", "asan"),
        ("tsan", "tsan"),
        ("asan-ubsan", "asan"),
        ("tsan-ubsan", "tsan"),
    ):
        sanitizer = commands.add_parser(name, help=f"build and run {name} unit tests")
        add_jobs(sanitizer)
        sanitizer.set_defaults(kind=kind)

    commands.add_parser("safety", help="run clang-tidy static analysis over production sources")
    commands.add_parser("analyze", help="alias for safety")

    integration = commands.add_parser("sanitized-integration", help="run integration suites under sanitizers")
    add_jobs(integration)
    integration.add_argument("kind", choices=("tsan", "asan", "all"), nargs="?", default="all")

    test_all = commands.add_parser("test-all", help="alias for all")
    add_jobs(test_all)
    test_all.add_argument("--fuzz", type=int, default=DEFAULT_FUZZ)

    bench = commands.add_parser("bench", help="build and run microbenchmarks")
    add_jobs(bench)
    bench.add_argument("--throughput", action="store_true", help="also run the throughput benchmark")

    add_jobs(commands.add_parser("bench-build", help="build benchmark binaries only"))

    throughput = commands.add_parser("bench-throughput", help="run the full-binary throughput benchmark")
    add_jobs(throughput)

    compile_commands = commands.add_parser("compile-commands", help="write compile_commands.json")
    compile_commands.add_argument("--output", help="output path")

    commands.add_parser("clean", help="remove normal build artifacts")
    commands.add_parser("distclean", help="remove all generated artifacts")
    return parser


def command_bench_build(args: BuildArgs) -> int:
    generate_ninja(VARIANTS)
    ninja_command(("bench-build",), args.jobs if args.jobs else None)
    return 0


def arg_int(namespace: argparse.Namespace, name: str, default: int) -> int:
    return cast(int, getattr(namespace, name, default))


def arg_string(namespace: argparse.Namespace, name: str, default: str) -> str:
    return cast(str, getattr(namespace, name, default))


def arg_bool(namespace: argparse.Namespace, name: str, default: bool) -> bool:
    return cast(bool, getattr(namespace, name, default))


def arg_optional_string(namespace: argparse.Namespace, name: str) -> str | None:
    return cast(str | None, getattr(namespace, name, None))


def parse_build_args(argv: Sequence[str] | None) -> tuple[str, BuildArgs]:
    namespace = build_parser().parse_args(argv)
    args = BuildArgs(
        jobs=arg_int(namespace, "jobs", 0),
        build_dir=arg_optional_string(namespace, "build_dir"),
        coverage=arg_bool(namespace, "coverage", False),
        fuzz=arg_int(namespace, "fuzz", DEFAULT_FUZZ),
        kind=arg_string(namespace, "kind", ""),
        throughput=arg_bool(namespace, "throughput", False),
        output=arg_optional_string(namespace, "output"),
    )
    return arg_string(namespace, "command", ""), args


HANDLERS: dict[str, Handler] = {
    "build": command_build,
    "test": command_test,
    "unit": command_unit,
    "spec-check": command_spec_check,
    "doc-check": command_spec_check,
    "all": command_all,
    "asan": command_sanitizer,
    "tsan": command_sanitizer,
    "asan-ubsan": command_sanitizer,
    "tsan-ubsan": command_sanitizer,
    "safety": command_safety,
    "analyze": command_safety,
    "sanitized-integration": command_sanitized_integration,
    "test-all": command_all,
    "bench": command_bench,
    "bench-build": command_bench_build,
    "bench-throughput": command_bench_throughput,
    "compile-commands": command_compile_commands,
    "clean": command_clean,
    "distclean": command_distclean,
}


def main(argv: Sequence[str] | None = None) -> int:
    command, args = parse_build_args(argv)
    handler = HANDLERS.get(command)
    if handler is None:
        parser = build_parser()
        parser.print_help()
        return 2
    try:
        result = handler(args)
    except BuildError as exc:
        print(f"build.py: {exc}", file=sys.stderr)
        return 1
    return int(result)


if __name__ == "__main__":
    sys.exit(main())
