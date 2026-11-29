#!/usr/bin/env python3
"""Python and Ninja build driver for find-and-replace."""

from __future__ import annotations

import argparse
import json
import os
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
    "spsc",
    "spmc",
    "pipeline",
    "ui",
)
SRCS = tuple(ROOT / "src" / f"{name}.c" for name in SOURCE_NAMES)
INCLUDES = (ROOT / "include",)

PIPELINE_TESTS = (
    "spsc_unit",
    "spmc_unit",
    "pipeline_unit",
    "tsan_stress",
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
ASAN_OPT = "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
TSAN_EXTRA = "-fsanitize=thread -g -DFAR_USE_PTHREAD=1 -fsanitize=undefined -fno-omit-frame-pointer"
HELPER_CFLAGS = f"{WARN} -O2"
UNIT_CFLAGS = " ".join(
    (
        "-Itests/unit",
        "-Iinclude",
        f"-I{JSTRING_INC}",
        "-O0",
        "-g",
        "-pthread",
        "-Wno-unused-function",
        "-Wno-unused-variable",
        "-Wno-unused-but-set-variable",
    )
)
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
            flags.extend(("-O0", "--coverage"))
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
    def unit_bins(self) -> tuple[Path, ...]:
        return tuple(self.test_bin_dir / name for name in PIPELINE_TESTS)

    @property
    def outputs(self) -> tuple[Path, ...]:
        return (self.binary,) + self.unit_bins


NORMAL = Variant("normal", ROOT, ROOT / "tests" / "pipeline", OPT, EXTRA_CFLAGS, DEFAULT_LDFLAGS)
ASAN = Variant("asan", ROOT / "build-asan", ROOT / "build-asan" / "tests", ASAN_OPT, "", ASAN_LDFLAGS)
TSAN = Variant("tsan", ROOT / "build-tsan", ROOT / "build-tsan" / "tests", OPT, TSAN_EXTRA, TSAN_LDFLAGS)
VARIANTS = (NORMAL, ASAN, TSAN)

HELPER_BINS = (ROOT / "tests" / "pty_drive", ROOT / "tests" / "test_pty_drive")
UNIT_DIR = ROOT / "build" / "unit"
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


def unit_sources() -> tuple[tuple[Path, str], ...]:
    root = ROOT / "tests" / "unit"
    found: list[tuple[Path, str]] = []
    for pattern in ("src/*/*.c", "include/*/*.c"):
        for source in sorted(root.glob(pattern)):
            parts = source.relative_to(root).with_suffix("").parts
            module = parts[1] if parts[0] == "src" else ""
            found.append((source, module))
    return tuple(found)


def unit_output(source: Path) -> Path:
    parts = source.relative_to(ROOT / "tests" / "unit").with_suffix("").parts
    return UNIT_DIR / "-".join(parts)


def unit_objects(module: str) -> tuple[Path, ...]:
    return tuple(obj for name, obj in zip(SOURCE_NAMES, NORMAL.objects) if name != "main" and name != module)


def generate_ninja(variants: Sequence[Variant]) -> tuple[Variant, ...]:
    lines: list[str] = [
        "# Generated by build.py; do not edit.",
        f"cc = {shlex.quote(CC)}",
        f"cc_compile = {CC_COMPILE}",
        f"helper_cflags = {HELPER_CFLAGS}",
        f"unit_cflags = {UNIT_CFLAGS}",
        f"unit_ldflags = {UNIT_LDFLAGS}",
        "unit_ldlibs = -ljstr",
        f"bench_cflags = {BENCH_CFLAGS}",
        "bench_includes = -Iinclude",
        f"bench_ldflags = {BENCH_LDFLAGS}",
        "",
        "rule cc_compile",
        "  command = $cc_compile $cflags -MMD -MP -c $in -o $out",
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
        "rule unit",
        "  command = $cc $unit_cflags $in -o $out $unit_ldflags $unit_ldlibs",
        "  description = UNIT $out",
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

    source_paths = tuple(SRCS)
    for helper, source_name in zip(HELPER_BINS, ("pty_drive.c", "test_pty_drive.c")):
        emit(helper, "helper", (ROOT / "tests" / source_name,))

    for variant in variants:
        for source, obj in zip(source_paths, variant.objects):
            emit(obj, "cc_compile", (source,), {"cflags": variant.cflags})
        emit(
            variant.binary,
            "link",
            variant.objects,
            {"ldflags": variant.link_flags, "ldlibs": "-ljstr"},
        )
        for name, sources, libs in (
            ("spsc_unit", (ROOT / "tests" / "pipeline" / "spsc_unit.c", variant.objects[8]), ""),
            (
                "spmc_unit",
                (ROOT / "tests" / "pipeline" / "spmc_unit.c", variant.objects[8], variant.objects[9]),
                "",
            ),
            (
                "pipeline_unit",
                (ROOT / "tests" / "pipeline" / "pipeline_unit.c",) + variant.objects[1:],
                "-ljstr",
            ),
            (
                "tsan_stress",
                (ROOT / "tests" / "pipeline" / "tsan_stress.c",) + variant.objects[1:],
                "-ljstr",
            ),
        ):
            emit(
                variant.test_bin_dir / name,
                "link",
                sources,
                {"ldflags": variant.link_flags, "ldlibs": libs},
            )

    for source, module in unit_sources():
        emit(unit_output(source), "unit", (source,) + unit_objects(module))

    for name in BENCHES:
        source = ROOT / "bench" / f"{name}.c"
        srcs = [source]
        inputs: list[Path] = [source, ROOT / "bench" / "common.h"]
        if name == "bench_poll":
            srcs.append(ROOT / "src" / "spsc.c")
            inputs.extend((ROOT / "include" / "spsc.h", ROOT / "src" / "spsc.c"))
        emit(ROOT / "bench" / name, "bench", tuple(inputs), {"srcs": paths_text(srcs)})
    emit(MALLOC_COUNT, "shared", (ROOT / "bench" / "malloc_count.c",))

    default_outputs: list[Path] = [*HELPER_BINS, *NORMAL.outputs]
    lines.append("")
    lines.append(f"default {paths_text(default_outputs)}")
    lines.append("")

    all_outputs: list[Path] = [*HELPER_BINS]
    for variant in variants:
        all_outputs.extend(variant.outputs)
    all_outputs.extend(unit_output(source) for source, _ in unit_sources())
    all_outputs.extend(BENCH_BINS)
    all_outputs.append(MALLOC_COUNT)
    lines.append(f"build compile: phony {paths_text((*HELPER_BINS, *NORMAL.outputs))}")
    lines.append(f"build tests-build: phony {paths_text((*HELPER_BINS, *NORMAL.outputs))}")
    lines.append(f"build unit-build: phony {paths_text(unit_output(source) for source, _ in unit_sources())}")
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
    else:
        test_dir = ROOT / "tests" / "pipeline"
        primary = custom_variant(build_dir, test_dir, coverage)
        variants = generate_ninja((primary,))
    targets = [*paths_text((*HELPER_BINS, *primary.outputs)).split()]
    ninja_command(targets, jobs)
    return primary


def command_build(args: BuildArgs) -> int:
    build_dir = Path(args.build_dir) if args.build_dir else None
    if build_dir is not None and not build_dir.is_absolute():
        build_dir = ROOT / build_dir
    prepare(args.jobs if args.jobs else None, build_dir, args.coverage)
    return 0


def command_test(args: BuildArgs) -> int:
    prepare(args.jobs if args.jobs else None)
    fail = run_command((ROOT / "tests" / "run.sh",), check=False)
    fuzz = run_command((ROOT / "tests" / "fuzz.sh", str(args.fuzz)), check=False)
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
        code, output = run_captured((binary,), timeout=10)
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
    binaries = sorted(path for path in UNIT_DIR.iterdir() if path.is_file())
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
    for binary in variant.unit_bins:
        print(f"=== {kind}+ubsan unit: {binary.stem}")
        if run_command((binary,), env=env, check=False) != 0:
            failed += 1
    return 1 if failed else 0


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
        env["PIPELINE_TEST_BIN_DIR"] = str(variant.test_bin_dir)
        env["FAR_SKIP_UNIT_SHELL"] = "1"
        env["FAR_SKIP_TESTS"] = (
            "t_confirm_interactive_garbage_preview_cleared "
            "t_confirm_interactive_scroll_past_visend "
            "t_confirm_interactive_files_filter "
            "t_grep_interactive_vim_mode"
            if name == "tsan"
            else "t_pipeline_prompt_write_error t_grep_interactive_vim_mode"
        )
        if run_command((ROOT / "tests" / "run.sh",), env=env, check=False) != 0:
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
    out.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(entries)} entries)")
    return 0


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
    paths.extend(ROOT / "tests" / "pipeline" / name for name in PIPELINE_TESTS)
    paths.extend((NINJA_FILE, ROOT / ".ninja_log", ROOT / ".ninja_deps", UNIT_DIR))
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

    test = commands.add_parser("test", help="run deterministic suites and fuzz")
    add_jobs(test)
    test.add_argument("--fuzz", type=int, default=DEFAULT_FUZZ)

    add_jobs(commands.add_parser("unit", help="run the per-function unit tests"))
    commands.add_parser("spec-check", help="validate specs and build documentation")
    commands.add_parser("doc-check", help="alias for spec-check")

    all_command = commands.add_parser("all", help="run the full build, test, unit, spec, and bench matrix")
    add_jobs(all_command)
    all_command.add_argument("--fuzz", type=int, default=DEFAULT_FUZZ)

    for name in ("asan", "tsan"):
        sanitizer = commands.add_parser(name, help=f"build and run {name} unit tests")
        add_jobs(sanitizer)
        sanitizer.set_defaults(kind=name)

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
