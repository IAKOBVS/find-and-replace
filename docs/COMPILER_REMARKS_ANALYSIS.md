# Compiler Remarks Analysis

## Scope

This analyzes the temporary GCC build captured in `docs/COMPILER_REMARKS.md`.

- Compiler: `cc (GCC) 16.2.1 20260810`
- Flags added temporarily through `EXTRA_CFLAGS`: `-fopt-info-all`
- Optimization level: project default `-O2 -march=native`
- Build result: exit status `0`
- Build artifacts: `/tmp/far-gcc-remarks/` only
- Normal build files: unchanged

`-fopt-info-all` emits optimization remarks, including successful optimizations, missed optimizations, and inlining analysis notes. It is not a warning or correctness report.

## Volume summary

The raw log has 7,065 lines, including 12 compile commands and the link command.

| Remark kind | Lines |
|---|---:|
| `optimized:` | 415 |
| `missed:` | 3,457 |
| `note:` | 2,109 |
| All remark lines | 6,981 |

Project sources account for 5,362 path-bearing lines; jstring headers account for 221. The top three files account for roughly 45% of all log lines.

| Source | Lines |
|---|---:|
| `src/terminal.c` | 1,583 |
| `src/main.c` | 819 |
| `src/ui.c` | 746 |
| `src/pipeline.c` | 544 |
| `src/grep_worker.c` | 506 |
| `src/process.c` | 421 |
| `src/spsc.c` | 204 |
| `src/traverse.c` | 153 |
| `src/vim.c` | 146 |
| `src/spmc.c` | 111 |
| `src/io.c` | 66 |
| `src/procfs.c` | 63 |

## Build health

The build succeeded, and GCC emitted no compiler warnings. The four occurrences of `error:` in the log are string literals quoted inside optimization remarks from `src/main.c` and `src/terminal.c`; they are not compiler errors.

## Optimizations that succeeded

| Phrase in log | Lines |
|---|---:|
| `Inlining` | 244 |
| `Inlined` | 111 |
| `vectorized` | 231 |
| `simplified` | 21 |
| `sinking common stores` | 11 |
| `transformed into a switch` | 2 |

These counts overlap where one remark contains multiple phrases; they are indicators, not a partition.

Notable outcomes:

- `src/terminal.c:1478`, `src/terminal.c:1498`, and `src/terminal.c:1618` receive 32-byte vectorized store updates in the grep interactive loop.
- `src/ui.c:951` sinks repeated writes to `G.preview_lines_printed` in the non-rendering branch of `print_diff_lines`.
- `src/process.c:636` sinks repeated stores to the B-worker `spin` counter in `process_thread`.
- `src/spsc.c:35` receives 16-byte vectorized updates in the backoff/index path.
- 21 `fprintf`/`fputs` calls are simplified into `__builtin_fputs`/`__builtin_fwrite`, mostly in `src/main.c` error/exit paths.
- Two long condition chains in `src/terminal.c` are converted to jump tables.

The remarks show that GCC is already inlining the small jstring wrappers and stdio unlocked helpers heavily. The pipeline hot paths also benefit from store sinking and some vectorization.

## Dominant missed optimizations

| Phrase in log | Lines |
|---|---:|
| `not inlinable` | 1,467 |
| `statement clobbers memory` | 1,376 |
| `will not early inline` | 217 |
| `failed: evolution of base is not affine` | 164 |
| `couldn't vectorize loop` | 143 |
| `not vectorized` | 127 |
| `SLP build failed` | 11 |

Again, these are phrase counts and can overlap.

### Inlining misses

`not inlinable` dominates the log. The most common causes are:

- external or opaque calls such as `__builtin_expect`, `__overflow`, `jstr_internal_verr`, `jstr_internal_errdie`, and libc write functions;
- large functions, especially `pipeline_start` around `src/pipeline.c:1045-1072`;
- TUI loops such as `grep_interactive_loop` and `confirm_interactive_loop`, where GCC rejects early inlining of helpers because estimated growth is too large.

These are expected for a build that uses global state, pthread/C11 thread creation, lock-free queue atomics, and stdio-heavy rendering. They do not suggest a correctness issue.

### Vectorization misses

The largest recurring reason, `failed: evolution of base is not affine`, is concentrated in `/usr/include/bits/stdio.h:103` and `:110`, i.e. inline stdio helper bodies. Project-side occurrences are scattered across `src/main.c`, `src/process.c`, `src/grep_worker.c`, `src/terminal.c`, and `src/ui.c` in loops that mix byte scanning with output or global-state updates.

`couldn't vectorize loop` and `not vectorized` are concentrated around:

- `src/grep_worker.c:211` and `src/grep_worker.c:614`, in scan/cache work;
- `src/ui.c:752`, in output formatting;
- `src/process.c:87` and `src/process.c:167`, in replacement scanning;
- `src/procfs.c:68`, in `/proc/meminfo` parsing;
- several terminal cursor/rendering helpers in `src/terminal.c`.

The reasons include unsupported control flow, non-affine addressing, loop nests, and profitability checks. These loops are data-dependent and often call out to regex/stdio/jstring code, so the missed vectorization is plausible rather than surprising.

## Interpretation by subsystem

- **Stage C/UI and TUI (`src/ui.c`, `src/terminal.c`):** highest remark volume by far. GCC successfully sinks many repeated stores and inline stdio writes but cannot vectorize most render loops. This is consistent with the code's per-character/color rendering and terminal-state checks.
- **Main/CLI (`src/main.c`):** many successful `fprintf` simplifications and many missed vectorization/inlining opportunities in argument parsing and error paths. These are startup paths, so optimization value is low.
- **Pipeline (`src/pipeline.c`):** `pipeline_start` is repeatedly reported as not inlinable. That is reasonable for a large initialization function containing queue setup, allocation paths, and thread creation.
- **Grep worker (`src/grep_worker.c`):** mixed results: some vectorized blocks and store sinking, but scan loops remain mostly unvectorized because they combine regex/fixed-string matching, batching, and cache state.
- **Queues (`src/spsc.c`, `src/spmc.c`):** small amount of vectorization and backoff inlining; atomics inherently limit stronger optimization.
- **IO and procfs:** few remarks overall; no notable missed opportunities.

## Conclusions

1. There is no compiler diagnostic indicating a correctness or portability problem in this GCC build.
2. The remark profile is dominated by expected inlining and vectorization misses in large, stateful, stdio-heavy functions.
3. GCC is already applying the most useful cheap transformations: helper inlining, `fprintf` simplification, store sinking, and occasional vectorization.
4. No source or build changes are justified by these remarks alone. Any TUI/grep optimization work should start from runtime profiles, not from the raw count of missed remarks.

## Reproducing

```sh
repo=/home/james/.local/src/iakobvs-workspace/find-and-replace
tmp=/tmp/far-gcc-remarks
make -C "$repo" CCACHE= BUILD_DIR="$tmp" \
  EXTRA_CFLAGS='-fopt-info-all' "$tmp/find-and-replace"
```

The raw output is archived in `docs/COMPILER_REMARKS.md`. Re-run it after source changes; this analysis is a snapshot tied to the current tree and compiler version.
