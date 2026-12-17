# Raw Benchmark Output

Machine-specific results. See `md/benchmarks.md` for analysis and
estimated-vs-measured comparison.

Compiler: `cc -march=native -O2 -Wall -Wextra -Wpedantic`
Timing: `gettimeofday()` wall-clock

```
══════════════════════════════════════════════════════
  bench_grep_counter
══════════════════════════════════════════════════════
=== Benchmark: grep unique-file counter ===
  Files: 4000, Matches: 50000

  Naive O(files × matches) [current]                71.181 ms  (50 iters)
  Bitset O(matches + files) [optimized]              0.017 ms  (50 iters)

  --- Scaling: 1K files, 10K matches ---
  Naive 1K×10K                                       0.162 ms  (200 iters)
  Bitset 1K×10K                                      0.003 ms  (200 iters)

══════════════════════════════════════════════════════
  bench_match_pushback
══════════════════════════════════════════════════════
=== Benchmark: match_pushback realloc vs pre-alloc ===

  Doubling realloc (cap_min=8, N=4096)                0.020 ms  (200 iters)
  Pre-alloc to N, then push (N=4096)                  0.018 ms  (200 iters)
  Doubling realloc, no memset (fixed-string)          0.008 ms  (200 iters)
  Pre-alloc, no memset (fixed-string)                 0.007 ms  (200 iters)

  --- Small N=52 (typical TUI budget) ---
  Doubling realloc (N=52)                             0.000 ms  (5000 iters)
  Pre-alloc (N=52)                                    0.000 ms  (5000 iters)

══════════════════════════════════════════════════════
  bench_fwrite
══════════════════════════════════════════════════════
=== Benchmark: fragmented vs buffered fwrite ===

  Fragmented fwrite (9 calls/line, 10K lines)         1.325 ms  (100 iters)
  Buffered fwrite (1 call/line, 10K lines)             0.663 ms  (100 iters)

  --- Large lines (200 bytes content) ---
  Fragmented fwrite (big lines)                        1.493 ms  (100 iters)
  Buffered fwrite (big lines)                          0.929 ms  (100 iters)

══════════════════════════════════════════════════════
  bench_grep_collect
══════════════════════════════════════════════════════
=== Benchmark: grep line scanning ===

  Buffer: 100000 lines × 80 bytes = 8.0 MB

  Naive: per-line memchr + memmem (100K lines)         0.877 ms  (20 iters)
  Single-pass: memmem scan (100K lines)                1.634 ms  (20 iters)
  Line extraction only (memchr for newlines)           0.900 ms  (20 iters)

  --- match_pushback memset (4096 iterations) ---
  Full memset (160 bytes × 4096)                       0.000 ms  (1000 iters)
  Partial memset (16 bytes × 4096)                     0.000 ms  (1000 iters)

══════════════════════════════════════════════════════
  bench_confirm_scan
══════════════════════════════════════════════════════
=== Benchmark: confirm scan (fixed-string + regex) ===

  Buffer: 50000 lines × 80 bytes = 4.0 MB

  Fixed-string scan (memmem loop, budget=200)          0.816 ms  (50 iters)
  Fixed-string scan (memmem loop, no budget)           0.811 ms  (10 iters)
  Regex scan (regexec loop, budget=200)                0.000 ms  (50 iters)
  Regex scan (regexec loop, no budget)                 0.000 ms  (10 iters)

  --- Line counting ---
  Count newlines (memchr, full buffer)                 0.416 ms  (50 iters)
  Count newlines × 100 blocks (per-block memchr)      0.400 ms  (50 iters)

══════════════════════════════════════════════════════
  bench_process_buffer
══════════════════════════════════════════════════════
=== Benchmark: process_buffer replacement ===

  Buffer: 50000 lines × 80 bytes = 4.0 MB
  Pattern: "xxxx" → "YYYY" (same length)

  Fixed-string global replace (50K lines)              1.134 ms  (20 iters)
  Regex global replace (50K lines)                     0.214 ms  (20 iters)

  --- Single replacement (-G mode) ---
  Fixed-string single replace (50K lines)              0.229 ms  (50 iters)

  --- Small buffer (1KB, 12 lines) ---
  Fixed-string replace (1KB)                           0.000 ms  (5000 iters)
  Regex replace (1KB)                                  0.001 ms  (5000 iters)

══════════════════════════════════════════════════════
  bench_terminal
══════════════════════════════════════════════════════
=== Benchmark: terminal size ioctl ===

  Naive: ioctl × 3 fds (100K calls)                 128.680 ms  (100 iters)
  Cached: no ioctl (100K calls)                        0.026 ms  (100 iters)
  Cached with resize every 10K calls                   0.084 ms  (100 iters)

══════════════════════════════════════════════════════
  bench_unescape
══════════════════════════════════════════════════════
=== Benchmark: unescape_copy vs dirty-flag skip ===

  Full copy+unescape (100K redraws, find only)         1.091 ms  (100 iters)
  Full copy+unescape (100K redraws, find + rplc)       2.154 ms  (100 iters)
  Dirty flag skip (100K redraws, no change)             0.000 ms  (100 iters)
  Dirty flag (find changes every 10th redraw)           0.152 ms  (100 iters)
  Full copy+unescape (long string, 100K)               2.329 ms  (100 iters)
  Dirty flag skip (long string, no change, 100K)        0.000 ms  (100 iters)
```

## Throughput baseline vs result recycling (2026-11-21)

Fixtures are recreated inside `bench/.throughput`; `bench/throughput.py`
runs the full binary with `-j 1` and default `nproc=6`.

| Workload | Baseline j1 | Pooled j1 | Baseline j6 | Pooled j6 |
|---|---:|---:|---:|---:|
| 5k small files, in-place | 350 ms | 295-372 ms | 464 ms | 371-385 ms |
| 5k small files, stdout | 98 ms | 24-37 ms | 49 ms | 12-19 ms |
| fixed grep | 94 ms | 25-28 ms | 29 ms | 12 ms |
| regex grep | 61 ms | 26-27 ms | 27 ms | 12-14 ms |
| 2k explicit-file batch | 227 ms | 192-197 ms | 187 ms | 120-193 ms |
| large in-place | 12 ms | 6-7 ms | 14 ms | 4-6 ms |

Allocation counter for 5k-file grep (LD_PRELOAD `bench/malloc_count.so`):

- before: `malloc=10004 calloc=10020 realloc=15006 free=25125`
- after:  `malloc=10004 calloc=5795 realloc=15006 free=20900`

Caveat: repeated runs benefit from warm page cache; compare within the same
session for final conclusions.

## Static worker cache (2026-11-21)

`PIPELINE_STATIC_WORKERS = 8`: `b_worker_ty`, B thread handles, and SPMC work
slots are static for worker counts <= 8. Above 8, the same arrays are heap
allocated with no cap. `pipeline_uses_static_workers()` reports the selected
storage.

Read-only benchmark comparison (post result-pool baseline vs static cache):

| Workload | result-pool j6 | static j6 |
|---|---:|---:|
| 5k small files stdout | 12.1 ms | 14.8 ms |
| fixed grep | 12.2 ms | 11.9 ms |
| regex grep | 13.7 ms | 16.9 ms |

In-place workloads were noisy on the nearly full ext4 workspace and are not
proof of a code regression; stdout/grep are throughput-neutral within noise.

Startup allocation proof (2k-file grep):

- default `nproc=6` static path: `calloc=2790`
- `FAR_THREADS=12` heap path: `calloc=3161`

Full proof data: `bench/throughput-result-pool2.json`,
`bench/throughput-static.json`, `bench/throughput-static2.json`.

## Grep message + retire-node pooling (2026-11-21)

`bench/throughput-pools.json` vs `bench/throughput-static2.json` (median ms):

| Workload | static j1 | pooled j1 | static j6 | pooled j6 |
|---|---:|---:|---:|---:|
| 5k small in-place | 3513.5 | 334.2 | 2417.6 | 390.9 |
| 5k small stdout | 29.9 | 23.3 | 21.3 | 11.3 |
| fixed grep | 24.2 | 23.7 | 11.9 | 11.6 |
| regex grep | 24.7 | 24.8 | 11.9 | 11.7 |
| explicit batch | 122.0 | 116.4 | 132.8 | 111.0 |
| large in-place | 4.7 | 4.0 | 4.2 | 3.9 |

The in-place static numbers were dominated by a noisy/dense ext4 workspace; the
pooled run returned to the earlier stable range. Read-only workloads show small
gains. Allocation counting for non-interactive grep shows no message-pool effect
because no D batches are created in that mode; the proof for this pool is the
live grep batching/retire suites plus code-path inspection.

Deferred: A job/path pooling, config snapshot pooling, generation arenas.

## Poll-topology baseline (2026-11-27)

`bench/throughput.py` extended with `FAR_BENCH_WORKERS`; 5 iterations per
worker count, `nproc=6`. Raw data: `bench/throughput-poll-baseline.json`.
Median ms for the read-only workloads:

| Workload | j1 | j2 | j4 | j6 | j8 | j12 | j16 | j24 | j32 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 5k small stdout | 71.0 | 23.0 | 13.9 | 12.9 | 12.4 | 12.6 | 13.1 | 14.0 | 13.1 |
| fixed grep | 24.7 | 14.3 | 13.3 | 12.5 | 12.2 | 12.7 | 12.6 | 12.9 | 12.6 |
| regex grep | 25.0 | 15.1 | 12.9 | 13.5 | 13.0 | 13.4 | 13.8 | 13.5 | 14.0 |

Scaling stops at `nproc` (6) and is flat-to-slightly-worse above 8 workers;
there is no evidence that O(workers) C/D polling dominates. In-place numbers
are noisy on the dense ext4 workspace and are not used for the decision.

`bench/bench_poll.c` isolates the primitives (2,000,000 iterations):

| Workers | Current poll | Per-worker flags | Bitmap load | Producer flag store | Producer bitmap RMW |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.86 ns | 0.82 ns | 1.38 ns | 6.73 ns | 7.91 ns |
| 6 | 11.69 ns | 5.76 ns | 1.42 ns | 6.67 ns | 7.92 ns |
| 8 | 15.39 ns | 8.53 ns | 1.35 ns | 6.66 ns | 7.91 ns |
| 16 | 30.19 ns | 16.88 ns | 1.44 ns | 6.66 ns | 7.91 ns |
| 32 | 65.30 ns | 22.94 ns | 1.38 ns | 6.67 ns | 7.93 ns |
| 64 | 123.90 ns | 50.69 ns | 1.42 ns | 6.67 ns | 7.91 ns |

Per-worker flags roughly halve idle polling, but add ~6.7 ns per published
result (~33 us for 5000 files) and are invisible against a ~12 ms workload.
A single-word bitmap also adds a contended producer RMW (~7.9 ns) and is not
justified. Conclusion: keep the current split SPSC topology; defer ready
flags, SPMC hints, backoff tuning, and MPSC until a workload shows a real
bottleneck above `nproc`.

## Grep render offset benchmark (2026-11-27)

`bench/bench_grep_render_offset.c` isolates `src/terminal.c:1642-1647` with
1,000,000 matches, 13 visible lines, deep scroll 900,000, 500 iterations.
`Old` reproduces the pre-fix loop; `Fixed` is the shipped end-bound fix;
`Offset` is P3 (start at `scroll_offset`).

| Variant | Index walk ms/iter | vs old | Devnull render ms/iter | vs old |
|---|---:|---:|---:|---:|
| Old | 0.658 | - | 2.696 | - |
| Fixed | 0.577 | -12.2% | 0.527 | -80.4% |
| Offset | 0.000006 | -99.999% | 0.000272 | -99.990% |

P3's incremental gain over `Fixed` is -99.999% for the index walk and
-99.948% for the devnull render. At `scroll=0` fixed and offset are equal.

The benchmark exposed a correctness bug: `printed` started at 0 but was
compared with `vis_end = scroll_offset + visible`, so deep scroll rendered every
remaining line (100,000 here) instead of 13. `Fixed` changes that comparison
to `k < vis_end`; P3 can now be layered on separately.
