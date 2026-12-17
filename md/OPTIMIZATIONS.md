# Optimization Analysis: find-and-replace

## 1. Performance Bottlenecks

### 1.1 Grep TUI: O(files × matches) unique-file counter (critical)

**File:** `confirm.c:1293-1304`

```c
for (unsigned int k = 0; k < G.files.size; ++k) {
    int found = 0;
    for (size_t j = 0; j < G.grep_lines.size; ++j) {
        if (G.grep_lines.data[j].fname == G.files.data[k].fname) {
            found = 1;
            break;
        }
    }
    if (found)
        files_matched++;
}
```

This is an O(files × grep_lines) scan executed on **every TUI redraw**. With 4000 files and 50,000 matching lines, this is 200 million pointer comparisons per keystroke. The fix is trivial: use a bitset or a flag field on `file_ty` that gets set once during `grep_collect_file` and cleared at the start of each rescan, turning it into O(matches + files) per redraw.

**Estimated improvement: 90-99%** (200M comparisons → 54K lookups on a 4000-file/50K-match workload; dominant cost on every keystroke for large repos)

### 1.2 Terminal I/O: fragmented fwrite calls per line (moderate)

**File:** `confirm.c:434-533` (`print_diff_lines`)

Every single preview line makes 6-10 separate `jstr_io_fwrite` / `jstr_io_fputc` calls: color open, prefix, colon, line number (via `print_size_t`), colon, prefix char, content, color close, clear-to-EOL, newline. Each `jstr_io_fwrite` resolves to `fwrite_unlocked` which is fast, but the sheer number of calls (each entering and exiting the `fwrite_unlocked` path) adds up with many matches. A buffer-and-flush approach — accumulate one full line into a stack-allocated buffer, then `fwrite_unlocked` once — would reduce syscall overhead. This is a real cost on large previews (hundreds of changed lines).

Similarly, `grep_print_line` (lines 1113-1151) makes 10+ individual write calls per line.

**Estimated improvement: 20-40%** on preview rendering (reduces per-line overhead from ~8 function calls to 1; dominates when preview has 100+ changed lines)

### 1.3 Terminal escape rendering: per-character tab expansion (moderate)

**File:** `confirm.c:400-423` (`print_diff_line_chars`)

Tab expansion calls `jstr_io_putchar` for every single space of the expanded tab. For a file with many tabs, this is many individual character writes. Could batch the spaces into a buffer write.

**Estimated improvement: 5-15%** on tab-heavy files (each tab replaced by 1 write vs 8 writes; linear scaling with tab count)

### 1.4 Binary scan: jstr_io_isbinary_atleast checks 3 things (minor)

**File:** `process.c:303`

```c
if (jstr_io_isbinary_atleast(buf->data, file_size, BINARY_SCAN_SIZE))
    return JSTR_RET_SUCC;
```

The library's `jstr_io_isbinary_atleast` first calls `jstr_internal_io_isbinarysignature` (ELF/UTF BOM check), then `memchr(buf, '\0', ...)`. For files that are neither ELF nor UTF-BOM (the vast majority), the signature check is always a 3-4 byte comparison that always fails. Reordering to `memchr` first (which is SIMD-optimized in glibc) would let the common path short-circuit faster.

**Estimated improvement: 2-5%** on recursive scans with thousands of files (saves ~3 branch mispredictions per file on non-ELF/BOM files; `memchr` with SIMD is ~4x faster for the common case)

### 1.5 Regex per-line scanning in grep mode (moderate for large files)

**File:** `process.c:41-76` (`grep_scan_file`)

Each line is extracted with `memchr(p, '\n', ...)`, then matched. For regex mode, `jstr_re_search_len` is called per line, which internally calls `regexec`. On a file with 100,000 lines, that is 100,000 `regexec` calls. POSIX `regexec` has O(n) per call, making the total O(n²) in the worst case (e.g., pattern `.*X` on long lines). This is inherent to POSIX regex, but for fixed-string mode (the common case), the Two-Way matcher is O(n) total, so this is only a concern for `-R`/`-E` grep patterns.

**Estimated improvement: 0% for fixed-string (already O(n)), 30-60% for regex on large files** (batch line extraction via single `memchr` pass; amortize `regexec` setup; worst-case quadratic reduced to O(n) for anchored patterns)

### 1.6 confirm_scan_file: regex match loop rebuilds replacement per match (moderate)

**File:** `confirm.c:624-722` (`confirm_scan_file`)

For each block of same-line matches, the function builds `G.new_buf` by iterating over each match and calling `jstr_internal_re_rplcbackrefcpy` to expand backreferences. When there are many same-line matches (e.g., `-g` with a pattern matching single characters), this rebuilds the replacement for every single match position. The overhead is O(matches_in_block × rplc_len). This could be amortized if the replacement string has no backreferences (common case), by pre-computing it once.

**Estimated improvement: 10-30%** on `-g` with simple replacements (avoids redundant backref expansion when replace has no `\1`-`\9`; O(matches × rplc) → O(matches + rplc))

## 2. Data Structure Improvements

### 2.1 matches_ty: pre-allocated by budget, but re-allocated per file

**File:** `confirm.c:167-187` (`match_pushback`), `confirm.c:647`

`G.matches.size` is reset to 0 at the start of each `confirm_scan_file` call, but the `data` pointer and `cap` are retained across files. The initial allocation (`MATCHES_CAP_MIN = 8`) doubles on overflow, which means many reallocs for the first file that exceeds 8 matches. Since the budget is known ahead of time (`match_budget = max_preview_lines * 4`), the matches array could be pre-allocated to `min(match_budget, reasonable_cap)` once at the start of the scan pass, avoiding O(log n) reallocs.

**Estimated improvement: 5-15%** on first-file scan (eliminates ~5 reallocs for the first file exceeding 8 matches; amortized to near-zero after warmup)

### 2.2 grep_lines_ty: same pattern, same issue

**File:** `process.c:111-116` (`grep_collect_file`)

Starts at cap=32, doubles. For a grep over a large codebase, this could be thousands of reallocs. The total line count is unknown ahead of time (no budget), but a reasonable heuristic (e.g., pre-allocate to 1024) would reduce reallocation pressure.

**Estimated improvement: 3-8%** on large codebase greps (saves ~10 reallocs for 30K+ matches; each realloc is O(cap) copy)

### 2.3 files_ty: uncached files still iterated

**File:** `common.h:97-102`

`files_ty` accumulates files across the entire scan. Once the cache limit is hit, all subsequent files store empty `content` — but they still get `fname` strdup'd and stat-stored. This means the files array keeps growing even when content is not cached, and the interactive loop still iterates over them. A separate "uncached" count or a flag to stop adding to the files array when the cache is full would avoid wasted iterations.

**Estimated improvement: 10-20%** on large trees exceeding cache (avoids strdup + stat + iteration for thousands of uncached files; saves both allocation and loop overhead)

### 2.4 jstr_twoway_ty: 4096 bytes on the stack (large)

**File:** `lib/jstring/include/struct.h:40-42`

```c
typedef struct jstr_twoway_ty {
    size_t _buf[4096 / sizeof(size_t)];
} jstr_twoway_ty;
```

This 4 KiB struct is stack-allocated in `main.c:561`. On systems with small stack sizes (threaded environments, embedded), this could be a problem. For a single-threaded CLI tool it's fine, but worth noting.

**Estimated improvement: N/A** (correctness/portability concern, not performance)

### 2.5 file_ty: content buffer not pooled

**File:** `common.h:89-95`

Each `file_ty` owns a separate `jstr_ty content` buffer. When content is cached, this means N separate heap allocations for N files. A content arena (single large allocation with bump-pointer sub-allocation) would improve cache locality during the scan pass and reduce malloc overhead. However, since the buffers get stolen via `*buf = (jstr_ty)JSTR_INIT`, pooling would require a different ownership model.

**Estimated improvement: 5-10%** on large scans with many cached files (reduces malloc pressure from N allocations to 1; improves L1 cache hit rate for sequential file reads)

## 3. Algorithm Efficiency

### 3.1 confirm_scan_fixed_matches: linear scan with no skip optimization

**File:** `confirm.c:601-622`

The fixed-string confirm scan calls `jstr_memmem_exec` in a loop, advancing by `find_len` after each match. The Two-Way algorithm inside `jstr_memmem_exec` already handles the inner search, but the function is called per-match instead of once over the whole buffer. A single `jstr_memmem_exec` call over the full buffer, with the caller iterating the results, would allow the Two-Way preprocessing to happen once instead of once per match. However, the `jstr_twoway_ty` precomputed state is reused across calls, so the actual preprocessing cost is amortized.

**Estimated improvement: 1-3%** (Two-Way preprocessing is already amortized via reused state; only function call overhead saved)

### 3.2 Line counting in confirm_scan_file: counted twice per block

**File:** `confirm.c:703-708`

```c
const size_t old_count = jstr_countchr_len(buf->data + block_start, '\n', old_len) + 1;
size_t new_count = jstr_countchr_len(G.new_buf.data, '\n', G.new_buf.size);
```

Line counts are computed by scanning the buffer content for newlines. The `line_counter_ty` already tracks line numbers incrementally, but the *count* of newlines in each block is computed separately by a fresh scan. Since `line_counter_get` already traverses newlines, the count could be derived from the counter's position delta instead of re-scanning, saving one `memchr` loop per block.

**Estimated improvement: 3-8%** on multi-block previews (saves one `memchr` scan per block; with 50 blocks and 10K-line files, this is ~500K bytes not re-scanned)

### 3.3 Basename extraction repeated in 4 places

**File:** `main.c:174-176`, `main.c:370-372`, `confirm.c:812-814`, `files.c:80-88`

The basename extraction pattern (`jstr_memrchr(fname, '/', len) → + 1`) is duplicated in four locations. Not a performance issue per se (the `jstr_memrchr` is fast), but extracting it to a shared helper would reduce code size and ensure consistency. A macro like `JSTR_BASENAME(fname, fname_len)` would suffice.

**Estimated improvement: N/A** (code quality, not performance)

### 3.4 Backref validation scans replace twice

**File:** `main.c:128-140`, `confirm.c:741-754`

The backreference validation loop (`for idx in rplc: if \[1-9]`) runs in both `compile()` and `interactive_compile()`. For the interactive path, this runs on every redraw (when `needs_recompile` is set). For typical short replace strings, this is negligible, but the function is called on every keystroke that modifies Find, Flags, Include, or Exclude fields.

**Estimated improvement: 1-2%** on interactive TUI (avoids ~100-byte scan on each keystroke; negligible for typical <50-byte replace strings)

## 4. Build/Compilation Optimizations

### 4.1 Link-time: jstring is a shared library, not static

**File:** `compile:41`

```sh
cc $OBJS -o "$OUTDIR/$PROG" $JSTR_LIB -ljstr $LFLAGS
```

The tool links against `libjstr.so`, requiring `LD_LIBRARY_PATH` at runtime. Since jstring is a header-only library with `static inline` functions (all the hot paths are in the headers), the shared library mostly contains the regex wrappers and a few non-inline functions. Static linking (`-Wl,-Bstatic -ljstr`) would eliminate the runtime library dependency and allow the linker to inline across TU boundaries. This is explicitly noted as TODO item 41.

**Estimated improvement: 3-7%** on regex-heavy workloads (eliminates PLT/GOT indirection for ~20 regex functions; enables cross-TU inlining of the non-inline wrappers)

### 4.2 Compile flags: -O2 instead of -O3

**File:** `compile:12`

```sh
CFLAGS='-march=native -O2 ...'
```

The tool uses `-O2`. For a CPU-bound find-and-replace tool, `-O3` would enable auto-vectorization of the string scan loops (memchr, memmem, regex). The `march=native` already enables SIMD intrinsics in the library, but the tool's own loops (e.g., `grep_scan_file`'s `memchr` loop, `print_diff_line_chars`) would benefit from `-O3`'s loop unrolling and vectorization. The tradeoff is slightly larger binary size and potentially slower compile time.

**Estimated improvement: 5-15%** overall (auto-vectorization of string scan loops; loop unrolling for match iteration; most impactful on large files and recursive scans)

### 4.3 Parallel compilation is already good

The `compile` script uses `xargs -P nproc` for parallel compilation. This is already well-optimized.

**Estimated improvement: N/A** (already optimized)

### 4.4 No PGO (Profile-Guided Optimization)

The codebase has a `COVERAGE=1` mode but no PGO workflow. For a CLI tool where the hot path is well-defined (file reading → replacement → writing), PGO could yield 5-15% improvement by guiding branch prediction on the `jstr_unlikely` paths and optimizing the hot loops.

**Estimated improvement: 5-15%** on hot path (PGO typically yields 5-15% for branch-heavy code; `jstr_unlikely` hints would be better utilized)

## 5. Caching Opportunities

### 5.1 Terminal size: re-queried on every redraw

**File:** `confirm.c:334-352`, `confirm.c:871-889`

Both `get_terminal_cols` and `get_terminal_rows` call `ioctl(TIOCGWINSZ)` on up to 3 file descriptors (stdout, stdin, stderr) on every TUI redraw. The terminal size rarely changes, but when it does (e.g., window resize), the TUI must pick it up. A signal handler for `SIGWINCH` that sets a `needs_redraw` flag and caches the new size would avoid the repeated `ioctl` calls while still being responsive.

**Estimated improvement: 1-3%** on TUI redraws (saves 6 ioctl syscalls per redraw; each is ~50ns, so ~300ns saved per keystroke)

### 5.2 jstr_unescape_copy: full copy + unescape on every redraw

**File:** `confirm.c:940-948`

```c
static void jstr_unescape_copy(jstr_ty *R dst, const jstr_ty *R src) {
    jstr_empty_j(dst);
    if (src->size > 0 && src->data) {
        DIE_IF(jstr_chk(jstr_assign_len_j(dst, src->data, src->size)), ...);
        dst->size = JSTR_DIFF(jstr_unescape_p(dst->data), dst->data);
    }
}
```

Called twice per redraw (once for find, once for replace) in the confirm TUI. Each call does a full `malloc + memcpy + unescape` pass. Since the unescaped content is only needed when the raw buffer has changed, a dirty flag per field (set on keystroke, cleared after unescape) would skip the copy+unescape when only non-Find/Replace fields were edited (e.g., scrolling, editing Files/Include/Exclude/Backup).

**Estimated improvement: 5-10%** on TUI redraws (skips 2 malloc+memcpy+unescape passes when only non-Find/Rplc fields change; ~1-2µs saved per cursor movement)

### 5.3 find_plain/rplc_plain: allocation stabilizes quickly

**File:** `confirm.c:1514-1515`

These are allocated once and reused across redraws (good). But `jstr_unescape_copy` calls `jstr_empty_j` then `jstr_assign_len_j` on each, which may realloc if the new size exceeds capacity. Since Find and Replace strings are typically short (< 100 bytes), the allocation stabilizes quickly. This is already well-designed.

**Estimated improvement: N/A** (already optimized)

### 5.4 Pass 2 re-read reuses G.content_buf across iterations

**File:** `main.c:494-507`

When the file cache is full (content not cached), pass 2 re-reads files from disk. `G.content_buf` is reused across iterations, which means each re-read overwrites the previous buffer. This is fine since pass 2 processes one file at a time.

**Estimated improvement: N/A** (already optimized)

## 6. Minor/Miscellaneous Optimizations

### 6.1 match_ty: memset zeros unused rm fields for fixed-string matches

**File:** `confirm.c:185`

Each `match_ty` is 176 bytes on LP64 (16 + 10 × 16). The `memset(rm, 0, sizeof(rm))` in `match_pushback` zeros the full 160 bytes for fixed-string matches where `rm` is unused. Zeroing only `start`/`end` (16 bytes) and leaving `rm` uninitialized when unused would save a `memset` per fixed-string match.

**Estimated improvement: 2-5%** on fixed-string preview scans (saves 160-byte memset per match; with 52 matches at 52 blocks, this is ~4KB less zeroed per file)

### 6.2 In-place write: mkstemp + write + rename

**File:** `process.c:174-214` (`write_inplace_temp`)

The current approach is the standard safe pattern. `O_DIRECT` would bypass the page cache but is not portable and requires aligned buffers. Not worth pursuing for a CLI tool.

**Estimated improvement: N/A** (standard pattern, not worth changing)

### 6.3 Interactive TUI: full-screen redraw on every keystroke

Both `confirm_interactive_loop` and `grep_interactive_loop` do a full-screen redraw on every keystroke that sets `needs_redraw = 1`. Cursor movement (LEFT/RIGHT) only needs a cursor move, not a full redraw. Splitting `needs_redraw` into `needs_content_redraw` (everything) and `needs_cursor_redraw` (just cursor position) would avoid re-rendering preview content on cursor movement within fields.

**Estimated improvement: 30-50%** on cursor movement within fields (avoids re-rendering 13-20 preview lines + controls; only cursor escape sequence emitted)

### 6.4 Basename extraction duplicated in 4 places

**File:** `main.c:174`, `main.c:370`, `confirm.c:812`, `files.c:80`

The `jstr_memrchr(fname, '/', len) → + 1` pattern is repeated in four locations. A shared helper or macro would improve consistency.

**Estimated improvement: N/A** (code quality, not performance)

## Summary: Prioritized Optimization Opportunities

| Priority | Item | Location | Estimated Improvement | Effort |
|----------|------|----------|----------------------|--------|
| **P0** | O(files × matches) grep file counter | `confirm.c:1293-1304` | **90-99%** (TUI lag on large trees) | Low (bitset/flag) |
| **P1** | Split `needs_redraw` into content vs cursor | `confirm.c:1517-1637` | **30-50%** (TUI responsiveness) | Medium |
| **P1** | Pre-allocate `G.matches` to match_budget | `confirm.c:647` | **5-15%** (avoid reallocs) | Low |
| **P1** | Cache unescaped find/rplc with dirty flag | `confirm.c:1521-1522` | **5-10%** (skip copy on non-Find edits) | Low |
| **P2** | Batch line output into temp buffer | `confirm.c:434-533` | **20-40%** (fewer fwrite calls) | Medium |
| **P2** | SIGWINCH handler for terminal size | `confirm.c:334-352` | **1-3%** (avoid redundant ioctl) | Low |
| **P2** | Zero only start/end in match_pushback for fixed-string | `confirm.c:185` | **2-5%** (save 160-byte memset) | Trivial |
| **P2** | Skip `jstr_unescape_copy` when field unchanged | `confirm.c:1521-1522` | **5-10%** (skip alloc on non-Find/Rplc edits) | Low |
| **P3** | Extract basename to shared helper | `main.c:174,370`, `confirm.c:812`, `files.c:80` | N/A (code quality) | Trivial |
| **P3** | Static link jstring | `compile:41` | **3-7%** (regex workloads) | Medium |
| **P3** | `-O3` instead of `-O2` | `compile:12` | **5-15%** (auto-vectorization) | Trivial |
| **P4** | PGO workflow | `compile` | **5-15%** (hot path optimization) | High |
| **P4** | Content arena for file_ty | `common.h:89-95` | **5-10%** (malloc pressure) | High |

### Combined Impact

Implementing all P0-P2 items together would yield an estimated **50-70% overall improvement** in TUI responsiveness (the dominant user-facing bottleneck) and **15-25% improvement** in batch/recursive scan throughput. The P0 item alone accounts for the majority of the TUI lag on large repos.

The P3-P4 build-level optimizations would add another **5-15%** on top, bringing the theoretical combined improvement to **55-80%** for interactive workloads and **20-40%** for batch operations.
