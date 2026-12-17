# PLAN-IMPROVE.md — potential improvements

Planning document for the `find-and-replace` CLI. Each item notes the current
state, the change proposed, and where the code lives. Priorities are P1
(correctness), P2 (test coverage), P3 (portability), P4 (features), P5
(cleanup), matching the order used in AGENTS.md.

Status snapshot: 13 suites / 265 deterministic tests, 95.9% line coverage,
99.2% branch coverage, progressive PASS/FAIL test output, `DO_FREE 0` cleanup
pattern, 7-field confirm TUI with vim editing.

## P1 — correctness

1. **Integer overflow in `jstr_rplcn_len_from_exec` (jstring `replace.h:1079`).**
   `new_size = *sz + changed * (rplc_len - find_len)` can overflow `size_t` for
   a global replacement on a large file. Fix in the library: saturating check
   before the multiply, or return the error sentinel. Add a regression test in
   `lib/jstring/tests/test-replace-edge.c` (e.g. a huge `-g` replacement count).
2. **`init_defaults()` not idempotent** (`main.c:136`). `G.cflags |= NEWLINE`
   and `G.n = 1` assume a fresh global; calling it twice would mis-set state.
   It is called once today; make it reset all fields explicitly so a second
   call is safe (or document that it must run exactly once).
3. **`G.eflags` is always zero** (`common.h` field, passed to `jstr_re_exec`).
   There is no CLI way to set it. Consider a `-e`/`--eflags` flag, or remove the
   field if nothing needs it (dead state).
4. **`-r` traversal stops on the first error.** `jstr_io_ftw` propagates a
   failing `callback_file` and aborts the whole walk. Consider accumulating
   errors and continuing, then reporting the count at the end (matches how `grep
   -r` behaves on permission errors).

## P2 — test coverage

5. **`wait -n` jobserver.** POSIX `wait` blocks until the whole batch finishes;
   `wait -n` would start the next test the instant one slot frees. Blocked by
   the `/bin/sh` shebang — would require bash. `tests/lib.sh` `run_tests`.
6. **`-F` on regex metacharacters** (`.`, `*`, `[`) — verify fixed-string mode
   treats them literally (`.` already covered; add `*`/`[`).
7. **`-G` on a mid-file occurrence** with `-i` backup — verify single
   replacement lands on the first occurrence, not the last.
8. **Large-file stress** (multi-MB input, `-g` with long replace) under the
   integer-overflow fix, plus a throughput smoke test (P3 microbench).

## P3 — portability / build

9. **Explicit `#include <string.h>` / `<unistd.h>`** in every TU instead of
   relying on transitive includes from `<jstr/jstr.h>`.
10. **Static link jstring** (`libjstr.a`) so `LD_LIBRARY_PATH` is unnecessary at
    runtime; or add `-Wl,-rpath,$DIR/lib/jstring/build/lib` to `./compile`.
11. **`JSTR_USE_UNLOCKED_IO_READ`** — `fread_unlocked` is glibc-only; verify or
    `#ifdef` the fallback for musl/BSD.
12. **Sync `build/include/` with `include/`** — the build copy headers are
    snapshots; add a regeneration step to `./compile` or a check in `./setup`.

## P4 — features

13. **`-` as stdin placeholder in the file list** — `find-and-replace foo bar
    f1 - f2` reads stdin between files (conflicts with in-place modes; reject
    `-i`/`-c` when `-` appears).
14. **`-q`/`--quiet`** — suppress the per-file stderr name echo in in-place
    mode and non-fatal messages; useful for scripting.
15. **Colored `-c` diff output outside a tty** — currently colors are emitted
    unconditionally; gate on `isatty(STDOUT_FILENO)` or add `--color=auto`.
16. **Grep mode** — see the dedicated plan below.

## P5 — cleanup

17. **`#if 0` binary-detection block in `files.c`** (`exttype` + `ft_ty`) — dead
    code; remove or re-enable behind a flag. NUL-byte sniffing in `process.c`
    (`BINARY_SCAN_SIZE`) is the live equivalent.
18. **`argv` strings mutated by `jstr_unescape_p`** (`main.c:232-233`) — the
    unescaped FIND/REPLACE are visible in `ps`. Cosmetic; would need strdup'd
    copies.

---

# New feature plan: grep mode (read-only, no replace)

Add a mode that behaves like `grep`/`grep -n`: print the lines that match FIND
and exit with grep-style status codes, without replacing anything and without
modifying files.

## Semantics

- **Flag:** `--grep` (long-only; all useful single letters are taken:
  `-g` global, `-G` first-occurrence, `-l` print-changed-filenames, `-c`
  confirm, `-i` in-place, `-r` recursive, `-F`/`-R` find type, `-E`/`-I`/`-Z`/
  `-z` regex flags, `-v`/`-h`).
- **Read-only guarantee:** `--grep` is mutually exclusive with `-i`, `-iSUFFIX`
  and `-c`. If any is present, error out at parse time. Files are only ever
  opened for reading.
- **Output format** (defaults to plain grep): matching line printed to stdout.
  With multiple files (or `-r`), prefix `FNAME:`. Add `-n`-style line numbers
  via an option, e.g. `--grep-lines` or reuse the confirm `-c` prefix format
  `FNAME:LINE:content` behind a flag. A `--grep-only-matching` (`-o`-like)
  option prints just the match ranges.
- **Exit codes (grep convention):** `0` = at least one match; `1` = no matches;
  `2` = error (bad regex, unreadable file, flag conflict). This is a deliberate
  departure from the current always-`0`-on-success behavior, so it must be
  documented and tested.
- **Flags that carry over:** `-F`/`-R` (find type), `-E`/`-I`/`-Z`/`-z`
  (regex cflags), `-r` (recursion), `--include`/`--exclude` (basename
  filters), and the `-c`-style `file:line:` coloring helpers. `-g`/`-G` and
  the REPLACE argument become meaningless (no replacement happens); the usage
  string should note that REPLACE is ignored in grep mode (or reject the
  positional REPLACE arg — decide below).

## Design decisions

1. **REPLACE argument:** grep has no replace string. Two options:
   (a) accept and ignore `argv[2]` (keeps the CLI shape identical, grep mode is
   just a flag), or (b) require `--grep` as the single flag with FIND as the
   only positional (`find-and-replace --grep FIND [FILES]...`). Option (a) is
   simpler and less surprising given the existing argument layout; recommend
   (a) with the usage string documenting that REPLACE is unused in grep mode.
2. **Where the scan lives:** `confirm_scan_file` (`confirm.c:468`) already
   walks files collecting `G.matches` with per-line grouping and
   `line_counter_ty` for O(size) line addressing. Grep mode needs the same
   match scan but a different printer (plain lines, not `-`/`+` diff blocks).
   Extract the match-collection loop from `confirm_scan_file` into a shared
   helper (e.g. `collect_matches(buf, find, find_len, ...)`) used by both the
   confirm preview and grep mode; add a `grep_scan_file` that prints matching
   lines. `G.matches`/`G.new_buf` reuse applies.
3. **Process flow:** a new mode bit `MODE_GREP` plus `G.grep_match_count` (for
   the exit code). In `main.c`, grep mode skips the in-place/stdin branches:
   `process_file` → new `grep_file` path (read + `grep_scan_file`, no
   `process_buffer` edit). Recursion/ftw, `--include`/`--exclude` and the
   basename matching all work unchanged because they sit above `process_file`.
4. **Empty FIND:** grep mode should reject an empty FIND (matches every line,
   useless) or accept it and print all lines (plain `grep ''` behavior).
   Recommend matching `grep`: empty pattern matches every line.
5. **Binary files:** reuse the existing NUL-sniff skip (`BINARY_SCAN_SIZE`),
   but consider printing a `FNAME: binary file matches` line like GNU grep
   (grep-mode only; confirm/in-place keep the silent skip).

## New tests (tests/grep.sh, new 14th suite)

- `t_grep_stdin` — stdin input, exit 0, matched line printed.
- `t_grep_no_match_exit_1` — exit code 1, no output.
- `t_grep_exit_2_bad_regex` — `-R` with an invalid pattern → exit 2.
- `t_grep_conflict_i` / `t_grep_conflict_c` / `t_grep_conflict_ibak` — flag
  conflicts rejected.
- `t_grep_recursive` — `-r` with `--include`/`--exclude` filtering.
- `t_grep_regex_flags` — `-R -E -I` combinations, anchors `-Z`/`-z`.
- `t_grep_line_numbers` — `FNAME:LINE:` prefix with multi-file input.
- `t_grep_only_matching` — `-o`-style output.
- `t_grep_empty_find` — empty FIND prints all lines (grep-compatible).
- `t_grep_empty_input` — empty input → exit 1.
- `t_grep_backref_irrelevant` — replace backrefs ignored; no crash when
  REPLACE contains `\1` with no groups.
- `t_grep_binary` — NUL-containing file skipped (or `binary file matches`).
- Update `tests/run.sh` suite list to include `grep`, and `AGENTS.md` counts.

## Build-up order

1. Extract `collect_matches` from `confirm_scan_file` (no behavior change; run
   confirm suite to prove byte-identical output).
2. Add `MODE_GREP`, `grep_scan_file`, flag parsing + conflict checks; write
   failing tests first (TDD) for exit codes and conflicts.
3. Wire recursion + filters; add line-number/only-matching options.
4. Update `usage` string + `./generate-readme`; document in README/QUIRKS.
5. Full verification: `./test 1`, `./coverage` (expect grep to add a few
   covered lines), mypy.
