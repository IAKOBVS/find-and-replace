# Pending Proposals — Awaiting User Decision

Status: **documentation only**. No source, test, or build files were changed for
these proposals. This file records the three items from the benchmark review so
they can be accepted, rejected, or amended as a group.

Context: benchmark results in `/tmp/opencode/far-bench/results.md`. Regex grep is
the one robust loss (GNU grep 3–5x faster, ~27x less aggregate CPU). The two
root causes are per-line `regexec` calls and ~13 colored buffer appends per
match; the proposals below address the first cause.

---

## 1. Whole-buffer regex scan (eliminate per-line `regexec`)

### Problem

The regex is compiled once (`far_compile`, `src/process.c:756-768`), but grep
then calls `jstr_re_search_len` / `regexec` **once per line** at three sites:

- `grep_scan_to_buf` — `src/process.c:49-91`, call at `:69`
- `grep_collect_file_n` — `src/process.c:119-171`, call at `:135`
- `scan_content` (Stage D) — `src/grep_worker.c:373-418`, call at `:392`

Each call restarts the engine on a single line. The 200 x 1024-line benchmark
fixture costs ~205,000 calls even though only ~25,766 lines match.

### Proposal

Add a shared match iterator (`grep_regex_iter_ty`,
`grep_regex_iter_init`/`grep_regex_iter_next`) in `src/process.c`, declared in
`include/process.h`, and switch the three sites to it. Take the compiled regex
as a parameter so it works with both `G.regex` (Stage B) and `C.regex`
(Stage D).

Algorithm:

1. `off = 0`; call `jstr_re_exec_len(&re, data + off, size - off, ...)` with
   `REG_STARTEND` and `jstr_internal_re_notbol(data, off, cflags)` so `^` cannot
   match mid-buffer (`/usr/local/include/jstr/regex.h:414-439`).
2. On match `[s, e)`, map to absolute offsets, derive line numbers with a
   monotonic `memchr` counter (O(bytes) total).
3. Advance `off` past the match; on zero-length match, jump to the next line
   start (default) or +1 byte (`-z`); stop on NOMATCH.
4. Dedupe by line number so a line with several matches is printed once.
5. Fixed-string grep switches to a parallel whole-buffer `jstr_memmem_exec`
   loop. No regex compilation is involved there.

The same whole-buffer loop already exists as a precedent in
`confirm_scan_regex_matches` (`src/ui.c:1115-1177`); that function stays
unchanged (different `n`/budget/backref semantics).

Expected effect: calls drop to ~1 per match (+1 terminating NOMATCH). Sparse
matches and no-match files improve most; a match on every line is roughly
neutral. Total bytes scanned do not change — this removes call overhead, not
big-O work.

### Correctness rules

- Default `-Z` (`REG_NEWLINE` set, `src/main.c:160,296-298`): `.` and `[^x]`
  cannot cross `\n`, so whole-buffer scanning is equivalent to per-line.
- Per-line fallback is retained only for patterns that could cross `\n`
  anyway: literal `\n`, `[[:space:]]`, `[[:cntrl:]]`.
- `REG_NOTBOL` is set from the preceding byte via `jstr_internal_re_notbol`.
- Empty FIND keeps existing grep semantics (match every line) and bypasses the
  iterator.

### Caution

The repo note claiming "regex per-line is already optimal / batching is 86%
slower" (`md/benchmarks.md:151`) is based on a broken microbenchmark:
`bench/bench_confirm_scan.c:117` compiles `"xxxx"`, which never matches, so the
reported `0.000 ms` measured a single NOMATCH call. Do not rely on it; measure
with a real `regexec` call counter.

### Decision requested

Approve implementing the iterator and switching all three sites, with the
per-line fallback for cross-line-capable patterns.

---

## 2. Reuse `-z` as opt-in cross-line grep

### Current behavior

`-z` clears `JSTR_RE_CF_NEWLINE` (`src/main.c:317-319`), which in replace mode
lets `.` match `\n`. In grep mode today it has effectively no effect because
each line is scanned separately, so a pattern containing `\n` never matches
(`QUIRKS.md:236`).

### Proposal

Derive cross-line mode directly from the existing flag state:
`cross_line = !(G.cflags & JSTR_RE_CF_NEWLINE)`. No new flag, no new global bit,
and no new `grep_cfg_ty` field is needed — D already compiles with
`C.cflags` (`src/grep_worker.c:139-147`), populated from `G.cflags`
(`src/terminal.c:1421`).

- Default (`-Z`): whole-buffer scan where safe; per-line fallback as in item 1.
- `-z`: whole-buffer scan with no fallback. Matches may span newlines for both
  regex and fixed-string FIND (Two-Way handles `\n` in FIND naturally).
- Update usage text (`src/main.c:76-79`), `QUIRKS.md:236`,
  `docs/ARCHITECTURE.md`, `docs/FUNCTION_INVENTORY.md`, and regenerate README.

### Output shape (decided: one record per overlapped line)

For a match `[s, e)` spanning lines L..M, emit one `grep_line_ty` per line,
each with its own `FILE:LINE:` prefix and the matched portion clipped to that
line. This preserves `grep_line_ty` (`include/common.h:88`), D batches
(`include/stage.h:74`), `grep_print_line` (`src/terminal.c:1090`), and TUI row
accounting without changes.

Clipping rule: `overlap = [max(s, line_start), min(e, line_end))`; zero-length
matches emit `match_len = 0` at the match point. Skip lines already emitted for
an earlier match.

### Tests to add (if approved)

`t_grep_z_multiline_fixed`, `t_grep_z_multiline_regex`,
`t_grep_z_dot_crosses_lines`, `t_grep_z_anchors_whole_buffer`,
`t_grep_default_no_cross_line` (exit 1), `t_grep_z_interactive`,
`t_grep_z_quiet_exit`, plus the existing empty-line/highlight regressions.

### Caveat

Under `-z`, a zero-length pattern such as `a*` on text with no `a` may cost one
call per byte (advancing +1 is required to preserve cross-line semantics). The
live TUI's match cap bounds output, not scanning. Document rather than fix.

### Decision requested

Confirm reusing `-z` for grep cross-line mode (rather than adding
`--multiline`), and confirm the one-record-per-overlapped-line output.

---

## 3. Interactive grep: Enter selects a line and prints it to stdout

### Finding: this is already implemented

The requested behavior exists today and was part of the original design
(`md/PLAN-SCROLL.md:26`: "Enter | Confirm changes (unchanged) | Print selected
line to stdout"):

- `grep_emit_selected()` (`src/terminal.c:1169-1184`) restores the terminal,
  writes `COLOR_RED FNAME COLOR_RESET : COLOR_GREEN LINE COLOR_RESET : content`,
  then returns.
- Key handling: `KEY_ENTER` at `src/terminal.c:1723-1734`; deferred until the
  scan is complete and no rescan is pending at `:1594-1602`; on success it sends
  the UI ack and returns `JSTR_RET_SUCC`.
- Selection navigation with Ctrl-J/K (same keys as the replace TUI):
  `src/terminal.c:1736-1743` and `:2066-2071`.
- Test `t_grep_interactive_multiline` (`tests/process/grep.sh:295-306`) sends
  Enter and asserts the selected line appears.

So no new feature work is required for the literal request. The open question
is which of the remaining gaps, if any, to address.

### Gaps / open behavior

1. **Enter exits the TUI after printing one line.** There is no way to select
   several lines in one session or keep browsing after printing.
2. **No test for a non-first selection.** The existing test always has
   `selected_line == 0`; Ctrl-J then Enter is untested.
3. **`-q` is not honored by `grep_emit_selected`.** Quiet suppresses ordinary
   grep output (`src/ui.c:254-257`) but Enter still prints. Intended or bug?
4. **Colored output only.** Enter output matches non-interactive colored grep;
   there is no plain-output option.
5. **Enter is deferred** until `end_requested`, `phase == GREP_UI_READY`, no
   rescan, and the 200 ms debounce has cleared. With zero matches Enter does
   nothing; Ctrl-D is the only exit (`t_grep_interactive_ctrl_d`).

### Options

| Option | Behavior | Cost |
|---|---|---|
| A — Document and test only (recommended) | Keep current semantics; add a Ctrl-J-then-Enter test and document the key in the grep TUI controls/help | Low |
| B — Stay open after Enter | Print selected line, keep TUI running; Ctrl-D/Esc becomes the explicit exit | Medium: redraw after terminal restore, re-enter raw mode, selection persistence |
| C — Multi-select | Space toggles selection; Enter prints all selected lines then exits | High: selection set, render state, cache/ownership, tests |

### Decision requested

Choose A, B, or C, and decide whether Enter output should honor `-q`.

---

## Decision checklist

| ID | Item | Recommended default | Status |
|---|---|---|---|
| 1 | Whole-buffer regex iterator + three call sites | Approve | Awaiting decision |
| 2 | `-z` for cross-line grep, one record per overlapped line | Approve | Awaiting decision |
| 3a | Interactive Enter behavior | Option A (already works; add test/docs) | Awaiting decision |
| 3b | Should Enter output honor `-q`? | Yes, for consistency | Awaiting decision |

## Verification once approved (not performed)

`make`; `tests/process/grep.sh`, `tests/pipeline/pipeline.sh`,
`tests/ui/confirm.sh`, `tests/main/flags.sh`; `make test FZ=50`; `make unit`;
`make doc-check`; `./test-all 1` (TSAN/ASAN); re-run
`/tmp/opencode/far-bench/drive.py` in one session for before/after grep_regex
medians plus a real `regexec` call count.
