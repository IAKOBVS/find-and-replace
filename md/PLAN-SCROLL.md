# Plan: Scrollable Preview + Grep TUI

## Overview

Add Ctrl-J/Ctrl-K scrolling to the confirm mode preview, and a full grep TUI
(like ripgrep + fzf) where matching lines are browsable and Enter prints the
selected line. A visual marker (inverse video) highlights the current selection.

## Current State

- Ctrl-J/K in insert mode navigate fields (identical to Tab/Shift-Tab).
- In normal mode, j/k also navigate fields (vim.c).
- The confirm TUI preview renders diff blocks top-down, capped at
  `max_preview_lines`. No scrolling, no selection.
- Grep mode (`--grep`) has no TUI — it prints matching lines directly to
  stdout and exits.

## Key Bindings After Change

| Key | Confirm mode | Grep TUI |
|---|---|---|
| Ctrl-J / Down | Scroll preview down | Scroll match list down |
| Ctrl-K / Up | Scroll preview up | Scroll match list up |
| Tab | Next field | Next field |
| Shift-Tab | Prev field | Prev field |
| Enter | Confirm changes (unchanged) | Print selected line to stdout |
| Ctrl-C / Ctrl-D | Abort (unchanged) | Exit without printing |

Field navigation still works via Tab/Shift-Tab and Up/Down arrows in both
modes. Ctrl-J/K are repurposed from field navigation to preview scrolling.

## Data Structures

### common.h — new types and global fields

```c
/* A single matching line collected for the grep TUI. */
typedef struct grep_line_ty {
    const char *fname;      /* pointer into file_ty.fname (stable across scan) */
    size_t fname_len;
    size_t line_num;        /* 1-based line number in the file */
    const char *content;    /* start of line in file content buffer */
    size_t content_len;     /* bytes until trailing \n or end of file */
} grep_line_ty;

typedef struct grep_lines_ty {
    size_t cap;
    size_t size;
    grep_line_ty *data;
} grep_lines_ty;
```

New fields in `global_ty`:

```c
    /* Scroll state for the interactive preview. */
    size_t scroll_offset;   /* index of the first visible preview line (0-based) */
    size_t selected_line;   /* index of the currently selected line */
    size_t total_lines;     /* total number of lines in the full preview */
    /* Grep TUI match collection (no budget limit). */
    grep_lines_ty grep_lines;
```

`scroll_offset` and `selected_line` are reset to 0 whenever the scan results
change (find pattern edit, include/exclude edit, field filter edit).

### confirm.h — no new keys needed

Existing `KEY_CTRL_J` / `KEY_CTRL_K` are reused.

## Grep TUI

### New function: `grep_interactive_loop` (confirm.c)

Called from `main.c` when `--grep` + `isatty(STDOUT_FILENO)`. Collects ALL
matching lines (no budget) into `G.grep_lines`, then runs an interactive loop
with a scrollable preview.

**Fields** (3 fields, not 7):
- FILES (filename substring filter)
- INCLUDE (basename regex include)
- EXCLUDE (basename regex exclude)

No FIND/REPLACE/FLAGS/BACKUP — the search pattern is fixed from the CLI.

**Layout:**
```
-- [INSERT] --
  Stats: 42 matches, 3 files
  Files:   
  Include: 
  Exclude: 
---
> src/main.c:42:matching line content
  src/main.c:87:another matching line
  src/main.c:91:yet another match
  ...
```

The `>` marker (or inverse video highlight) marks the selected line. The
preview scrolls with Ctrl-J/K. Enter prints the selected line to stdout in
`fname:line:content` format (colored, same as non-interactive grep) and exits 0.

**Scan flow:**
1. Compile find pattern and include/exclude regexes.
2. Iterate `G.files`, for each file call `grep_collect_file` which scans
   line-by-line (same logic as `grep_scan_file`) but pushes results into
   `G.grep_lines` instead of printing.
3. After scan, render the preview window.

**Re-scan:** When FILES/INCLUDE/EXCLUDE fields are edited (detected via
`field_affects_recompile` or the Files filter), reset `G.grep_lines.size = 0`
and re-run the scan. `scroll_offset` and `selected_line` reset to 0.

### New function: `grep_collect_file` (process.c)

Same line-based scanning as `grep_scan_file` but pushes matches into
`G.grep_lines`:

```c
void grep_collect_file(const jstr_ty *buf, const char *fname,
                       size_t fname_len);
```

Stores `fname`, `fname_len`, 1-based `line_num`, pointer to line start, and
line length (bytes until `\n` or end). No budget — collects every match.

Prototype in `process.h`.

## Confirm Mode Scrolling

### Modifications to `confirm_interactive_loop` (confirm.c)

New local variables:
```c
size_t scroll_offset = 0;   /* persisted across redraws via G or local */
size_t selected_line = 0;
```

These are reset to 0 when `needs_recompile` is set (find/include/exclude
changed) or when the files filter changes.

**Ctrl-J handler** (currently navigates to next field):
```c
case KEY_CTRL_J:
    if (selected_line + 1 < total_lines) {
        selected_line++;
        if (selected_line >= scroll_offset + max_preview_lines)
            scroll_offset = selected_line - max_preview_lines + 1;
        needs_redraw = 1;
    }
    break;
```

**Ctrl-K handler:**
```c
case KEY_CTRL_K:
    if (selected_line > 0) {
        selected_line--;
        if (selected_line < scroll_offset)
            scroll_offset = selected_line;
        needs_redraw = 1;
    }
    break;
```

Tab/Shift-Tab/Up/Down remain field navigation (unchanged).

**Enter** still confirms changes — the scroll is purely navigational in
confirm mode.

### Modifications to `print_diff_lines` (confirm.c)

Add scroll-aware rendering:

```c
/* Skip lines before the scroll offset. */
if (term_initialized && G.scroll_offset > 0 &&
    G.preview_lines_printed < G.scroll_offset) {
    G.preview_lines_printed++;
    /* still need to advance line counter but don't write to stdout */
    p = nl + 1;
    continue;
}
```

For the selected line, wrap content in inverse video:
```c
int is_selected = (term_initialized &&
                   G.preview_lines_printed == G.selected_line);
if (is_selected)
    (void)jstr_io_fwrite("\x1b[7m", 1, 4, stdout);
/* ... render line as usual ... */
if (is_selected)
    (void)jstr_io_fwrite("\x1b[27m", 1, 4, stdout);
```

Stop condition changes from `>= max_preview_lines` to
`>= scroll_offset + max_preview_lines`.

### Total line count

After the scan loop completes, `G.preview_lines_printed` holds the total
number of lines that would have been rendered (without the budget cap). This
value needs to be captured BEFORE the scroll-aware rendering pass, so we need
a two-pass approach or a separate counter:

**Approach: two counters.** Add `G.total_preview_lines` that counts ALL lines
the scan would produce (no budget cap). This is computed during the scan by
continuing to count after the budget is hit (just incrementing a counter, not
collecting matches). Used to clamp `selected_line` and display scroll position.

Actually simpler: run the scan with budget as before. `G.preview_full` tells us
if there are more. After rendering, `G.preview_lines_printed` holds the
visible lines count. If `!G.preview_full`, this is the total. If
`G.preview_full`, the total is unknown but > `preview_lines_printed`. For
scrolling purposes, cap `selected_line` at `preview_lines_printed - 1` when
`!G.preview_full`, and allow scrolling past when `G.preview_full` (the user
can scroll into the omitted region, but nothing renders there).

**Simplest approach:** After the scan loop, `total_lines = G.preview_lines_printed`
(the lines that were actually collected and would render). The budget already
limits collection, so this is the upper bound. Scrolling works within this
range. If `G.preview_full`, show "N+ lines" in stats.

## main.c Routing

### Grep + tty

Add to `main()` after the file loop:

```c
if ((G.mode & MODE_GREP) && isatty(STDOUT_FILENO) && isatty(STDIN_FILENO)) {
    grep_interactive_loop(&a, &t);
    cleanup();
    return G.grep_matched ? EXIT_SUCCESS : EXIT_FAILURE;
}
```

`grep_interactive_loop` handles alt-screen, scan, TUI loop, and prints the
selected line on Enter.

### Grep + no tty

Unchanged — `grep_scan_file` prints directly.

## Grep Non-Interactive Behavior Unchanged

When stdout is not a tty (piped), `--grep` behaves exactly as before: prints
matching lines to stdout, exits 0/1/2. No TUI, no scrolling.

## Tests

### tests/grep.sh — new tests

| Test | What it covers |
|---|---|
| `t_grep_interactive_scroll` | Open grep TUI, Ctrl-J/K scroll, verify selection moves |
| `t_grep_interactive_enter` | Open grep TUI, scroll to a line, Enter → verify printed line |
| `t_grep_interactive_no_match` | Grep TUI with no matches → stats show 0 |
| `t_grep_interactive_exclude` | Edit Exclude field → verify filtered results |
| `t_grep_interactive_ctrl_d` | Ctrl-D exits without printing |

### tests/confirm.sh — new tests

| Test | What it covers |
|---|---|
| `t_confirm_interactive_scroll_down` | Ctrl-J scrolls preview, verify selection marker |
| `t_confirm_interactive_scroll_up` | Ctrl-K scrolls back up |
| `t_confirm_interactive_scroll_reset` | Edit find → scroll resets to top |
| `t_confirm_interactive_scroll_marker` | Verify inverse video on selected line |

## Files Changed

| File | Changes |
|---|---|
| `common.h` | `grep_line_ty`, `grep_lines_ty`, new `global_ty` fields |
| `confirm.h` | `grep_interactive_loop` prototype |
| `confirm.c` | `grep_interactive_loop`, modify `confirm_interactive_loop` (Ctrl-J/K scroll), modify `print_diff_lines` (scroll offset + selection marker) |
| `process.h` | `grep_collect_file` prototype |
| `process.c` | `grep_collect_file` function |
| `main.c` | Route grep+tty to TUI |
| `tests/grep.sh` | 5 new grep TUI tests |
| `tests/confirm.sh` | 4 new scroll tests |

## Implementation Order

1. **Data structures** — `common.h` types and global fields
2. **grep_collect_file** — `process.c` + `process.h`
3. **print_diff_lines scroll** — modify for scroll offset + selection marker
4. **confirm_interactive_loop scroll** — Ctrl-J/K handlers, scroll state
5. **grep_interactive_loop** — full grep TUI in `confirm.c`
6. **main.c routing** — grep+tty → TUI
7. **Tests** — all new tests
8. **Verify** — `./compile && ./test`
