# QUIRKS

Documentation of the intentionally-surprising, accidentally-surprising, and
non-obvious behaviors of the replacement engine (the jstring regex/fixed-string
replace loops) and of the `-c` confirm preview. All examples below were verified
against the current binary. Column comparisons use GNU sed 1:1 line semantics
and perl `-p` (per-line `s///`); the tool is buffer-oriented, so neither is an
exact reference.

## 1. Does the engine avoid zero-length matches?

**No — it guards against looping on them, but it counts them as real
replacements.**

In `jstr_internal_re_rplcn_backref_len_from_exec`
(`jstring/include/regex.h:668-797`) the global replacement loop:

- stops searching once `i.src_e >= end` (the loop condition, line 730), so a
  match at or past the end of the buffer is never reported — end-of-buffer
  zero-width matches are effectively skipped;
- advances the search cursor one byte after a zero-width match
  (`if (find_len == 0) ++i.src_e;`, lines 785-786), which prevents the infinite
  loop a zero-width match would otherwise cause.

But a zero-width match *inside* the buffer is a valid match and produces a
replacement. Two consequences follow:

1. **Line-end zero-width matches are counted.** A greedy match that ends right
   before a `\n` is followed by a zero-width match at that same position, so
   `-g` replaces twice per line.
2. **`^` matches after the final trailing `\n`.** A file ending in `\n` is
   treated as if it had one more (empty) line.

The fixed-string path (`jstr_rplcn_len_from_exec`, `jstring/include/replace.h:1003-1112`)
has none of this: it uses Two-Way `memmem`, cannot produce a zero-width match,
and returns 0 for an empty find (`replace.h:1017-1019`).

## 2. Engine behaviors

### 2.1 Zero-width matches at line ends

With `-Z` (REG_NEWLINE, the default) `.*` stops at `\n`, matches the line
content, and then matches empty right before the `\n`. `-g` counts both.

| command | input | tool | sed | perl |
|---|---|---|---|---|
| `find-and-replace '.*' 'd' -g` | `hello\n` | `dd\n` | `d\n` | `dd\n` |
| `find-and-replace 'x*' 'd' -g` | `xx\n` | `dd\n` | `d\n` | — |
| `find-and-replace '.*' 'd' -g` | `hello` (no NL) | `d\n` | `d` | `dd` |

A file *without* a trailing newline behaves differently from the same bytes
*with* one: the line-end zero-width match disappears once the `\n` is gone,
because the loop stops at end-of-buffer. `t_complex_greedy`
(`tests/process/complex.sh:55-56`) pins the two-replacement behavior (`XX`).

### 2.2 `^` after the final trailing newline (phantom empty line)

`jstr_internal_re_notbol_inloop` (`regex.h:149-155`) clears `REG_NOTBOL`
whenever the byte before the search cursor is `\n` — including after the final
`\n` of the buffer. So `^`-anchored patterns match a line that does not exist.

| command | input | tool | sed | perl |
|---|---|---|---|---|
| `find-and-replace '^' 'X' -g` | `a\n` | `Xa\nX\n` | `Xa\n` | `Xa\n` |
| `find-and-replace '^$' 'd' -g` | `a\n\nb\n` | `a\nd\nb\nd\n` | `a\nd\nb\n` | `a\nd\nb\n` |
| `find-and-replace '^.*$' 'd' -g` | `hello\nworld\n` | `d\nd\nd\n` | `d\nd\n` | `d\nd\n` |

`$` does **not** get a phantom end-of-buffer match: the loop stops at `end`, so
the end-of-buffer `$` is never reached (`find-and-replace '$' 'X' -g` on `a\n`
gives `aX\n`, matching sed). perl, by contrast, *does* insert at the very end
(`aX\nX`) — the tool diverges from perl here.

### 2.3 NOTBOL rules differ between first match and continuation

- First match (`regex.h:132-141`, `IS_NOTBOL`): `^` allowed at start-of-string
  or immediately after a `\n`.
- In-loop (`regex.h:149-155`, `IS_NOTBOL_INLOOP`): `^` allowed only if the byte
  before the cursor is `\n`.

This is why `^`-anchored patterns can match each line of a multi-line file, and
it is the mechanism behind the phantom-line behavior in 2.2.

### 2.4 Default `n=1`: first match in the whole buffer, not per line

The default is `n = 1` (regex or fixed), meaning only the **first** match in the
entire buffer is replaced. `-g` sets `n = SIZE_MAX` (all), `-G` sets `n = 1`
explicitly. This differs from sed, which replaces per line.

| command | input | tool output |
|---|---|---|
| `find-and-replace 'x[0-9]' 'X' -R` | `x1\nx2\n` | `X\nx2\n` |
| `find-and-replace 'x[0-9]' 'X' -Rg` | `x1\nx2\n` | `X\nX\n` |

### 2.5 `-z` vs `-Z`

- `-Z` (default, REG_NEWLINE): `.` does not match `\n`; anchors match at line
  boundaries. Produces the line-end zero-width artifacts in 2.1/2.2.
- `-z` (no REG_NEWLINE): `.` matches `\n`, so `.*` covers the entire buffer in
  one match. This avoids the `dd` artifact but means a whole-line pattern
  replaces the *whole file*: `find-and-replace '.*' 'd' -g -Rz` on
  `hello\nworld\n` gives `d\n`.
- Multiline find (explicit `\n` in the FIND string) works in both modes.

### 2.6 Empty find string is always a no-op

`process_buffer` short-circuits `find_len == 0` (process.c),
and the engine also guards against it. An empty FIND with `-g`, `-R`, or `-i`
changes nothing — unlike perl/sed, where an empty pattern inserts the
replacement everywhere.

### 2.7 Binary files are skipped, binary stdin is not

- Files: NUL bytes in the first 1 KiB cause the file to be skipped silently
  (`jstr_io_isbinary_atleast`, process.c). Pinned by
  `t_binary_skipped` (`tests/io/io.sh:73-79`).
- stdin: no binary check; NUL bytes are processed normally (pinned by
  `t_stdin_binary_content`, `tests/io/io.sh:81-86`).

### 2.8 Trailing newline normalization

`process_buffer` appends a `\n` to a non-empty buffer that does not end with
one, when capacity allows (process.c). In practice this means
stdout output and in-place files are always single-newline-terminated, even when
the input had no trailing newline. Inputs already ending in `\n` are never given
a second one.

### 2.9 Backrefs need `\\N`, not `\N`

FIND and REPLACE are unescaped before use (`jstr_unescapecpy_p`,
`jstring/include/string.h:1753`): `\b \f \n \r \t \v \ooo` are converted,
and *other* backslashes are removed (a trailing backslash is dropped). So in
REPLACE:

- `\1` is an octal escape and becomes byte `0x01` (control-A);
- `\\1` unescapes to `\1` and is a backref to group 1.

The interactive editor follows the same rule: its FIND/REPLACE fields seed from
the **raw** CLI args and are unescaped on use (Session 10), so escape sequences
typed into the editor behave like their command-line equivalents.

Verified with ERE `([a-z])b` on `ab ab\n`: replace `\\1` → `a ab\n`; replace
`\1` → `<0x01> ab\n`. Groups in BRE must be escaped (`\(`), which after
unescape requires passing `\\(` to the shell/tool; ERE groups are plain parens.

### 2.10 Replacement count bookkeeping

`-g` and `-G` are last-wins per pair; `-G` historically set `n=0` (no-op) and
was fixed to `n=1`. `-c` previews and edits use the same `G.n` value.

## 3. Preview behaviors (`-c`)

### 3.1 The preview is a mirror, not the engine

`confirm_scan_file` (confirm.c) does **not** call
`jstr_re_rplcn_backref_len_exec`; it re-implements the match scan so preview
positions equal what the engine will change:

- same `REG_NOTBOL` rule (confirm.c): `^` is allowed at
  offset 0 (start of buffer) and, when REG_NEWLINE is active, after any `\n`;
  everywhere else `REG_NOTBOL` is set;
- same zero-width advance (confirm.c): `++off` after an empty
  match;
- same `n == 1` early exit (confirm.c);
- same trailing-newline strip (confirm.c): like
  `process_buffer`, the final `\n` is excluded from the scanned region so regex
  matches (e.g. `.*`) behave identically to the real replacement.

Because it is a re-implementation, it can drift from the engine. The preview
tests in `tests/ui/confirm.sh` compare the result implied by the preview (`-`/`+`
lines stripped of color) against the file written after `y` to catch drift.

### 3.2 Output format is file:line:-prefixed old/new lines with fixed colors

- Every preview line is a `-` (removed) or `+` (replacement) line prefixed with
  `FNAME:LINE:`. There are no `---`/`+++` file headers and no `@@` hunk
  headers; the whole line (prefix included) is colored red for `-` and green
  for `+`.
- The `-` side uses the original file's line numbers; the `+` side numbers the
  *new* file, shifted by the net change of every previous block.
- Line counts follow GNU diff conventions: a trailing `\n` terminates the last
  line rather than starting a new one, and a change that empties the region
  prints an empty `-` line.
- Colors are emitted unconditionally: piping `-c` output preserves raw ESC
  codes; there is no `isatty()` gating.

### 3.3 Grouping into blocks

- All consecutive matches that lie on the same source line are merged into a
  single block (confirm.c), so each changed source line is
  shown as one old/new pair.
- The block spans the first changed line through the last changed line; a match
  that consumed its line's terminating `\n` ends the block there
  (`match_line_end`, confirm.c), so unchanged following lines never leak
  into a block.
- The replacement is assembled once per block (backrefs expanded through
  `G.rplc_buf`) and printed as the `+` side, so the preview always shows exactly
  what the second pass will write.

### 3.4 Confirmation semantics

- `-c` requires `-i` and at least one real file; stdin is rejected.
- `n` aborts with a non-zero exit and leaves files untouched; `y` applies the
  edit in a second pass from the in-memory copy (the file is read once).
- Files with no matches produce no preview and no prompt (`G.matches_found`).

## 4. Flag parsing quirks

- `-ir` is `-i` with backup suffix `r`, **not** `-i -r`. Split them.
- `-E` and `-I` imply `-R` (regex mode).
- `-g` = all (`n = SIZE_MAX`); `-G` = one (`n = 1`); default is one (2.4).
- Bare `--` ends flag parsing; flags placed *after* `--` are treated as
  filenames (POSIX behavior). Put flags before `--`.
- `--include` applies only during `-r` recursion; `--exclude` also applies to
  command-line files; `--include` on a command-line file has no effect. Both
  patterns are POSIX regexes matched against the basename (BRE by default;
  `-E`/`-I` cflags in effect at parse time apply), not globs.
- A bare `-` in FILES reads stdin at that point; it conflicts with `-i`, `-c`,
  and `-r`. Filenames starting with `-` (other than a bare `-`) are parsed as
  flags (use `--`).
- `-q`/`--quiet` suppresses the per-file stderr echo of `-i` and the matched
  lines of `--grep`; exit codes are unaffected.
- Single-character flags may be combined (`-RE` == `-R -E`).
- The `_j` wrapper variants (e.g. `jstr_re_rplcn_backref_len_exec_j`) take a
  `jstr_ty *` and operate on `data`/`size`/`capacity` directly, instead of the
  separate `(s, sz, cap)` triple; behavior is identical to the library entry
  points.

## 4.1 Grep mode

- `--grep` is read-only: it prints matching lines to stdout and does **not**
  replace. REPLACE is ignored. Exit codes: 0 = at least one match, 1 = no
  match, 2 = error (bad regex, invalid flag, `-i`/`-c` conflict, stat/traversal
  failure). `-q` still prints nothing but the exit code is unchanged.
- Named files get `FNAME:` prefixes; stdin prints lines bare. (Deliberate
  deviation from GNU grep, which omits the prefix for a single named file.)
- Matching is per line, so a regex can never span newlines (unlike replace).
  Empty fixed-string FIND matches every line (grep `''` semantics).
- Binary files are skipped silently (same detection as replace mode).
- `--grep` is incompatible with `-i` and `-c` (exit 2). `-q`, `-E`/`-I`,
  `-Z`/`-z`, `--include`/`--exclude`, and `-r` combine freely.


## 5. Summary of tool-vs-sed-vs-perl divergences

| case | tool | sed | perl | tool matches |
|---|---|---|---|---|
| `.*` → `d` `-g` on `hello\n` | `dd\n` | `d\n` | `dd\n` | perl |
| `^` → `X` `-g` on `a\n` | `Xa\nX\n` | `Xa\n` | `Xa\n` | neither (phantom) |
| `$` → `X` `-g` on `a\n` | `aX\n` | `aX\n` | `aX\nX` | sed |
| `^$` → `d` `-g` on `a\n\nb\n` | `a\nd\nb\nd\n` | `a\nd\nb\n` | `a\nd\nb\n` | neither (phantom) |
| default n (no `-g`) | first match in buffer | per line | per line | neither |
| empty FIND | no-op | inserts | inserts | neither |
