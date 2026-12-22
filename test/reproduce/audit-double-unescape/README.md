# Audit A4 - confirm TUI unescapes FIND/REPLACE a second time

## Finding

`main` unescapes FIND/REPLACE in place (`jstr_unescape_p`) and keeps
`raw_find`/`raw_rplc` aliases pointing at the already-unescaped bytes. The
interactive confirm mode seeds the TUI fields from those aliases, and the TUI
redraw unescapes the field contents again (`jstr_unescape_copy`). A backslash
escape therefore loses one level: `foo\\bar` (two backslashes on the command
line) becomes `foo\bar` after the first unescape and `foo<BS>ar` after the
second, so a pattern that matches the file in pass 1 shows 0 matches in the
preview and is not applied in pass 2.

## Location

- `src/main.c:1019-1020` - `raw_find` aliases `FIND` after `jstr_unescape_p`
- `src/main.c:805-810` - `run_confirm_mode` seeds `G.interactive_find_buf` from `raw_find`
- `src/terminal.c:2095-2096` - `jstr_unescape_copy(&G.find_plain, find_buf)` on redraw

## Expected vs actual

File contains `foo\bar`; run with FIND `foo\\bar`, REPLACE `X`, `-i -c`:

| | Preview | File after confirming |
|---|---|---|
| Expected | 1 match | `X\bar` |
| Actual | 0 matches | unchanged `foo\bar` |

## Exact command

```sh
./test/reproduce/audit-double-unescape/repro.sh
```

The script drives the TUI through `script(1)` (a pty), sends Enter and `y`,
and checks whether the file was rewritten. Exit 0 = reproduced.

## Observed output

```
TUI: Stats:    0 matches, 0 files
file after session:  f o o \ b a r \n
REPRODUCED: FIND 'foo\\bar' matched nothing and the file was left unchanged
```

## Introducing commit

`fbb255d` (2026-08-21, `improve allocation`) added the second unescape in the
TUI redraw; `213ae0f` (2026-08-16, `Add --grep mode, -q/--quiet, and '-' stdin
placeholder`) started seeding the fields from the already-unescaped `raw_find`.
Neither subject carries an `[AI]` tag.

## Fix direction

Unescape exactly once. Keep a true raw copy of `argv[1]`/`argv[2]` before
`jstr_unescape_p` (or stop unescaping in place), seed the TUI fields from that
raw text, and let the TUI perform the single unescape - or drop the TUI
unescape if the fields are already unescaped.
