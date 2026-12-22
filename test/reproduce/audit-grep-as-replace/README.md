# Audit A5 - `--grep` in the REPLACE position is used as the replacement

## Finding

`main` always treats `argv[2]` as REPLACE and starts flag parsing at
`argv[3]` (`for (i = 3; ...)`), even though a comment right above says that an
`argv[2]` starting with `-` is a flag, not REPLACE, so that grep/confirm can
omit REPLACE. As a result `find-and-replace foo --grep` never enables grep
mode: `--grep` becomes the replacement text and is printed as the output.

## Location

- `src/main.c:1022-1027` - comment plus unconditional `a.rplc = RPLC`
- `src/main.c:1035` - `for (i = 3; ARG; ++i)` skips `argv[2]` as a flag

## Expected vs actual

Input `foo\n` on stdin:

| Command | Expected | Actual |
|---|---|---|
| `find-and-replace foo --grep` | grep output (`1:foo`) | `--grep` |

The same flag placed after a REPLACE works: `find-and-replace foo bar --grep`
prints the highlighted `1:foo`.

## Exact command

```sh
./test/reproduce/audit-grep-as-replace/repro.sh
```

Exit 0 = reproduced.

## Observed output

```
output: --grep
REPRODUCED: '--grep' in the REPLACE position became the replacement instead of a flag
```

## Introducing commit

`a072823` (2026-08-21, `fix previews`) set `a.rplc = RPLC` unconditionally and
kept the loop starting at index 3; `fd2bccb` (2026-08-18, `grep: improve`)
documented the intended "argv[2] may be a flag" behavior. Neither subject
carries an `[AI]` tag.

## Fix direction

When `argv[2]` starts with `-` (and is a known long/short flag), do not use it
as REPLACE; start the flag/file loop at index 2 for that case. Parse FIND and
REPLACE in the same loop so the optional REPLACE is unambiguous.
