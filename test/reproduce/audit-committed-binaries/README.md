# Audit A7 - compiled binaries are committed to the repository

## Finding

ELF executables are tracked in git and shipped in the tree:

- `tests/pty_drive`
- `tests/test_pty_drive`
- `tests/pipeline/tsan_stress`

The workspace rules say never to commit artifacts (ELF binaries). The current
test infrastructure does not use these: the harness builds the driver into
`test/build/support/pty_unit`-style paths from source
(`test/support/pty_drive.c`, `test/support/integration_harness.c:125-127`), so
the tracked binaries are stale legacy artifacts that still load from
`tests/`. Tracked files are not affected by `.gitignore`, so they keep showing
up in every clone and can drift from the sources they were built from.

## Location

`git ls-files` entries under `tests/` with the ELF magic `\x7fELF`, introduced
in `d6d100f` (tests/pty_drive, tests/test_pty_drive) and `4261498`
(tests/pipeline/tsan_stress).

## Expected vs actual

| | Tracked ELF binaries under `tests/` |
|---|---|
| Expected | 0 (built from source into ignored dirs) |
| Actual | 3 |

## Exact command

```sh
./test/reproduce/audit-committed-binaries/repro.sh
```

Exit 0 = reproduced.

## Observed output

```
tracked ELF binaries: 3
  tests/pipeline/tsan_stress
  tests/pty_drive
  tests/test_pty_drive
REPRODUCED: compiled binaries are committed and tracked in git
```

## Introducing commits

- `d6d100f` (2026-08-18, `tests: add`) - added `tests/pty_drive` and
  `tests/test_pty_drive`.
- `4261498` (2026-12-20, `tests: add fuzz, pty and pipeline drivers`) - added
  `tests/pipeline/tsan_stress`.

## Fix direction

`git rm --cached` the three binaries, add their paths to `.gitignore`, and
always build them from the tracked sources into an ignored directory (the
current harness already does this).
