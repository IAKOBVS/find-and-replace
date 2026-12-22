# F9 - invalid Include/Exclude regex silently ignored in the grep TUI

## Finding

`cfg_accept` (`src/grep_worker.c:156-159`) compiles the Include/Exclude
patterns and only sets `have_inc`/`have_exc` on success. An invalid regex
therefore leaves the filter off with no message: the TUI silently drops the
filter the user typed (matches jump back to the unfiltered set) instead of
surfacing an error and keeping the last valid filter.

## Expected vs actual

Launch `--grep` on a tree, focus the INCLUDE field, type `[`:

| | Error shown | Applied filter |
|---|---|---|
| Expected | `Invalid Include regex: ...` | last valid filter kept |
| Actual (before fix) | nothing | filter silently dropped |

## Reproduction

```sh
./test/reproduce/F9-grep-invalid-filter/repro.sh
```

Requires the pty driver at `test/build/support/pty_drive` (built by
`python3 build.py build`). Exit 0 = reproduced (no error surfaced).

## Observed output (before fix)

```
Stats:    1 matches, 1 files
Stats:    0 matches, 0 files
Stats:    1 matches, 1 files
REPRODUCED: no error surfaced for the invalid Include regex
```

## Fix

`grep_interactive_loop` validates the filter fields before publishing a new
grep configuration (`grep_check_filter` in `src/terminal.c`). On an invalid
regex it prints a red `Invalid <name> regex: ...` line and does not send the
configuration, so D keeps the last valid filter.

## Introducing commit

`73be313` ("refactor: make implicit states explicit") introduced the
`have_inc`/`have_exc` D-local state that only enables a filter when its
regex compiles, with no error path back to the UI.
