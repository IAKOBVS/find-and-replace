# Standalone reproductions

Each directory demonstrates one finding from section 6 of
`projects/IMPROVEMENT-PLAN.md`: a `README.md` with the analysis and a
`repro.sh` that exits 0 when the bug reproduces, 1 when it does not.

```sh
./test/reproduce/F2-mode-loss/repro.sh
```

`PROG` overrides the binary under test (default: `./find-and-replace` in the
repo root). The scripts are self-contained: they create their own temp
directory and clean it up on exit.

| ID | Directory | Finding |
|---|---|---|
| F2 | `F2-mode-loss/` | `-i` without a backup suffix rewrites the file as `0600`, dropping the original mode/group/setuid |
| F5 | `F5-escaped-backref/` | a literal `\1` in REPLACE (template `\\1`) is rejected with no group, or treated as group 1 |
| F24 | `F24-single-newline/` | a buffer containing only `"\n"` loses the newline in regex mode |

F4 is not reproducible from the CLI: `-j ULONG_MAX` reaches the overflow guard
in `pipeline_start`, but the CLI only sees the startup error and exits; the
bug (the guard returns -1 while leaving `pipe_life == PIPE_STARTING`) is only
observable by calling `pipeline_start()` again in the same process.
