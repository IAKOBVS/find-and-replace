# Audit A1 - interactive TUI busy-loops on EOF/EIO from stdin

## Finding

`confirm_read_key` maps `read(STDIN_FILENO, ...) <= 0` to `KEY_NONE`, and both
interactive loops (`confirm_interactive_loop`, `grep_interactive_loop`) treat
`KEY_NONE` as "nothing happened" and `continue`. Once stdin is at EOF (or the
pty is hung up and reads return `EIO`), `read` returns immediately every
iteration, so the UI thread spins at 100% CPU forever instead of exiting.

## Location

- `src/terminal.c:831-833` - `if (nread <= 0) return KEY_NONE;`
- `src/terminal.c:1877` (grep loop) and `src/terminal.c:2231` (confirm loop) -
  `if (key == KEY_NONE) continue;`

## Expected vs actual

| Input | Expected | Actual |
|---|---|---|
| pty hangup (EOF/EIO on stdin) while the TUI waits for a key | TUI exits or reports an error | infinite `read() -> KEY_NONE -> continue` loop, ~100% CPU |

## Exact command

```sh
ulimit -c 0
./test/reproduce/audit-eof-spin/repro.sh
```

`repro.sh` compiles `eof_spin.c`, which runs `find-and-replace foo bar -i -c FILE`
on a pty (SIGHUP ignored in the child so the hangup is delivered as EOF/EIO to
`read` instead of killing the process), waits for the TUI, closes the master
side, and compares `/proc/<pid>/stat` CPU ticks over 0.5 s. Exit 0 = reproduced.

## Observed output

```
cpu ticks before=3 after=59 delta=56 child=running
REPRODUCED: busy loop on EOF/EIO (>=10 ticks of CPU in 0.5s)
```

56 ticks (0.56 s of CPU) in 0.5 s wall time after the hangup.

## Introducing commit

`3d03b6f` (google-labs-jules[bot], 2026-08-15) - `confirm: fix cursor row
positioning by eliminating terminal scroll on last field line`, which factored
`confirm_read_key` out with the `nread <= 0 -> KEY_NONE` mapping.

## Fix direction

Return a distinct `KEY_EOF` (or a negative/error key) when `read` returns 0 or
`-1` with `errno` not `EINTR`, and make both loops break out, restore the
terminal, and exit with an error. Keep `KEY_NONE` only for the intentional
`VTIME` timeout in `confirm_read_key_timeout`.
