# Audit A2 - invalid motion after a vim operator falls through and executes

## Finding

When a vim operator is pending (`d`/`c`), `vim_handle_key` handles only
`d w b 0 $` (and `c` for change). Any other key clears the pending operator but
then falls through to the normal-mode `switch` and is executed as a standalone
command. In vim/nvim an invalid motion cancels the operator; here `dx` deletes a
character, `di` enters insert mode, `dj` changes fields, etc.

## Location

`src/vim.c:276-376` - operator block; on no match control reaches the
`switch (c)` at `src/vim.c:378` (e.g. `case 'x'` at `:458`).

## Expected vs actual

Buffer `abc`, cursor 1, normal mode, keys `d` then `x`:

| | Buffer |
|---|---|
| nvim | `abc` (operator cancelled) |
| find-and-replace | `ac` (`x` executed) |

## Exact command

```sh
ulimit -c 0
./test/reproduce/audit-vim-op-fallthrough/repro.sh
```

`repro.sh` compiles `vim_op.c` together with the unmodified `src/vim.c` and
drives `vim_handle_key('d', ...)` then `vim_handle_key('x', ...)`.
Exit 0 = reproduced.

## Observed output

```
after 'd' then 'x': buffer="ac" size=2 cursor=1
REPRODUCED: invalid motion 'x' was executed after 'd'
```

## Introducing commit

`c6ee880` (google-labs-jules[bot], 2026-08-14) - `Add Vim motions and fix
Normal mode deletion in interactive confirm TUI`.

## Fix direction

After an operator is pending, consume the next key unconditionally: handle the
supported motions, and for anything else return without falling through (the
operator is cancelled). Only keys that are never valid motions should reach the
normal-mode switch, and only when no operator was pending.
