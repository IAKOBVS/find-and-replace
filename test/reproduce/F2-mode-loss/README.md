# F2 - in-place edit without a backup suffix loses the file mode

## Finding

`-i` with no suffix writes through `mkstemp` + `rename`, so the replacement
file keeps the `0600` mode of the temp file. The original mode, group, setuid
and setgid bits (and ACLs/xattrs) are lost. The backup path
(`io_write_inplace_backup`) passes the original mode to the write, so only the
no-suffix path is affected.

## Location

- `src/io.c:126` `io_write_inplace_temp`
- `src/io.c:133` `mkstemp(bak)` (creates the file `0600`)
- `src/io.c:140` `rename(bak, fname)` (replaces the original with the temp)
- Caller: `src/process.c:371` (and `src/process.c:530`)

## Expected vs actual

| | |
|---|---|
| Expected | after `-i`, the file keeps `2644` (setgid + rw-r--r--) |
| Actual | after `-i`, the file is `0600` |

The file content is correct (`hello world` -> `hi world`); only metadata is lost.

## Exact command

```sh
TD=$(mktemp -d); printf 'hello world\n' > "$TD/f"
chmod 0644 "$TD/f"; chmod g+s "$TD/f"
stat -c '%a before' "$TD/f"
./find-and-replace hello hi -i "$TD/f" </dev/null
stat -c '%a after' "$TD/f"
```

`test/reproduce/F2-mode-loss/repro.sh` wraps this with a temp dir and cleanup.

## Observed output

```
mode before=2644 after=600 exit=0
content after: hi world
```

Exit status 0 (the tool reports success). No signal.

## Root cause

`io_write_inplace_temp` creates the temp with `mkstemp` (always `0600`), writes
the data, and `rename`s it over the target. `rename` replaces the inode, so the
mode/owner/ACL/xattr metadata of the original inode is discarded. Nothing calls
`fchmod`/`fchown` on the temp before the rename, and the caller does not pass
`struct stat` into this path (unlike `io_write_inplace_backup`, which does).

## Reproducibility

Always. Deterministic, single file, no race.

## Suggested fix direction (no code)

Give `io_write_inplace_temp` the original `struct stat` (the caller already has
it) and apply the mode (and group where permitted) with `fchmod`/`fchown` on
`fd_tmp` before `close`/`rename`; consider copying xattrs/ACLs or falling back
to the backup-style write. Also `fsync` the temp and its directory before the
rename for durability.
