# Audit F7 - writev loop: iovec underflow on a partial write with a zero-length second iovec

## Finding

`jstr_io_writefilefd_len` builds a two-element iovec (payload + optional
newline) and loops on `writev`. When the payload already ends in `\n` the second
iovec has length 0. A partial `writev` that leaves exactly one byte pending
takes the `left == 1` branch, which does `++iop; --iol` and points at the
zero-length iovec. Two zero-progress `writev` calls later `iol` underflows to
`-1` and `writev` fails with `EINVAL`, so the loop does **not** spin forever on
this path - but `iop` has already walked past the two-element array (an
out-of-bounds pointer is formed) and the error is reported as a bogus write
failure.

The genuine infinite loop is the `left > 1` branch when `writev` returns 0: no
bytes are subtracted from `iov[0].iov_len`, so the same request is retried
forever (the writev analogue of the "plain `write` returning 0 loops forever"
noted in F7).

## Location

- jstring `include/io.h:257-293` - `jstr_io_writefilefd_len` writev loop
  (`include/io.h:295-312` in the installed `/usr/local/include/jstr/io.h`,
  which matches the workspace checkout).
- Reached from find-and-replace through the in-place output path:
  - `src/io.c:138` - `io_write_inplace_temp` -> `jstr_io_writefilefd_len_j`
  - `src/io.c:99` - `io_write_inplace_backup` -> `jstr_io_writefile_len_j`

## Expected vs actual

| Input | Expected | Actual |
|---|---|---|
| `-i` write, buffer ends in `\n`, `writev` returns a partial leaving 1 byte, second iovec len 0 | complete the remaining byte, or fail cleanly | two zero-length `writev` calls, then `iol == -1` -> `EINVAL`; temp-file write reported as failed |
| `-i` write, `writev` returns 0 while bytes are still pending | error or bounded retry | infinite loop at 100% CPU |

## Exact command

```sh
./test/reproduce/audit-writev-spin/repro.sh
```

`repro.sh` compiles `writev_fault.c` into an `LD_PRELOAD` shim and runs
`find-and-replace hello world -i FILE` three times: unmodified (control), with
the partial-write fault, and with the zero-byte fault. It exits 0 when the
zero-byte spin is reproduced.

## Harness

`writev_fault.c` interposes `writev(2)` via `dlsym(RTLD_NEXT, "writev")`:

- default: the first two-iovec `writev` with `iov[0].iov_len > 1` and
  `iov[1].iov_len == 0` is replaced by a real partial write of
  `iov[0].iov_len - 1` bytes;
- `WRITEV_FAULT_ZERO=1`: every pending `writev` returns 0 instead of writing.

The fault only applies to `fd > 2` so it hits the temp/output file, not
stdout/stderr.

## Observed output

```
control (no preload): ok (world)
partial writev, second iovec len 0: no hang (rc=1)
writev-fault: injected partial write 5 of 6 (second iovec len 0)
writev-fault: zero-progress writev #1 (iovcnt=1)
src/io.c:139:io_write_inplace_temp(): errno (22): Invalid argument: Can't write replacements to temp file (...)
zero-byte writev, second iovec len 0: HANG (reproduced)
```

`strace -f -e trace=writev` on the partial-write run:

```
writev(3, [{iov_base="world", iov_len=5}], 1) = 5
writev(3, [{iov_base="", iov_len=0}], 1) = 0
writev(3, [], 0)                 = 0
writev(3, 0x..., 18446744073709551615) = -1 EINVAL (Invalid argument)
```

The last `iovcnt` is `(size_t)-1`, i.e. the `int iol` is `-1`; the iovec pointer
is already two elements past the array. The zero-byte run is stopped by
`timeout 5` (exit 124), not by the program.

## Fix direction

- Treat `write_sz == 0` as an error (or retry with backoff) instead of looping.
- Never `++iop; --iol` past the end of the iovec array: advance only when
  `iov[0].iov_len == 0` and a next iovec exists.
