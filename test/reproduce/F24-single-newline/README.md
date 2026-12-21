# F24 - a lone newline is dropped in regex mode

## Finding

In regex mode `process_buffer_compute` strips the buffer's trailing newline
before running the regex, then re-adds a newline only when the buffer is
non-empty. When the input is exactly `"\n"` (and there is no match, or the match
produces an empty result), the buffer becomes empty and the newline is never
restored, so the output is empty instead of `"\n"`.

## Location

- `src/process.c:249-252` strips the trailing `\n` (`buf->data[buf->size - 1] = '\0'; --buf->size;`)
- `src/process.c:262-263` re-adds `\n` only `if (buf->size && ...)`

## Expected vs actual

| Input | Expected | Actual |
|---|---|---|
| `"\n"` | `"\n"` (1 byte) | `""` (0 bytes) |
| `"a\n"` | `"a\n"` (2 bytes) | `"a\n"` (2 bytes) |

The non-matching regex `x` is used, so no byte should change.

## Exact command

```sh
printf '\n' | ./find-and-replace x y -R -E | od -An -c
printf 'a\n' | ./find-and-replace x y -R -E | od -An -c
```

`test/reproduce/F24-single-newline/repro.sh` runs both and reports byte counts.

## Observed output

```
input "\n"      : input bytes=1 output bytes=0 exit=0 output=
input "a\n"     : input bytes=2 output bytes=2 exit=0 output=   a  \n
```

Exit status 0; no signal. Note the output is silently truncated, not an error.

## Root cause

The code assumes that after stripping the terminator there is still content, so
it can always append a newline back. For a buffer whose only byte is `\n`,
`--buf->size` makes it empty; the guard `buf->size &&` at `src/process.c:262`
then skips `jstr_pushback_j(buf, '\n')`. This happens even when the regex made
no change, so it is a data-loss bug, not just a cosmetic one.

## Reproducibility

Always. Deterministic, single-threaded buffer processing.

## Suggested fix direction (no code)

Remember whether the trailing newline was stripped (`had_nl`) and restore it
unconditionally (or preserve it around the regex call) instead of keying the
restore on the post-replacement length. Alternatively run the regex on the
full buffer with the newline included, matching the documented line-based
semantics.
