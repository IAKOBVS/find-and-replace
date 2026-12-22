# Audit A6 - unknown long options are silently ignored

## Finding

`parse_long_flag` handles `--include`, `--exclude`, `--grep`, `--quiet`,
`--version` and bare `--`, then returns 1 ("handled") for anything else.
An unknown long option such as `--bogus` is therefore dropped without an
error, and the run continues as if it had not been given. Unknown short
flags (`-Q`) are rejected with an error and the usage text.

## Location

`src/main.c:436` - final `return 1;` in `parse_long_flag`.

## Expected vs actual

`abc\n` in FILE, run `find-and-replace a b --bogus FILE`:

| | Exit | stdout |
|---|---|---|
| Expected (like `-Q`) | non-zero, error + usage | nothing |
| Actual | 0 | `bbc` (the substitution ran) |

## Exact command

```sh
./test/reproduce/audit-unknown-long-option/repro.sh
```

Exit 0 = reproduced.

## Observed output

```
exit=0 stdout=bbc stderr=
REPRODUCED: --bogus was silently ignored and the file was still processed
```

## Introducing commit

`a83f8c9` (google-labs-jules[bot], 2026-08-18) - `refactor: abstract
functionality into modular helper functions`.

## Fix direction

In the unknown-option fallthrough, print an error naming the option and the
usage (as `parse_single_flags` does for `-Q`), then `exit(err_exit_code())`.
