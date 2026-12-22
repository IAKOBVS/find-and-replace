# Process-core fuzzing

`process_fuzz.c` is a libFuzzer harness for the pure `src/process.c` core:

- `process_buffer_compute` - fixed-string and regex replacement, including
  the trailing-newline invariant (`src/process.c:246-272`)
- `far_compile` - regex compilation and backreference validation, including
  the `\\` skipping and `\N > re_nsub` rejection (`src/process.c:827-872`)
- the FIND/REPLACE unescape path (`jstr_unescape_p`, selector bit 2)

It includes `src/process.c` directly (same pattern as the unit tests under
`test/unit/src_process/process/`) and links the remaining production objects
except `main.o`, so no production code is changed or duplicated by hand.

## Input layout

One selector byte, then up to three NUL-separated fields
(FIND, REPLACE, SUBJECT); missing fields are empty.

| Selector bit | Meaning |
|---|---|
| 0 | regex mode (else fixed string) |
| 1 | global (`n = SIZE_MAX`) instead of first-only |
| 2 | unescape FIND and REPLACE first |
| 3 | force a recompile on the second `far_compile` call |

## Run

```sh
./test/fuzz.sh --process [RUNS] [--coverage]
```

or directly:

```sh
test/fuzz/run_process.sh 20000
test/fuzz/run_process.sh 20000 --coverage
```

- `RUNS` defaults to 20000; the harness is capped at `-max_len=256`.
- Builds land in `test/build/fuzz/` (gitignored), never in the default build.
- `--coverage` builds with `--coverage` and prints `process.c` line/branch
  coverage from `llvm-cov gcov` (or `gcov`) after the run.
- The corpus under `corpus/process/` is seeded from the unit/integration
  cases (`process_buffer_compute`, backref mismatch, escape sequences).
  libFuzzer writes new units to `test/build/fuzz/corpus/`, not to the seeds.
