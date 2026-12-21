# F5 - backreference validation does not understand `\\`

## Finding

`far_compile` scans REPLACE for `\` followed by `1`-`9` and treats it as a
backreference, without accounting for the escape `\\`. So the template `\\1`
(an escaped backslash followed by a literal `1`, i.e. the literal text `\1`)
is reported as backreference 1:

- with a pattern that has no capture group it is rejected with an error;
- with a pattern that has one group it passes validation, but the engine then
  substitutes group 1 instead of emitting the literal `\1`.

## Location

- `src/process.c:830-837` validation loop (`if (rplc[idx] == '\\' && rplc[idx+1] >= '1' ...)`)
- `src/process.c:839` comparison against `G.regex.reg.re_nsub`
- `src/process.c:841` error message

## Expected vs actual

| Input | Expected | Actual |
|---|---|---|
| pattern `foo`, replace `\\1` | output `\1` (accepted) | error, exit 1 |
| pattern `(foo)`, replace `\\1` | output `\1` | output `foo` (group 1) |

## Exact command

```sh
printf 'foo\n' | ./find-and-replace foo '\\1' -R -E
printf 'foo\n' | ./find-and-replace '(foo)' '\\1' -R -E
```

(`-R` enables regex mode; `-E` selects ERE. In the shell, `'\\1'` is the two
bytes `\` `\` `1` given to REPLACE.)

`test/reproduce/F5-escaped-backref/repro.sh` runs both cases.

## Observed output

```
--- no capture group: pattern foo, replace \\1 ---
exit=1 stdout=stderr: find-and-replace error: Replace backreference \1 exceeds find capture groups (0)
--- one capture group: pattern (foo), replace \\1 ---
exit=0 stdout=   f   o   o  \n
stderr:
```

Exit 1 for the first case; no signal. Exit 0 for the second.

## Root cause

The validation loop advances `idx` by one extra when it sees `\` + digit, but it
never skips over an escaped backslash pair. For `\\1` the first `\` is followed
by `\` (not a digit), then the loop moves to the second `\`, whose next byte is
`1`, and records max_backref = 1. The same byte-level view is what the engine
uses, so `\\1` is interpreted as a backreference rather than the literal `\1`.

## Reproducibility

Always. Deterministic string processing, no threading or timing involved.

## Suggested fix direction (no code)

Make the scan escape-aware: when `rplc[idx] == '\\'`, consume the next byte as
part of the escape (so `\\` is skipped as a unit) and only treat `\<digit>` as a
backreference when the backslash itself is not escaped. Keep the check
consistent with however the replacement engine parses backreferences.
