## Fix status

Converted to explicit enums: output mode, vim state, terminal lifecycle,
pipeline lifecycle, CLI parser phase, confirm phase, grep UI phase, root phase,
cache-entry state, key-parser ESC/CSI states, and retire ownership.

The following items from this audit have been fixed: output mode bit leak,
grep FILES field rescan, confirm FLAGS `l` leak, grep control-message generation
filtering, vim pending operator across field changes, ESC follow-byte handling,
and grep STOP shutdown wait. Grep UI phase, root phase, output mode, vim
state, terminal/pipeline lifecycle, CLI parser phase, confirm phase, cache
entry state, key parser state, and retire ownership are now explicit enums.

The remaining items are latent hazards, design fragilities, or intentional
quirks as described below.

# Implicit state machines

This document records an audit of implicit state machines in the application.
It is descriptive: no code was changed as part of the audit. The intended
architecture is specified in `docs/ARCHITECTURE.md`; this document identifies
where behavior is still encoded in conditionals and scattered flags.

All line references are relative to the repository root.

## Ranked summary

| Rank | State machine | Risk | Recommendation |
|---:|---|---|---|
| 1 | Grep UI phase + `ui_cmd`/`ui_ack` protocol | **Critical** | Explicit FSM + typed request/reply |
| 2 | Grep generation filtering of control messages | **Critical** | Separate data gen from control liveness |
| 3 | `-i` / backup output mode bits | **High** | Replace bits with enum |
| 4 | Grep FILES field edit/rescan | **High** | Split field metadata; rescan on FILES |
| 5 | Shutdown ordering C vs D | **High** | Explicit lifecycle enum; join C before D |
| 6 | Runtime `-j` state | **High** | Remove dead mutation or move startup |
| 7 | Confirm TUI FLAGS `l` leak | Medium-high | Full config reset on recompile |
| 8 | B worker send-failure path | Medium-high | Ensure `jobs_done`/`finish_worker` on all exits |
| 9 | `(current_root, epoch)` dual load | Medium | Publish as one snapshot |
| 10 | Grep TUI booleans | Medium-high | Replace with phase enum |
| 11 | Vim operator state | Medium | Collapse into one enum; reset on field change |
| 12 | Key parser ESC/CSI | Medium | Explicit parser FSM with bounded reads |
| 13 | Terminal raw-mode lifecycle | Medium | 3-state lifecycle + single finalize helper |
| 14 | Confirm pass phase bit | Medium | Move phase onto root |
| 15 | SPMC close/ticket states | Medium | Explicit slot FSM; fix close path |
| 16 | D cache cached/uncached | Medium | Explicit cache-entry state + re-stat |
| 17 | Include/exclude cflags parse order | Medium | Compile after full parse |
| 18 | File batching / end-of-flags | Low-medium | Keep conditionals, name parser state |
| 19 | Retire ownership | Low-medium | Explicit ownership enum |
| 20 | Confirm preview scratch state | Low | Context struct with reset |

---

## 1. Grep UI phase + UI command/ack protocol

### States

- `LIVE_SCAN`
- `END_PENDING_EOS`
- `FULL_RESCAN`
- `READY`
- `QUIT_PENDING`

Orthogonal flags: `needs_rescan`, `rescanning`, `pending_enter`, `quit`, `grep_gen`.

### Transitions

- Phase locals: `src/terminal.c:1337-1352`
- `FAR_UI_ROOT` resets only `scan_active/end_requested`: `src/terminal.c:1364-1368`
- `FAR_UI_END` only sets `full_mode` when `!scan_active`: `src/terminal.c:1369-1376`
- `FAR_GREP_EOS` clears `scan_active`: `src/terminal.c:1406-1410`
- `FAR_GREP_DONE` clears `rescanning`: `src/terminal.c:1411-1413`
- Debounced rescan: `src/terminal.c:1447-1448`, `1460-1474`
- `ui_ack` producers: `src/terminal.c:1409`, `1433`, `1442`, `1571`, `2142`, `2150`
- Consumers: `src/pipeline.c:939`, `996`

### Problems

- `ui_cmd`/`ui_ack` have multiple producers and consumers.
- `FAR_UI_END` can be consumed by either `grep_interactive_loop` or
  `terminal_ui_thread`.
- Main’s progress depends on UI acks that can be emitted only after user input.
- `quit && scan_active` spins until EOS: `src/terminal.c:1431-1437`.

### Recommendation

**Make explicit.** Use a single UI command consumer and typed request/reply
objects with request IDs. Replace the booleans with one `grep_ui_phase` enum.

---

## 2. Grep generation filtering of control messages

### States

- C generation: `grep_gen`
- D generation: `C.gen`
- Batch generation: `batch_gen`
- Message kinds: `MATCH`, `EOS`, `DONE`, `ERROR`

### Transitions

- C increments generation on rescan: `src/terminal.c:1461`
- D installs generation: `src/grep_worker.c:118`
- Batches stamped: `src/grep_worker.c:231`, `291`
- C drops all messages with mismatched gen: `src/terminal.c:1391-1397`
- D sends one-shot EOS: `src/grep_worker.c:497-506`, `627-632`

### Problem

`FAR_GREP_EOS` is control-plane liveness but is filtered like data. If C bumps
`grep_gen` after D queues EOS, C discards the only EOS and `scan_active` never
clears.

### Recommendation

**Make explicit.** Separate control messages from data generation. Never discard
`EOS/DONE/ERROR` solely on `gen`; use a scan/session ID for liveness.

---

## 3. `-i` / backup output mode bits

### States

- `MODE_PRINT_STDOUT`
- `MODE_PRINT_FILE`
- `MODE_PRINT_FILE_BACKUP`

### Transitions

- `-i`: `src/main.c:944`
- `-iSUFFIX`: `src/main.c:948`
- TUI backup field set/clear: `src/main.c:761`, `765`
- Consumers: `src/process.c:337-345`, `src/io.c:71-91`

### Problems

- Transitions clear only `MODE_PRINT_STDOUT`, never the peer file bit.
- `-ibak -i` still performs backup with stale suffix.
- Clearing backup suffix in TUI leaves `MODE_PRINT_FILE_BACKUP` set and can call
  backup write with `NULL` suffix.

### Recommendation

**Make explicit.** Replace bits with:

```c
enum out_mode { OUT_STDOUT, OUT_INPLACE, OUT_BACKUP };
```

---

## 4. Grep FILES field edit/rescan

### States

- FIND/INCLUDE/EXCLUDE: rescan-triggering fields.
- FILES: currently treated as a local-only field.

### Transitions

- `grep_field_info_table` marks FILES `affects_recompile = 0`:
  `src/terminal.c:916-920`
- Rescan gated by `grep_field_affects_recompile`: `src/terminal.c:970-975`,
  `1631`, `1657`, `1668`, `1684`
- FILES consumed by D config: `src/grep_worker.c:167`
- Config includes all buffers: `src/terminal.c:1277-1289`

### Problem

Editing FILES redraws but does not rescan, so displayed matches remain stale.

### Recommendation

Split metadata into `affects_render` and `affects_scan`; FILES must set
`affects_scan`.

---

## 5. Shutdown ordering C vs D

### States

- `RUNNING`
- `STOPPING`
- `JOINING_A/B`
- `JOINING_D`
- `JOINING_C`

### Transitions

- `stop_ui_and_grep` joins D then C: `src/pipeline.c:720-731`
- Shutdown calls it: `src/pipeline.c:852`
- TUI STOP sets `quit=1`: `src/terminal.c:1377-1382`
- Quit waits for `!scan_active`: `src/terminal.c:1431-1437`

### Problem

If C waits for D’s EOS and D is stopped first, C never sees EOS and
`pthread_join(ui_thread)` hangs.

### Recommendation

Use an explicit lifecycle enum; join C before D or make STOP unconditionally
break C’s wait.

---

## 6. Runtime `-j` state

### States

- `PRESTART` configuration
- `RUNNING` frozen worker count

### Transitions

- Preparse before start: `src/main.c:516-536`, `929`
- `pipeline_set_workers` only before start: `src/pipeline.c:138-144`
- `P.started=1`: `src/pipeline.c:824`
- Runtime `-j` call: `src/main.c:939`

### Problem

The runtime `-j` call is a no-op because `P.started` is already true.

### Recommendation

Remove the runtime branch or delay `pipeline_start` until after parsing.

---

## 7. Confirm TUI FLAGS `l` leak

### States

- FLAGS string ↔ `G.mode`, `G.cflags`, `G.n`

### Transitions

- Reset in `parse_interactive_flags`: `src/terminal.c:457-461`
- `l` set: `src/terminal.c:493`
- `MODE_PRINT_CHANGES` never cleared.

### Problem

Removing `l` from FLAGS leaves `MODE_PRINT_CHANGES` active.

### Recommendation

Perform a full config reset before parsing every FLAGS string.

---

## 8. B worker send-failure path

### States

- `ACTIVE`
- `SEND_FAILED`
- Should transition to `FINISHED_ROOT`

### Transitions

- Send failure break: `src/process.c:662-665`
- `jobs_done++`: `src/process.c:666`
- Completion barrier: `src/process.c:555-560`

### Problem

On send failure, `jobs_done` is not incremented and `finish_worker` is not
called. The worker then sees the same epoch and sleeps forever, so EOS never
emits.

### Recommendation

Use a single `finish_job()`/`fail_job()` exit path that always updates
completion state.

---

## 9. `(current_root, epoch)` dual load

### States

- `ROOT_OLD`
- `ROOT_NEW`

### Transitions

- Publish: `src/pipeline.c:186-190`
- Worker loads: `src/process.c:584-598`

### Race

C11 allows observing `(old root, new epoch)`, causing workers to run new jobs
against old atomics.

### Recommendation

Publish as one snapshot/seqlock-style pair or revalidate after both loads.

---

## 10. Grep TUI phase booleans

### States

- `scan_active`
- `end_requested`
- `full_mode`
- `rescanning`
- `needs_rescan`
- `rescan_due`
- `pending_enter`
- `quit`
- `grep_gen`

### Transitions

- Declarations: `src/terminal.c:1337-1352`
- State transitions: `src/terminal.c:1364-1474`

### Problems

- `full_mode` is sticky and never reset.
- END-before-EOS can lose full rescan.
- `needs_rescan && rescanning` causes duplicate rescans.
- No state distinguishes “blank because rescanning” from “blank because no
  matches”.

### Recommendation

Use one phase enum plus orthogonal debounce/redraw bits.

---

## 11. Vim operator state

### States

- `INSERT`
- `NORMAL`
- `NORMAL+d`
- `NORMAL+c`

### Transitions

- Globals: `src/vim.c:10-11`
- Mode transitions: `src/vim.c:49-53`, `181-185`, `313-327`
- Field navigation: `src/terminal.c:1590`, `1910`; `src/vim.c:350-358`

### Problem

Pending operator survives field changes.

### Recommendation

Collapse into one enum; cancel pending op on field change.

---

## 12. Key parser ESC/CSI

### States

- `GROUND`
- `ESC`
- `CSI`
- `CSI_3`

### Transitions

- Parser: `src/terminal.c:693-779`
- Blocking `~` read: `src/terminal.c:764-768`

### Risks

- Truncated `ESC [ 3` can block.
- `ESC + arbitrary char` consumes the char and returns `KEY_NONE`.
- termios mutated mid-parse.

### Recommendation

Explicit small FSM with `poll()`-based deadlines; no termios mutation inside
parser states.

---

## 13. Terminal raw-mode lifecycle

### States

- `TERM_OFF`
- `TERM_RAW`
- `TERM_RESTORING`

### Transitions

- Globals: `src/terminal.c:18-22`
- Raw setup: `src/terminal.c:271-303`
- Restore: `src/terminal.c:41-50`

### Problems

- Alt-screen write failure after raw mode is enabled sets
  `term_initialized=0`, leaving raw mode active.
- Grep `!ui_ok()` break skips explicit restore.

### Recommendation

Use a 3-state lifecycle and a single `term_finalize()` helper.

---

## 14. Confirm pass phase bit

### States

- `CONFIRM_SCAN` (`G.confirm_pass=1`)
- `CONFIRM_WRITE` (`G.confirm_pass=0`)

### Transitions

- Set/clear: `src/main.c:928`, `799`
- Consumers: `src/process.c:320`, `src/ui.c:239`, `src/pipeline.c:881-889`

### Race

Plain global read by B workers; safe only because roots are fully sequential.

### Recommendation

Put phase and error policy on `root_ctx_ty`.

---

## 15. SPMC close/ticket states

### States

- Slot: `FREE`, `PUBLISHED`, `CLAIMED`, `RECYCLED`
- Channel: `OPEN`, `CLOSED`

### Transitions

- Slot sequence protocol: `src/spmc.c:24-38`, `57-73`, `125-141`
- Blocking recv ticket: `src/spmc.c:94`, `97-104`

### Problem

Blocking `recv()` advances `head` on close and does not recycle the slot.

### Recommendation

Explicit slot FSM; advance `head` only after successful claim.

---

## 16. D cache cached/uncached

### States

- `CACHED`
- `UNCACHED`

### Transitions

- `cache_add`: `src/grep_worker.c:449-477`
- Rescan re-read: `src/grep_worker.c:406-428`

### Problems

- No eviction; only admission stops.
- Re-read uses stale `st_size`, causing TOCTOU inconsistency.

### Recommendation

Use explicit `{CACHED, DISK_ONLY, EVICTED}` and re-stat on re-read.

---

## 17. Include/exclude cflags parse order

### States

- Raw pattern plus cflags snapshot at parse time.

### Transitions

- CLI compile: `src/main.c:340`, `353`
- TUI compile: `src/terminal.c:374`, `389`
- D config: `src/grep_worker.c:142-145`

### Problem

The same flags in different order compile filters with different syntax.

### Recommendation

Compile filters once after all flags are parsed; make TUI recompile
transactional.

---

## 18. File batching / end-of-flags

### States

- Parser: `PARSE_FLAGS` → `PARSE_FILES`
- Batch: `EMPTY` → `PENDING` → `FLUSHED`

### Transitions

- Batch type: `src/main.c:460-464`
- Flush: `src/main.c:588-614`
- End-of-flags: `src/main.c:361-363`, `932-973`

### Recommendation

Keep conditionals but name the parser state and centralize flush calls.

---

## 19. Retire-list ownership

### States

- `LIVE`
- `DETACHED`
- `IN_FLIGHT`
- `PENDING`
- `RETIRING`
- `STOPPED`

### Transitions

- C side: `src/terminal.c:1089-1161`
- D side: `src/grep_worker.c:563-582`, `639-640`

### Problems

- Ownership relies on `grep_lines_ty` being the first struct member.
- Pending nodes leak at shutdown.

### Recommendation

Explicit ownership enum and retire node pointer in the queue.

---

## 20. Confirm preview scratch state

### States

- `G.matches`
- `G.matches_found`
- `G.preview_full`
- `G.new_buf`
- `G.old_ranges` / `G.new_ranges`

### Transitions

- Set-only fields: `src/ui.c:1087`, `1144`, `1240`
- Caller resets: `src/main.c:768-769`, `src/terminal.c:1822-1824`

### Problem

`ui_scan_file` does not own its state reset; every caller must remember.

### Recommendation

Use a `preview_ctx_ty` with explicit `reset()`.

---

## Already explicit enough

The root protocol is the only mature explicit machine:

- `root_ctx_ty` atomics: `include/stage.h:130-150`
- Lifecycle spec: `docs/ARCHITECTURE.md:50-67`

Keep it, but add a `phase` enum and remove duplicate initialization.

## Bottom line

The highest-value explicit-FSM conversions are:

1. Grep UI phase + typed ack protocol.
2. Separate control messages from generation-filtered data.
3. Output mode enum instead of mode bits.
4. FILES field rescan metadata.
5. Shutdown lifecycle enum.

The rest are mostly acceptable as conditionals if their state is named,
centralized, and documented.
