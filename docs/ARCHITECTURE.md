# Architecture and integration specification

This document is the normative specification for end-to-end behavior. Unit
contracts live in the Doxygen comments in `include/` and `src/`; this document
states cross-module guarantees that integration tests must verify.

## 1. Layout and build

- `src/` contains all C translation units; `include/` contains all headers.
- The build is driven by `Makefile`; `compile_commands.json` is generated with
  `./generate-compile-commands`.
- Global state is `global_ty G`, defined only in `src/main.c`.
- Stage contract types (`root_ctx_ty`, `far_job_ty`, `far_result_ty`,
  `grep_cfg_ty`, `far_grep_msg_ty`) live in `include/stage.h`.
- `src/pipeline.c` owns the pipeline state and its private static worker
  storage: `static_workers`, `static_process_threads`, and `static_work_slots`
  (about 38 KiB of fixed BSS) back worker counts up to
  `PIPELINE_STATIC_WORKERS` (8).

## 2. Thread model

| Stage | Thread(s) | Responsibility |
|---|---|---|
| A | 1 (`traverse_thread`) | Enumerates targets and publishes work jobs. |
| B | N (`process_thread`) | Reads, transforms, writes; produces results. |
| C | 1 (main or `terminal_ui_thread`) | Consumes results, writes stdio, owns TUIs. |
| D | 1 (`grep_worker_thread`) | Caches content, scans grep matches, batches records. |

Default B worker count is `nproc`; `-j N` / `-jN` and `FAR_THREADS`
override. No cap is applied. Output order across B workers is intentionally
unspecified.

`PIPELINE_STATIC_WORKERS` is 8. When the active worker count is at most 8,
`pipeline_start()` uses module-static arrays for the `b_worker_ty` records, B
thread handles, and SPMC work slots; no heap allocation is needed for them.
Counts above 8 allocate the same three arrays on the heap, still with no cap,
so `-j`/`FAR_THREADS` stay fully runtime-configurable. The static arrays occupy
about 38 KiB of fixed BSS. `pipeline_uses_static_workers()` reports which
storage is active (before the first start it reports the default static
choice). Every `pipeline_start()` reinitializes all channels over the selected
storage, so static and heap-backed runs follow the same queue lifecycle.

## 3. Queues and ownership

| Queue | Producer | Consumer | Primitive |
|---|---|---|---|
| `cmd` | main | A | SPSC |
| `work` | A | B | SPMC |
| `done_i` | B_i | C (main) | SPSC |
| `grep_work_i` | B_i | D | SPSC |
| `grep_msg` | D | C | SPSC |
| `grep_cfg` | C | D | SPSC |
| `grep_retire` | C | D | SPSC |
| `ui_cmd`, `ui_ack` | main/C | C/main | SPSC |

Ownership rules:

- A owns job objects until `work` publication.
- B owns a job while processing; frees it after publishing the result.
- `res->out` transfers to C/D; `ui_result_free` frees it when no cache steals it.
- D owns cached content and retires C-owned match lists off the UI thread.
- C is the only writer of `G.files`, `G.grep_lines`, and stdout.
- The `work` slot array is the static `static_work_slots` for counts up to
  `PIPELINE_STATIC_WORKERS`, or a heap allocation for larger counts. Each
  worker's private `done`, `grep_work`, and `res_return` slot arrays are
  embedded in its `b_worker_ty` record. All of them are reinitialized on every
  `pipeline_start()`.

## 4. Root lifecycle

For every target root, main initializes `root_ctx_ty` and calls
`pipeline_run`:

1. A publishes `current_root` and increments the root epoch.
2. A enumerates jobs; `root->total` is published after enumeration.
3. A publishes exactly one EOS token after all jobs.
4. B workers process jobs until they observe the EOS token and no queued work.
5. Each B worker increments `root->workers_done`; the last worker sends one
   logical EOS to C/D after `jobs_done == total`.
6. C waits for one EOS and for `total` data results before returning.
7. In live grep, D waits for `pending_eos_total` data results before sending one
   EOS to C.

Cancellation sets `root->cancel`; B may finish already-in-flight jobs.
Shutdown sets the stop flag, waits for A to publish a null root, then joins all
workers and stops C/D.

## 5. Mode data flow

### Replace/stdout (`-F`/`-R`, no `-i`)

A emits file/stdin/mem jobs; B reads and replaces; C writes `res->pr.out` to
stdout. Ordering across files is completion order.

### In-place (`-i`, `-iSUFFIX`)

B performs atomic temp-file writes; C only reports status. Backup targets are
`path + suffix`. Errors increment `args_ty.err_count`.

### Confirm (`-c -i`)

Pass 1 caches files in `G.files` and renders previews. Interactive TUI edits
fields with a grep-only 200 ms idle debounce; typing does not blank the preview until the
rescan starts. Pass 2 uses `FAR_ROOT_MEM` over cached files and writes in place
after confirmation. First-error cancel semantics are allowed.

### Grep (`--grep`)

- Non-interactive: B produces formatted lines directly to C.
- Interactive: B sends raw results to D; D scans/caches up to half
  `MemAvailable`, batches matches to C, and C renders the capped TUI.
- Exit codes: 0 match found, 1 no match, 2 error.
- `-i`/`-c` conflict with `--grep`.
- Regex mode is line-based; an empty line must be passed to the regex engine as
  a real empty NUL-terminated string.

## 6. Invariants integration tests must verify

1. Exactly one logical EOS per root reaches C/D.
2. No result is dropped when EOS arrives early; C counts `total` data results.
3. No worker accesses a dead root after `pipeline_run` returns.
4. Explicit file arguments are batched into `FAR_ROOT_FILES` roots, flushed by
   any flag/directory/stdin boundary.
5. `--include`/`--exclude` basename filters apply in A and to CLI files.
6. `-j` changes worker count; nondeterministic output is accepted.
7. In-place writes are atomic and backups preserve original content.
8. Grep regex empty lines do not produce out-of-range offsets.
9. TUI controls are pinned and responsive during rescans.
10. Sanitized builds preserve invariants 1–9.

## 7. Integration test specification

Each suite in `tests/` maps to one area above:

- `tests/main/` — CLI parsing, `-j`, error exits, flag ordering.
- `tests/traverse/` — recursion, include/exclude, empty dirs, partial failure.
- `tests/io/` — in-place/backup semantics, binary skipping, large files.
- `tests/process/` — replacement, regex, escape, empty find, grep formats.
- `tests/ui/` — confirm TUI, debounce, colors, scrolling, backup suffix.
- `tests/pipeline/` — root lifecycle, multi-worker, EOS/cancel, sanitizer units.

A conforming integration test must:

- create isolated temp directories,
- write PASS/FAIL to `$td/result`,
- assert observable behavior only (not internal ordering across B workers),
- use sorted or set comparisons when completion order is unspecified,
- include at least one `-j 1` and one `-j 4` variant for pipeline behavior.

Known sanitizer-only skips are documented in `tests/sanitizer.sh`; skipped
cases are still required to pass in the normal suite.
