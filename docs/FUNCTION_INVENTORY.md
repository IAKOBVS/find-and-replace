# Function inventory

This document is the pre-specification inventory of every function in `src/`
and `include/`. It records the behavior observed in the implementation and in
pre-existing comments before rigorous Doxygen contracts were added. It is not
an integration spec; see `docs/ARCHITECTURE.md` for that.

Legend for state ownership:

- **none** — pure or read-only.
- **caller** — caller retains ownership of all referenced objects.
- **transfer** — ownership of a heap object moves across an API boundary.
- **stage** — object is owned by a specific pipeline stage.

## `src/spsc.c` / `include/spsc.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `spsc_backoff` | Spin/yield/nanosleep helper for bounded-channel waits; no state. | Any |
| `spsc_chan_init` | Initializes caller-provided slot array and atomics; capacity must be power of two >= 2. | Any before use |
| `spsc_chan_new` | Allocates channel and rounded power-of-two slot array; rejects multiplication overflow. | Any |
| `spsc_chan_free` | Frees heap-owned channel/slots; safe on NULL. | Any after users stop |
| `spsc_chan_send` | Blocks until a slot is free, publishes item with release ordering; fails when closed. | Single producer |
| `spsc_chan_try_send` | Non-blocking send; fails when full or closed. | Single producer |
| `spsc_chan_recv` | Blocks until item available or closed; returns owned pointer to consumer. | Single consumer |
| `spsc_chan_try_recv` | Non-blocking receive. | Single consumer |
| `spsc_chan_close` | Marks closed and wakes blocked peers. | Any |
| `spsc_chan_is_closed` | Read-only closed predicate. | Any |

## `src/spmc.c` / `include/spmc.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `spmc_chan_init` | Initializes caller-provided slots and per-slot sequence tickets. | Any before use |
| `spmc_chan_send` | Single-producer publication using per-slot sequence numbers. | Stage A only |
| `spmc_chan_recv` | Blocking consumer claim via atomic head fetch-add. | Stage B workers |
| `spmc_chan_try_recv` | Non-blocking CAS claim; returns NULL when no published item. | Stage B workers |
| `spmc_chan_close` | Marks channel closed. | Any |
| `spmc_chan_is_closed` | Read-only predicate. | Any |

## `src/procfs.c` / `include/procfs.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `procfs_iter_init` | Opens `/proc/meminfo`, initializes iterator state. | Stage C/D startup |
| `procfs_iter_next` | Reads one line into caller buffer; returns 0 at EOF. | Owning stage |
| `procfs_mem_available` | Reads `MemAvailable`; falls back when absent/unreadable. | Any |

## `src/vim.c` / `include/vim.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `vim_is_insert_mode` | Reads TUI editor mode. | Stage C |
| `vim_set_insert_mode` | Sets mode and resets pending operator. | Stage C |
| `get_word_forward` | Computes next word position in an editable buffer. | Stage C |
| `get_word_backward` | Computes previous word position. | Stage C |
| `delete_range` | Deletes `[start,end)` from a jstring buffer, clamping bounds. | Stage C |
| `vim_handle_key` | Applies a normal-mode vim key to fields/cursors; may request rescan. | Stage C |

## `src/io.c` / `include/io.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `xstat` | `stat` wrapper; returns error on failure. | Any |
| `file_exists` | `access(F_OK)` predicate. | Any |
| `io_write_inplace_backup` | Writes new content, renames original to backup, atomically renames temp. | Stage B |
| `io_write_inplace_temp` | Writes new content via temp file and rename. | Stage B |

## `src/ui.c` / `include/ui.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `ui_replaced_buf` | Writes a buffer to stdout with write-error propagation. | Stage C |
| `ui_report_changed` | Prints `-i`/`-l` status output. | Stage C |
| `ui_append`, `ui_append_char`, `ui_append_line_number` | Append helpers for formatted output. | Stage C |
| `ui_format_grep_line` | Formats one grep line with color and highlight; rejects invalid offsets. | Stage C/D |
| `ui_result` | Consumes one Stage-B result: stdout, cache, grep state, or reports. | Stage C |
| `ui_result_free` | Frees an owned result and its payload. | Stage C/D |
| `ui_grep_line` | Prints a colored grep line. | Stage C |
| `ui_ok` | Checks stdout error state. | Stage C |
| `match_pushback` | Appends a match range to a growable list. | Stage C |
| `get_free_ram_size`, `get_file_cache_max` | Compute dynamic cache limits. | Stage C |
| `ui_file_pushback` | Caches a file, stealing the buffer when within budget. | Stage C |
| `line_get_start`, `line_get_end`, `line_counter_init`, `line_counter_get`, `match_line_end` | Line-address helpers for `-c` preview. | Stage C |
| `ui_size_t_width`, `ui_print_size_t`, `print_line_prefix` | Numeric/prefix formatting for preview output. | Stage C |
| `ui_print_diff_line_chars`, `print_diff_lines` | Colored diff rendering. | Stage C |
| `ranges_reserve`, `ui_scan_file` | Match collection and preview rendering for `-c`. | Stage C |

## `src/process.c` / `include/process.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `grep_scan_to_buf` | Line-based grep scan into an output jstring. | Stage B |
| `grep_collect_file_n`, `grep_collect_file` | Legacy collection into `G.grep_lines`. | Stage B |
| `process_buffer_compute` | Applies replacement to an in-memory buffer. | Stage B |
| `process_job` | Reads one file, detects binary, routes grep/replace/in-place, returns payload. | Stage B |
| `process_stdin_job` | Same for stdin. | Stage B |
| `process_mem_job` | Same for cached `-c` pass-2 files. | Stage B |
| `maybe_send_eos`, `finish_worker` | Per-root EOS barrier for worker pool. | Stage B |
| `process_thread` | B worker loop over SPMC work queue. | Stage B |
| `far_compile` | Compiles/recompiles find matcher into global state. | Main or Stage C |

## `src/traverse.c` / `include/traverse.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `traverse_emit` | Allocates and publishes one work job; increments root counters. | Stage A |
| `traverse_enqueue` | ftw callback wrapper. | Stage A |
| `traverse_thread` | Stage A loop; dispatches root targets and publishes EOS. | Stage A |
| `matcher` | include/exclude basename regex predicate. | Stage A |

## `src/pipeline.c` / `include/pipeline.h`

All functions are plumbing/lifecycle: worker count configuration, root epoch publishing, queue accessors, start/shutdown, per-root completion. Details are in `docs/ARCHITECTURE.md`.

| Function | Behavior/ownership | Thread |
|---|---|---|
| `pipeline_set_workers` | Sets the requested B worker count before startup. | Main |
| `pipeline_worker_count` | Returns the active or requested count; falls back to `nproc`. | Any |
| `pipeline_uses_static_workers` | Reports whether the active/last-started worker records, B thread handles, and work slots are module-static (count <= `PIPELINE_STATIC_WORKERS` = 8) rather than heap-allocated; before any start it reports the default static choice. | Any |
| `pipeline_root_set`, `pipeline_root_get`, `pipeline_root_epoch` | Publish/read the current root and its epoch. | Main/stages |
| `pipeline_stopping` | Reads the lifecycle stop flag. | Any |
| `pipeline_start`, `pipeline_shutdown`, `pipeline_run` | Initialize/reinitialize all channels and start threads once; stop/join and release; run one root through the pipeline. Worker records, B handles, and work slots come from static arrays for <= 8 workers and heap arrays (no cap) above that. | Main |
| `pipeline_*_send`, `pipeline_*_recv`, `pipeline_*_try_recv` | Queue accessors for `cmd`, `work`, `done_i`, `grep_work_i`, `grep_msg`, `grep_cfg`, `grep_retire`, `ui_cmd`/`ui_ack`, and result-return queues; ownership transfers with publication. | Stages/main |

## `src/grep_worker.c` / `include/grep_worker.h`

| Function | Behavior/ownership | Thread |
|---|---|---|
| `cfg_clear`, `cfg_compile`, `cfg_accept` | Owns D-local config snapshot and compiled regex. | Stage D |
| `batch_discard`, `batch_flush`, `send_one_match` | Batches D→C match records. | Stage D |
| `scan_content`, `send_kind`, `rescan_all` | Scans cached content and emits match batches. | Stage D |
| `cache_add` | Adds file content to bounded cache; may steal buffer. | Stage D |
| `handle_result` | Consumes one raw B result. | Stage D |
| `retire_free_all`, `retire_step` | Frees retired match lists off the UI thread. | Stage D |
| `grep_worker_thread` | Stage D loop. | Stage D |

## `src/terminal.c` / `include/terminal.h`

Terminal control and interactive TUI helpers. All functions are Stage C. Notable contracts:

- `restore_terminal` and signal handlers restore raw mode once.
- `term_*` cursor/size helpers do not own state.
- `setup_terminal` enables raw mode.
- `interactive_compile_include_exclude` and `interactive_file_pass` implement live filter updates.
- `parse_interactive_flags` updates `G` flags for the confirm editor.
- `confirm_read_key*` and `grep_interactive_loop` form the two TUIs.
- `grep_lines_*` owns retired match lists and match batches.
- `terminal_ui_thread` is the dedicated Stage C thread.

## `src/main.c`

CLI parsing and dispatch only. Functions: `err_exit_code`, `init_defaults`, `file_filter_pass`, `cleanup`, `parse_single_flags`, `parse_long_flag`, `compile_or_die`, `process_stdin_arg`, `parse_workers_value`, `preparse_workers`, `batch_add`, `flush_file_batch`, `process_target_arg`, `run_confirm_mode`, `process_no_files_stdin`, `main`. All run on the main thread except calls into pipeline stages.
