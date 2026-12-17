# Test Rigor Plan
This plan is written before any test edits. It inventories all anchored source functions, records the pre-change classification, and gives a concrete positive/negative/edge test design for every anchor.
## Scope and rules
- No production behavior changes: only tests/harnesses, comments/Doxygen contracts, markdown docs, fuzz/stress scripts, and minimal test-runner edits.
- No commits, branch switches, or `git clean`.
- All generated tests must use observable state, return values, recorded output, or child process exit status; `SPEC_SYMBOL`, cosmetic `SECTION`, `CHECK(v == v)`, and `CHECK(unit_rng_next() != 0UL)` are not acceptable as the only assertion.
- Tests are deterministic: no wall-clock-dependent behavior, no unbounded blocking, no reliance on a real terminal, and no nondeterministic environment state. PTY/key tests use a driver or injected input.
- Shared helpers in `tests/unit/harness.h` may be extended for temp files, stdout capture, and fork/exit assertions.
- Anchor-comment fixes move comment blocks only; Doxygen `@anchor` values and signatures stay unchanged.

## Before classification
- Local heuristic: 30 meaningful, 155 stub-only, 30 no-file.
- User-provided baseline: 39 meaningful (18%), 146 stub-only, 30 no-file; this plan uses the local heuristic for file-level tracking and treats every non-meaningful item as a rewrite target.
- Anchor count by source file:
  - `src/grep_worker.c`: 17
  - `src/io.c`: 4
  - `src/main.c`: 17
  - `src/pipeline.c`: 43
  - `src/process.c`: 13
  - `src/procfs.c`: 3
  - `src/spmc.c`: 6
  - `src/spsc.c`: 10
  - `src/terminal.c`: 48
  - `src/traverse.c`: 3
  - `src/ui.c`: 42
  - `src/vim.c`: 9

## Anchor placement fixes (comment-only)
- `src/process.c:533` `spec_maybe_send_eos` sits above `result_alloc`; move the full Doxygen block immediately above its own function without editing prose contracts or code.
- `src/process.c:595` `spec_maybe_send_eos_impl` sits above `maybe_send_eos`; move the full Doxygen block immediately above its own function without editing prose contracts or code.
- `src/terminal.c:1432` `spec_grep_lines_append_batch` sits above `grep_msg_release`; move the full Doxygen block immediately above its own function without editing prose contracts or code.
- `src/terminal.c:1449` `spec_grep_msg_release_terminal` sits above `grep_msg_release`; move the full Doxygen block immediately above its own function without editing prose contracts or code.
- `src/terminal.c:1478` `spec_grep_lines_append_batch_impl` sits above `grep_lines_append_batch`; move the full Doxygen block immediately above its own function without editing prose contracts or code.

## Test design inventory
Every row lists the existing unit files and the concrete design used for the rewrite/addition.
### `cfg_clear` — `src/grep_worker.c:76` — before: stub
- Anchor: `spec_cfg_clear`
- Existing test(s): `tests/unit/src/grep_worker/cfg_clear.c`
- Positive: Seed C.find/C.files/C.include/C.exclude and regex flags; call cfg_clear(); CHECK all pointers NULL, lengths/flags/gen 0.
- Negative: Call cfg_clear() twice on already-zero C; CHECK zero state and no double free.
- Edge: Call with C.use_regex/C.have_inc/C.have_exc set but dummy regex objects; CHECK all three free paths clear flags.

### `cfg_compile` — `src/grep_worker.c:109` — before: stub
- Anchor: `spec_cfg_compile`
- Existing test(s): `tests/unit/src/grep_worker/cfg_compile.c`
- Positive: Build grep_cfg_ty with gen=7 and owned find/files/include/exclude; call cfg_compile(&cfg); CHECK C.gen/find/lens/limit/flags copied and msg pointers NULL.
- Negative: Call cfg_compile() after seeding C with old owned buffers; CHECK old buffers freed/replaced and msg ownership transferred.
- Edge: Pass empty strings and limit=0; CHECK empty jstr values and zero limit accepted; cfg_clear() afterwards.

### `cfg_accept` — `src/grep_worker.c:162` — before: stub
- Anchor: `spec_cfg_accept`
- Existing test(s): `tests/unit/src/grep_worker/cfg_accept.c`
- Positive: C seeded with files="a\0dir/b" and include/exclude regexes; CHECK cfg_accept("a",1)==1 and cfg_accept("dir/b",5)==1.
- Negative: CHECK cfg_accept("other",5)==0 for files filter and cfg_accept("skip",4)==0 for exclude regex.
- Edge: CHECK NULL/zero-length fname is rejected without crash; with empty filters CHECK any name accepted.

### `batch_discard` — `src/grep_worker.c:197` — before: stub
- Anchor: `spec_batch_discard`
- Existing test(s): `tests/unit/src/grep_worker/batch_discard.c`
- Positive: Seed B.match_count/B.match and line ranges; call batch_discard(); CHECK counts 0 and reusable arrays retained.
- Negative: Call twice; CHECK idempotent zero state.
- Edge: Call on fresh zero B; CHECK no crash/zero state.

### `grep_msg_alloc` — `src/grep_worker.c:223` — before: no-file
- Anchor: `spec_grep_msg_alloc`
- Existing test(s): none
- Positive: Call grep_msg_alloc(); CHECK non-NULL, all count/index fields zero, msg kind zero.
- Negative: Call twice; CHECK distinct objects and independent state.
- Edge: Call after grep_msg_release() on first object; CHECK reuse possible without stale counters.

### `grep_msg_release` — `src/grep_worker.c:249` — before: no-file
- Anchor: `spec_grep_msg_release`
- Existing test(s): none
- Positive: Allocate msg via grep_msg_alloc(), set counts and free one owned match; call grep_msg_release(msg); CHECK object reusable/reset and owned payload freed.
- Negative: Call grep_msg_release(NULL); CHECK no crash/no global side effect.
- Edge: Set nested owned line payloads then release; CHECK all nested pointers cleared.

### `batch_flush` — `src/grep_worker.c:271` — before: stub
- Anchor: `spec_batch_flush`
- Existing test(s): `tests/unit/src/grep_worker/batch_flush.c`
- Positive: Seed B with matches and line data; call batch_flush(); CHECK a pipeline grep message carries exact count/data and B resets.
- Negative: Call with empty B; CHECK no message sent and no counters changed.
- Edge: Set B.match_count>0 with B.lines_count=0; CHECK only match payload flushed without reading lines.

### `send_one_match` — `src/grep_worker.c:308` — before: stub
- Anchor: `spec_send_one_match`
- Existing test(s): `tests/unit/src/grep_worker/send_one_match.c`
- Positive: Seed pipeline channels; call send_one_match("f",1,3,"abc",3,0,1,1); CHECK emitted far_grep_msg header/line/match fields.
- Negative: Set first=0; CHECK msg is appended to existing batch rather than starting new one.
- Edge: Use moff/mlen at buffer end and zero len; CHECK no out-of-bounds read and mlen 0 preserved.

### `scan_content` — `src/grep_worker.c:364` — before: stub
- Anchor: `spec_scan_content`
- Existing test(s): `tests/unit/src/grep_worker/scan_content.c`
- Positive: Seed C fixed find "ab" and buf "zab\nab\n"; call scan_content("f",1,&buf); CHECK two sent matches with correct line numbers and moff.
- Negative: Seed C.use_regex with invalid pattern; CHECK no match sent and no crash.
- Edge: Use empty buffer and buffer without trailing newline; CHECK no matches and correct last-line handling.

### `send_kind` — `src/grep_worker.c:432` — before: stub
- Anchor: `spec_send_kind`
- Existing test(s): `tests/unit/src/grep_worker/send_kind.c`
- Positive: Initialize channels; call send_kind(FAR_GREP_MSG_KIND_EOS); CHECK message kind and empty payload. Call send_kind(FAR_GREP_MSG_KIND_STOP); CHECK STOP kind.
- Negative: Call with unknown kind; CHECK no crash and sentinel handling.
- Edge: Call twice; CHECK two messages in FIFO order.

### `rescan_all` — `src/grep_worker.c:461` — before: stub
- Anchor: `spec_rescan_all`
- Existing test(s): `tests/unit/src/grep_worker/rescan_all.c`
- Positive: Seed C and cache with two files whose content now differs; call rescan_all(1); CHECK cache refreshed and messages emitted for new matches.
- Negative: Call rescan_all(0) with unchanged cache; CHECK no rescan work.
- Edge: Call with zero cache; CHECK no crash and no messages.

### `cache_add` — `src/grep_worker.c:508` — before: stub
- Anchor: `spec_cache_add`
- Existing test(s): `tests/unit/src/grep_worker/cache_add.c`
- Positive: Call cache_add("f",1,5,0644,&content) then lookup; CHECK entry fields, ownership, and content pointer.
- Negative: Add same name twice; CHECK replacement frees old content and update is visible.
- Edge: Add empty jstr and mode=0; CHECK valid entry with size 0.

### `handle_result` — `src/grep_worker.c:561` — before: stub
- Anchor: `spec_handle_result`
- Existing test(s): `tests/unit/src/grep_worker/handle_result.c`
- Positive: Seed pipeline_done channel with one far_result_ty; call handle_result(res); CHECK result payload processed and object recycled.
- Negative: Call handle_result(NULL); CHECK no crash/no state change.
- Edge: Pass result with error/cancel status; CHECK counters reflect failure/cancel.

### `retire_free_all` — `src/grep_worker.c:610` — before: stub
- Anchor: `spec_retire_free_all`
- Existing test(s): `tests/unit/src/grep_worker/retire_free_all.c`
- Positive: Seed lines with nodes and owners; call retire_free_all(&lines); CHECK all nodes freed and state zeroed.
- Negative: Call twice; CHECK no double free.
- Edge: Pass lines with NULL head and nonzero counters; CHECK counter reset.

### `retire_step` — `src/grep_worker.c:637` — before: stub
- Anchor: `spec_retire_step`
- Existing test(s): `tests/unit/src/grep_worker/retire_step.c`
- Positive: Seed one pending retire node; call retire_step(); CHECK returns 1 and queue/counters shrink.
- Negative: Call with no pending nodes; CHECK returns 0.
- Edge: Call after pipeline stop state set; CHECK no hang and no invalid queue access.

### `grep_worker_log_start` — `src/grep_worker.c:678` — before: no-file
- Anchor: `spec_grep_worker_log_start`
- Existing test(s): none
- Positive: Call grep_worker_log_start() with stderr redirected to temp file; CHECK expected startup marker written.
- Negative: Call twice; CHECK no duplicate/overflow if guard exists.
- Edge: Call with closed stderr; CHECK no crash.

### `grep_worker_thread` — `src/grep_worker.c:705` — before: stub
- Anchor: `spec_grep_worker_thread`
- Existing test(s): `tests/unit/src/grep_worker/grep_worker_thread.c`, `tests/unit/include/grep_worker/grep_worker_thread.c`
- Positive: Initialize pipeline channels and one job; run grep_worker_thread(&arg) in a thread; CHECK job consumed and result/EOS emitted, then join.
- Negative: Send STOP before work; CHECK thread exits promptly.
- Edge: Pass NULL arg; CHECK graceful exit/no crash.

### `xstat` — `src/io.c:7` — before: meaningful
- Anchor: `spec_xstat`
- Existing test(s): `tests/unit/src/io/xstat.c`, `tests/unit/include/io/xstat.c`
- Positive: Existing file: xstat(path,&st) returns JSTR_OK and st mode/size match. Missing file: returns error and errno ENOENT.
- Negative: Directory path: returns success with S_IFDIR; NULL buf returns error without crash.
- Edge: Empty path and symlink to existing file: CHECK correct error/success and target stat.

### `file_exists` — `src/io.c:36` — before: meaningful
- Anchor: `spec_file_exists`
- Existing test(s): `tests/unit/src/io/file_exists.c`, `tests/unit/include/io/file_exists.c`
- Positive: Existing regular file returns 1; missing file returns 0.
- Negative: Directory returns 1 as current implementation treats any stat success as existence.
- Edge: NULL/empty path returns 0.

### `io_write_inplace_backup` — `src/io.c:61` — before: stub
- Anchor: `spec_io_write_inplace_backup`
- Existing test(s): `tests/unit/src/io/io_write_inplace_backup.c`, `tests/unit/include/io/io_write_inplace_backup.c`
- Positive: Create file and call backup writer with valid stat; CHECK backup bytes identical and mode preserved.
- Negative: Call with unwritable target; CHECK error return and original file untouched.
- Edge: Use empty buffer and long suffix; CHECK empty backup and suffix truncation behavior.

### `io_write_inplace_temp` — `src/io.c:106` — before: stub
- Anchor: `spec_io_write_inplace_temp`
- Existing test(s): `tests/unit/src/io/io_write_inplace_temp.c`, `tests/unit/include/io/io_write_inplace_temp.c`
- Positive: Write shorter and longer replacements in-place; CHECK final file content exactly replacement and mode preserved.
- Negative: Write to missing parent; CHECK no crash and original state unchanged.
- Edge: Empty buffer: CHECK empty final file and no stray temp file.

### `err_exit_code` — `src/main.c:119` — before: meaningful
- Anchor: `spec_err_exit_code`
- Existing test(s): `tests/unit/src/main/err_exit_code.c`
- Positive: Seed G.errno_code with known codes and call err_exit_code(); CHECK expected mapped exit code.
- Negative: Seed unknown/zero code; CHECK default code.
- Edge: Call repeatedly; CHECK no global state mutation.

### `check_grep_conflicts` — `src/main.c:143` — before: no-file
- Anchor: `spec_check_grep_conflicts`
- Existing test(s): none
- Positive: Seed G.confirm=1 and G.grep=1; call check_grep_conflicts(); CHECK exit(2) in fork with expected message.
- Negative: Seed only one flag; CHECK returns normally.
- Edge: Seed grep with quiet/count combinations; CHECK only real conflicts exit.

### `init_defaults` — `src/main.c:169` — before: meaningful
- Anchor: `spec_init_defaults`
- Existing test(s): `tests/unit/src/main/init_defaults.c`
- Positive: Reset G to zero and call init_defaults(); CHECK defaults for threads/backup/flags/buffers.
- Negative: Call twice; CHECK no duplicate allocation/leak and stable values.
- Edge: Call with nonzero G values; CHECK overwritten by defaults.

### `file_filter_pass` — `src/main.c:199` — before: stub
- Anchor: `spec_file_filter_pass`
- Existing test(s): `tests/unit/src/main/file_filter_pass.c`
- Positive: Seed file_ty and files_buf list; CHECK accepted name returns 1.
- Negative: CHECK rejected name returns 0.
- Edge: CHECK empty files_buf accepts all and NULL/zero length file handled.

### `cleanup` — `src/main.c:239` — before: stub
- Anchor: `spec_cleanup`
- Existing test(s): `tests/unit/src/main/cleanup.c`
- Positive: Seed G with allocated buffers/files/cache; call cleanup(); CHECK pointers NULL and resources released.
- Negative: Call cleanup() twice; CHECK idempotent.
- Edge: Call on zero G; CHECK no crash.

### `parse_single_flags` — `src/main.c:289` — before: stub
- Anchor: `spec_parse_single_flags`
- Existing test(s): `tests/unit/src/main/parse_single_flags.c`
- Positive: Call parse_single_flags("-i") etc.; CHECK G flag bits set for i,r,g,z,Z,G,F,I,c,q.
- Negative: Call unknown flag and "--"; CHECK no flag change/no crash.
- Edge: Call NULL and empty string; CHECK no crash.

### `parse_long_flag` — `src/main.c:365` — before: stub
- Anchor: `spec_parse_long_flag`
- Existing test(s): `tests/unit/src/main/parse_long_flag.c`
- Positive: Parse --grep/--quiet/--exclude with valid argv; CHECK state advanced and G fields set.
- Negative: Parse unknown/malformed long flag; CHECK returns 0 and state unchanged.
- Edge: Parse --exclude at argv end; CHECK error path without OOB.

### `compile_or_die` — `src/main.c:438` — before: stub
- Anchor: `spec_compile_or_die`
- Existing test(s): `tests/unit/src/main/compile_or_die.c`
- Positive: Compile valid fixed/regex find and replace into jstr_twoway_ty; CHECK JSTR_OK and usable matcher.
- Negative: Compile invalid regex in fork; CHECK exit path with error message.
- Edge: Compile empty find and empty replace; CHECK success/no crash.

### `process_stdin_arg` — `src/main.c:471` — before: stub
- Anchor: `spec_process_stdin_arg`
- Existing test(s): `tests/unit/src/main/process_stdin_arg.c`
- Positive: Pipe input and call process_stdin_arg(); CHECK JSTR_OK and transformed output.
- Negative: Set stdin read error via closed fd in fork; CHECK error return/exit path.
- Edge: Use empty stdin and binary/NUL input; CHECK no crash and correct output size.

### `parse_workers_value` — `src/main.c:530` — before: stub
- Anchor: `spec_parse_workers_value`
- Existing test(s): `tests/unit/src/main/parse_workers_value.c`
- Positive: Parse "0", "1", "999"; CHECK clamping/validation matches implementation.
- Negative: Parse "abc", "-1", "" in fork; CHECK exit(2)/error.
- Edge: Parse whitespace and huge value; CHECK no overflow.

### `preparse_workers` — `src/main.c:567` — before: stub
- Anchor: `spec_preparse_workers`
- Existing test(s): `tests/unit/src/main/preparse_workers.c`
- Positive: Build argv containing -j/--jobs; call preparse_workers(); CHECK G.workers override set and argv untouched.
- Negative: Build argv without worker flags; CHECK default unchanged.
- Edge: Use -j with missing/invalid value in fork; CHECK exit path.

### `batch_add` — `src/main.c:609` — before: stub
- Anchor: `spec_batch_add`
- Existing test(s): `tests/unit/src/main/batch_add.c`
- Positive: Add two files to empty batch; CHECK count, paths copied, and stat copied.
- Negative: Add NULL/empty path; CHECK no crash and no entry.
- Edge: Fill batch to capacity and add one more; CHECK flush triggered via stub/observable count.

### `flush_file_batch` — `src/main.c:645` — before: stub
- Anchor: `spec_flush_file_batch`
- Existing test(s): `tests/unit/src/main/flush_file_batch.c`
- Positive: Seed batch with files and call flush_file_batch(); CHECK jobs sent and batch reset.
- Negative: Call empty batch; CHECK no jobs sent.
- Edge: Seed read-error file; CHECK error counted and batch still reset.

### `process_target_arg` — `src/main.c:695` — before: stub
- Anchor: `spec_process_target_arg`
- Existing test(s): `tests/unit/src/main/process_target_arg.c`
- Positive: Call with regular file, directory, stdin "-"; CHECK correct batch/job routing.
- Negative: Call nonexistent path; CHECK error counted and no job.
- Edge: Call one-char non-dash path; CHECK treated as file not stdin.

### `run_confirm_mode` — `src/main.c:762` — before: stub
- Anchor: `spec_run_confirm_mode`
- Existing test(s): `tests/unit/src/main/run_confirm_mode.c`
- Positive: Seed args and a one-line file; call run_confirm_mode() with simulated 'y'; CHECK output/path and state.
- Negative: Simulate 'n'/q; CHECK no replacement.
- Edge: Use empty file and invalid regex; CHECK no crash and error path.

### `process_no_files_stdin` — `src/main.c:913` — before: stub
- Anchor: `spec_process_no_files_stdin`
- Existing test(s): `tests/unit/src/main/process_no_files_stdin.c`
- Positive: Pipe stdin and call process_no_files_stdin(); CHECK output and JSTR_OK.
- Negative: Close stdin in fork; CHECK error/exit path.
- Edge: Use empty stdin; CHECK zero output and success.

### `main` — `src/main.c:967` — before: stub
- Anchor: `spec_main`
- Existing test(s): `tests/unit/src/main/main.c`
- Positive: Run main with valid args in child and temp files; CHECK exit 0 and transformed file.
- Negative: Run missing args/invalid flag in child; CHECK exit 2 and stderr message.
- Edge: Run --version/help; CHECK exit 0 and expected text.

### `parse_env_workers` — `src/pipeline.c:92` — before: stub
- Anchor: `spec_parse_env_workers`
- Existing test(s): `tests/unit/src/pipeline/parse_env_workers.c`
- Positive: Set env string "3" and call parse_env_workers(); CHECK 3.
- Negative: Set "abc"/"0"/"-1"; CHECK default/clamp behavior.
- Edge: Set huge value and empty string; CHECK bounded result/no overflow.

### `default_workers` — `src/pipeline.c:124` — before: meaningful
- Anchor: `spec_default_workers`
- Existing test(s): `tests/unit/src/pipeline/default_workers.c`
- Positive: Call default_workers() with FAR_THREADS unset; CHECK nproc-derived result in valid range.
- Negative: Set FAR_THREADS=2; CHECK 2.
- Edge: Set FAR_THREADS=0/garbage in fork; CHECK fallback/no crash.

### `pipeline_set_workers` — `src/pipeline.c:154` — before: stub
- Anchor: `spec_pipeline_set_workers`
- Existing test(s): `tests/unit/src/pipeline/pipeline_set_workers.c`, `tests/unit/include/pipeline/pipeline_set_workers.c`
- Positive: Call pipeline_set_workers(1/8/16); CHECK G/pipeline requested count updated and validation of zero.
- Negative: Call while pipeline running; CHECK ignored or clamped as documented.
- Edge: Call twice; CHECK last value wins.

### `pipeline_worker_count` — `src/pipeline.c:182` — before: stub
- Anchor: `spec_pipeline_worker_count`
- Existing test(s): `tests/unit/src/pipeline/pipeline_worker_count.c`, `tests/unit/include/pipeline/pipeline_worker_count.c`
- Positive: Call before start and after pipeline_set_workers(4); CHECK active count matches.
- Negative: Call after start with 1 worker; CHECK 1.
- Edge: Call after shutdown; CHECK stable last count.

### `pipeline_uses_static_workers` — `src/pipeline.c:210` — before: stub
- Anchor: `spec_pipeline_uses_static_workers`
- Existing test(s): `tests/unit/src/pipeline/pipeline_uses_static_workers.c`
- Positive: Set workers 1/8 and start; CHECK returns 1.
- Negative: Set workers 9 and start; CHECK returns 0 for heap path.
- Edge: Call before start; CHECK default static result.

### `pipeline_root_set` — `src/pipeline.c:236` — before: stub
- Anchor: `spec_pipeline_root_set`
- Existing test(s): `tests/unit/src/pipeline/pipeline_root_set.c`, `tests/unit/include/pipeline/pipeline_root_set.c`
- Positive: Call pipeline_root_set(&root); CHECK pipeline_root_get()==&root and epoch initialized.
- Negative: Overwrite with second root; CHECK pointer and epoch change.
- Edge: Call NULL; CHECK NULL accepted/no crash.

### `pipeline_root_get` — `src/pipeline.c:261` — before: stub
- Anchor: `spec_pipeline_root_get`
- Existing test(s): `tests/unit/src/pipeline/pipeline_root_get.c`, `tests/unit/include/pipeline/pipeline_root_get.c`
- Positive: After pipeline_root_set(&root), CHECK returned pointer.
- Negative: Before any set; CHECK NULL or default pointer per implementation.
- Edge: Call twice; CHECK no mutation.

### `pipeline_root_epoch` — `src/pipeline.c:285` — before: stub
- Anchor: `spec_pipeline_root_epoch`
- Existing test(s): `tests/unit/src/pipeline/pipeline_root_epoch.c`, `tests/unit/include/pipeline/pipeline_root_epoch.c`
- Positive: After two pipeline_root_set calls, CHECK epoch increments by exactly one.
- Negative: Call before any set; CHECK initial epoch value.
- Edge: Call after root reset; CHECK epoch monotonic.

### `pipeline_worker_eos_mark` — `src/pipeline.c:309` — before: no-file
- Anchor: `spec_pipeline_worker_eos_mark`
- Existing test(s): none
- Positive: After P initialized with 1 worker, call pipeline_worker_eos_mark(0, epoch); CHECK worker->eos set and return code.
- Negative: Call with worker>=count; CHECK -1/no state change.
- Edge: Call with stale epoch; CHECK no mark returned.

### `pipeline_stopping` — `src/pipeline.c:342` — before: stub
- Anchor: `spec_pipeline_stopping`
- Existing test(s): `tests/unit/src/pipeline/pipeline_stopping.c`, `tests/unit/include/pipeline/pipeline_stopping.c`
- Positive: Before stop; CHECK 0. After pipeline_ui_finish/shutdown request; CHECK 1.
- Negative: Call repeatedly; CHECK stable.
- Edge: Call after full shutdown; CHECK documented value.

### `pipeline_retire_node_return_try_send` — `src/pipeline.c:366` — before: no-file
- Anchor: `spec_pipeline_retire_node_return_try_send`
- Existing test(s): none
- Positive: Init return queue; call with non-NULL node; CHECK 0 and recv returns node.
- Negative: Call with NULL; CHECK -1/no queue change.
- Edge: Fill queue to capacity; CHECK full returns nonzero/no overwrite.

### `pipeline_retire_node_return_try_recv` — `src/pipeline.c:388` — before: no-file
- Anchor: `spec_pipeline_retire_node_return_try_recv`
- Existing test(s): none
- Positive: Send node then recv; CHECK exact pointer returned.
- Negative: Recv empty queue; CHECK NULL.
- Edge: Drain all queued nodes; CHECK FIFO order and final NULL.

### `pipeline_grep_msg_return_try_send` — `src/pipeline.c:409` — before: no-file
- Anchor: `spec_pipeline_grep_msg_return_try_send`
- Existing test(s): none
- Positive: Init msg return queue; send allocated msg; CHECK recv gets same pointer.
- Negative: Send NULL; CHECK failure/no state change.
- Edge: Fill queue; CHECK full failure.

### `pipeline_grep_msg_return_try_recv` — `src/pipeline.c:432` — before: no-file
- Anchor: `spec_pipeline_grep_msg_return_try_recv`
- Existing test(s): none
- Positive: Send two msgs; CHECK FIFO recv.
- Negative: Empty recv; CHECK NULL.
- Edge: Recv after release/reuse; CHECK no stale pointer.

### `pipeline_result_return_try_send` — `src/pipeline.c:454` — before: no-file
- Anchor: `spec_pipeline_result_return_try_send`
- Existing test(s): none
- Positive: Init result return queue; send result; CHECK recv same pointer.
- Negative: Send NULL; CHECK failure.
- Edge: Fill to capacity; CHECK no overwrite.

### `pipeline_result_return_try_recv` — `src/pipeline.c:478` — before: no-file
- Anchor: `spec_pipeline_result_return_try_recv`
- Existing test(s): none
- Positive: Send two results; CHECK FIFO recv.
- Negative: Empty recv; CHECK NULL.
- Edge: Recv after shutdown drain; CHECK NULL/no crash.

### `pipeline_cmd_recv` — `src/pipeline.c:500` — before: stub
- Anchor: `spec_pipeline_cmd_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_cmd_recv.c`, `tests/unit/include/pipeline/pipeline_cmd_recv.c`
- Positive: Send root ctx to command channel; CHECK pipeline_cmd_recv returns same pointer.
- Negative: Empty/before start; CHECK NULL or blocks only with sender (use nonblocking setup).
- Edge: Send two roots; CHECK FIFO order.

### `pipeline_work_send` — `src/pipeline.c:524` — before: stub
- Anchor: `spec_pipeline_work_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_work_send.c`, `tests/unit/include/pipeline/pipeline_work_send.c`
- Positive: Init work channel; send job; CHECK return 0 and worker recv sees job.
- Negative: Send NULL; CHECK failure/no change.
- Edge: Fill channel; CHECK backpressure/error.

### `pipeline_work_try_recv` — `src/pipeline.c:549` — before: stub
- Anchor: `spec_pipeline_work_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_work_try_recv.c`, `tests/unit/include/pipeline/pipeline_work_try_recv.c`
- Positive: Send job then try_recv; CHECK same pointer. Empty; CHECK NULL.
- Negative: Use two workers; CHECK any worker receives exactly once.
- Edge: Close channel; CHECK NULL.

### `pipeline_done_send` — `src/pipeline.c:573` — before: stub
- Anchor: `spec_pipeline_done_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_done_send.c`, `tests/unit/include/pipeline/pipeline_done_send.c`
- Positive: Init worker done queue; send result; CHECK recv sees it.
- Negative: NULL result; CHECK failure.
- Edge: Full queue; CHECK failure/no overwrite.

### `pipeline_done_try_recv` — `src/pipeline.c:601` — before: stub
- Anchor: `spec_pipeline_done_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_done_try_recv.c`, `tests/unit/include/pipeline/pipeline_done_try_recv.c`
- Positive: Send two results; CHECK FIFO. Empty; CHECK NULL.
- Negative: Close; CHECK NULL.
- Edge: After drain, send again; CHECK new item received.

### `pipeline_grep_work_send` — `src/pipeline.c:628` — before: stub
- Anchor: `spec_pipeline_grep_work_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_work_send.c`, `tests/unit/include/pipeline/pipeline_grep_work_send.c`
- Positive: Init grep work queue; send result; CHECK recv same pointer.
- Negative: NULL; CHECK failure.
- Edge: Full queue; CHECK failure.

### `pipeline_grep_work_try_recv` — `src/pipeline.c:656` — before: stub
- Anchor: `spec_pipeline_grep_work_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_work_try_recv.c`, `tests/unit/include/pipeline/pipeline_grep_work_try_recv.c`
- Positive: Send and recv exact result.
- Negative: Empty returns NULL.
- Edge: Close returns NULL.

### `pipeline_grep_msg_send` — `src/pipeline.c:683` — before: stub
- Anchor: `spec_pipeline_grep_msg_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_msg_send.c`, `tests/unit/include/pipeline/pipeline_grep_msg_send.c`
- Positive: Init grep msg queue; send msg; CHECK recv exact pointer.
- Negative: NULL send fails.
- Edge: Full queue fails and msg not queued.

### `pipeline_grep_msg_recv` — `src/pipeline.c:706` — before: stub
- Anchor: `spec_pipeline_grep_msg_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_msg_recv.c`, `tests/unit/include/pipeline/pipeline_grep_msg_recv.c`
- Positive: Send two msgs; CHECK FIFO blocking recv.
- Negative: Send STOP/EOS; CHECK kind preserved.
- Edge: After shutdown; CHECK thread exits/no hang when EOS queued.

### `pipeline_grep_msg_try_recv` — `src/pipeline.c:728` — before: stub
- Anchor: `spec_pipeline_grep_msg_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_msg_try_recv.c`, `tests/unit/include/pipeline/pipeline_grep_msg_try_recv.c`
- Positive: Send then try_recv exact pointer.
- Negative: Empty NULL.
- Edge: Close NULL.

### `pipeline_grep_cfg_send` — `src/pipeline.c:750` — before: stub
- Anchor: `spec_pipeline_grep_cfg_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_cfg_send.c`, `tests/unit/include/pipeline/pipeline_grep_cfg_send.c`
- Positive: Init cfg channel; send cfg; CHECK recv exact pointer.
- Negative: NULL send fails.
- Edge: Full queue fails/no leak.

### `pipeline_grep_cfg_recv` — `src/pipeline.c:773` — before: stub
- Anchor: `spec_pipeline_grep_cfg_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_cfg_recv.c`, `tests/unit/include/pipeline/pipeline_grep_cfg_recv.c`
- Positive: Send cfg; CHECK blocking recv exact pointer.
- Negative: Send two; CHECK FIFO.
- Edge: EOS cfg sentinel; CHECK returned and flags set.

### `pipeline_grep_cfg_try_recv` — `src/pipeline.c:795` — before: stub
- Anchor: `spec_pipeline_grep_cfg_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_cfg_try_recv.c`, `tests/unit/include/pipeline/pipeline_grep_cfg_try_recv.c`
- Positive: Send then try_recv exact pointer.
- Negative: Empty NULL.
- Edge: Full/closed behavior checked.

### `pipeline_grep_retire_try_send` — `src/pipeline.c:817` — before: stub
- Anchor: `spec_pipeline_grep_retire_try_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_retire_try_send.c`, `tests/unit/include/pipeline/pipeline_grep_retire_try_send.c`
- Positive: Send lines pointer; CHECK 0 and recv same pointer.
- Negative: NULL send fails.
- Edge: Full queue fails.

### `pipeline_grep_retire_try_recv` — `src/pipeline.c:840` — before: stub
- Anchor: `spec_pipeline_grep_retire_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_grep_retire_try_recv.c`, `tests/unit/include/pipeline/pipeline_grep_retire_try_recv.c`
- Positive: Send two lines objects; CHECK FIFO recv.
- Negative: Empty NULL.
- Edge: After drain NULL.

### `pipeline_ui_cmd_recv` — `src/pipeline.c:862` — before: stub
- Anchor: `spec_pipeline_ui_cmd_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_ui_cmd_recv.c`, `tests/unit/include/pipeline/pipeline_ui_cmd_recv.c`
- Positive: Send UI command; CHECK blocking recv exact pointer.
- Negative: Send STOP/ACK command; CHECK fields.
- Edge: After shutdown channel closed; CHECK no hang.

### `pipeline_ui_cmd_try_recv` — `src/pipeline.c:886` — before: stub
- Anchor: `spec_pipeline_ui_cmd_try_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_ui_cmd_try_recv.c`, `tests/unit/include/pipeline/pipeline_ui_cmd_try_recv.c`
- Positive: Send then try_recv exact pointer.
- Negative: Empty NULL.
- Edge: Close NULL.

### `pipeline_ui_ack_send` — `src/pipeline.c:910` — before: stub
- Anchor: `spec_pipeline_ui_ack_send`
- Existing test(s): `tests/unit/src/pipeline/pipeline_ui_ack_send.c`, `tests/unit/include/pipeline/pipeline_ui_ack_send.c`
- Positive: Send status 0 and 2; CHECK queue contains both in order.
- Negative: Send negative status; CHECK preserved or rejected per spec.
- Edge: Full queue failure/no overwrite.

### `pipeline_ui_ack_recv` — `src/pipeline.c:935` — before: stub
- Anchor: `spec_pipeline_ui_ack_recv`
- Existing test(s): `tests/unit/src/pipeline/pipeline_ui_ack_recv.c`, `tests/unit/include/pipeline/pipeline_ui_ack_recv.c`
- Positive: Send 7; CHECK recv 7.
- Negative: Empty returns -1/sentinel per implementation.
- Edge: Multiple statuses FIFO.

### `pipeline_ui_finish` — `src/pipeline.c:962` — before: stub
- Anchor: `spec_pipeline_ui_finish`
- Existing test(s): `tests/unit/src/pipeline/pipeline_ui_finish.c`, `tests/unit/include/pipeline/pipeline_ui_finish.c`
- Positive: Call once; CHECK stopping flag set and command queued.
- Negative: Call twice; CHECK idempotent.
- Edge: Call before start; CHECK safe.

### `free_state` — `src/pipeline.c:989` — before: stub
- Anchor: `spec_free_state`
- Existing test(s): `tests/unit/src/pipeline/free_state.c`
- Positive: Start pipeline then call free_state(); CHECK worker arrays/resource pointers reset.
- Negative: Call on zero state; CHECK no crash.
- Edge: Call twice; CHECK idempotent.

### `stop_grep` — `src/pipeline.c:1036` — before: no-file
- Anchor: `spec_stop_grep`
- Existing test(s): none
- Positive: Start pipeline with 2 workers; call stop_grep(2); CHECK each grep queue gets EOS and threads exit.
- Negative: Call with count 0; CHECK no-op.
- Edge: Call twice; CHECK idempotent/no double EOS.

### `stop_ui_and_grep` — `src/pipeline.c:1060` — before: stub
- Anchor: `spec_stop_ui_and_grep`
- Existing test(s): `tests/unit/src/pipeline/stop_ui_and_grep.c`
- Positive: Start pipeline; call stop_ui_and_grep(); CHECK UI finish and grep EOS queued.
- Negative: Call twice; CHECK idempotent.
- Edge: Call before start; CHECK safe.

### `pipeline_start` — `src/pipeline.c:1088` — before: stub
- Anchor: `spec_pipeline_start`
- Existing test(s): `tests/unit/src/pipeline/pipeline_start.c`, `tests/unit/include/pipeline/pipeline_start.c`
- Positive: Call with workers=1; CHECK channels initialized and threads created.
- Negative: Call twice without shutdown; CHECK documented failure/no duplicate threads.
- Edge: Call with workers=9; CHECK heap path and channels initialized.

### `pipeline_shutdown` — `src/pipeline.c:1211` — before: stub
- Anchor: `spec_pipeline_shutdown`
- Existing test(s): `tests/unit/src/pipeline/pipeline_shutdown.c`, `tests/unit/include/pipeline/pipeline_shutdown.c`
- Positive: Start then shutdown; CHECK all threads joined and queues drained.
- Negative: Shutdown twice; CHECK idempotent.
- Edge: Shutdown before start; CHECK safe/no crash.

### `process_result` — `src/pipeline.c:1245` — before: stub
- Anchor: `spec_process_result`
- Existing test(s): `tests/unit/src/pipeline/process_result.c`
- Positive: Send normal result with root; call process_result(); CHECK counters/state updated and result recycled.
- Negative: Send error/cancel result; CHECK failed/canceled flags set.
- Edge: Send NULL result/root; CHECK no crash.

### `pipeline_run` — `src/pipeline.c:1291` — before: stub
- Anchor: `spec_pipeline_run`
- Existing test(s): `tests/unit/src/pipeline/pipeline_run.c`, `tests/unit/include/pipeline/pipeline_run.c`
- Positive: Run pipeline with one file job and no TUI; CHECK exit code and output.
- Negative: Run with failing job; CHECK failure propagated.
- Edge: Run with empty root; CHECK clean exit 0/1 per spec.

### `grep_scan_to_buf` — `src/process.c:24` — before: stub
- Anchor: `spec_grep_scan_to_buf`
- Existing test(s): `tests/unit/src/process/grep_scan_to_buf.c`
- Positive: Fixed find "ab" in "xxabyy"; CHECK JSTR_OK, out text and matched_out=1.
- Negative: No match; CHECK matched_out=0 and out empty.
- Edge: Empty buffer/find; CHECK no crash and match semantics documented.

### `grep_collect_file_n` — `src/process.c:97` — before: stub
- Anchor: `spec_grep_collect_file_n`
- Existing test(s): `tests/unit/src/process/grep_collect_file_n.c`, `tests/unit/include/process/grep_collect_file_n.c`
- Positive: Input with three matches and limit=2; CHECK G.grep_lines has two entries and offsets correct.
- Negative: limit=0; CHECK no entries.
- Edge: Empty find; CHECK bounded collection/no infinite loop.

### `grep_collect_file` — `src/process.c:176` — before: stub
- Anchor: `spec_grep_collect_file`
- Existing test(s): `tests/unit/src/process/grep_collect_file.c`, `tests/unit/include/process/grep_collect_file.c`
- Positive: Input with two matches; CHECK G.grep_lines entries and match offsets.
- Negative: No match; CHECK no entries.
- Edge: Multiline and no trailing newline; CHECK line numbers and offsets.

### `process_buffer_compute` — `src/process.c:206` — before: stub
- Anchor: `spec_process_buffer_compute`
- Existing test(s): `tests/unit/src/process/process_buffer_compute.c`
- Positive: Replace "a"->"b" in "aaa"; CHECK out_changed=3 and buf becomes "bbb".
- Negative: No match; CHECK out_changed=0 and buf unchanged.
- Edge: Empty find/replace and longer replacement; CHECK expected counts/buffer.

### `process_job` — `src/process.c:261` — before: stub
- Anchor: `spec_process_job`
- Existing test(s): `tests/unit/src/process/process_job.c`, `tests/unit/include/process/process_job.c`
- Positive: Run fixed replacement on file descriptor; CHECK output bytes and result metadata.
- Negative: Read error/invalid st; CHECK error result.
- Edge: Empty file and binary content; CHECK no crash.

### `process_stdin_job` — `src/process.c:377` — before: stub
- Anchor: `spec_process_stdin_job`
- Existing test(s): `tests/unit/src/process/process_stdin_job.c`
- Positive: Pipe "abc" and replace b->X; CHECK output "aXc" and result.
- Negative: Empty stdin; CHECK empty output.
- Edge: Large/multiline stdin; CHECK all lines processed.

### `process_mem_job` — `src/process.c:459` — before: stub
- Anchor: `spec_process_mem_job`
- Existing test(s): `tests/unit/src/process/process_mem_job.c`
- Positive: Use mem_file payload and replace; CHECK buffer/result.
- Negative: NULL bufp/file; CHECK graceful error.
- Edge: Empty payload; CHECK success/no change.

### `maybe_send_eos` — `src/process.c:533` — before: stub
- Anchor: `spec_maybe_send_eos`
- Existing test(s): `tests/unit/src/process/maybe_send_eos.c`
- Positive: Root with worker eos not set and final job; call maybe_send_eos(); CHECK EOS queued.
- Negative: Root with pending jobs; CHECK no EOS queued.
- Edge: Call twice; CHECK only one EOS.

### `result_alloc` — `src/process.c:552` — before: no-file
- Anchor: `spec_result_alloc`
- Existing test(s): none
- Positive: Call result_alloc(0) twice; CHECK distinct/recycled objects and zeroed fields.
- Negative: Call with worker>=count; CHECK NULL/no crash.
- Edge: Call after pipeline return queue has result; CHECK reuse from queue.

### `maybe_send_eos_impl` — `src/process.c:595` — before: no-file
- Anchor: `spec_maybe_send_eos_impl`
- Existing test(s): none
- Positive: Seed root/worker with eos condition; call implementation; CHECK EOS sent and flag set.
- Negative: Seed non-final job; CHECK no EOS.
- Edge: Seed stale epoch; CHECK no EOS.

### `finish_worker` — `src/process.c:630` — before: stub
- Anchor: `spec_finish_worker`
- Existing test(s): `tests/unit/src/process/finish_worker.c`
- Positive: Seed root with one worker and done queue; call finish_worker(); CHECK EOS/send state and result flushed.
- Negative: Call twice; CHECK idempotent.
- Edge: Call with no workers; CHECK no-op.

### `process_thread` — `src/process.c:656` — before: stub
- Anchor: `spec_process_thread`
- Existing test(s): `tests/unit/src/process/process_thread.c`, `tests/unit/include/process/process_thread.c`
- Positive: Run process_thread(&ctx) with one job; CHECK job consumed and result sent.
- Negative: Send STOP; CHECK thread exits.
- Edge: NULL arg; CHECK graceful exit.

### `far_compile` — `src/process.c:771` — before: stub
- Anchor: `spec_far_compile`
- Existing test(s): `tests/unit/src/process/far_compile.c`, `tests/unit/include/process/far_compile.c`
- Positive: Compile same t twice with force_recompile=0; CHECK cache hit/no recompile.
- Negative: force_recompile=1; CHECK recompiled state.
- Edge: Invalid regex; CHECK error buffer text and JSTR_ERR.

### `procfs_iter_init` — `src/procfs.c:15` — before: meaningful
- Anchor: `spec_procfs_iter_init`
- Existing test(s): `tests/unit/src/procfs/procfs_iter_init.c`, `tests/unit/include/procfs/procfs_iter_init.c`
- Positive: Init with "MemAvailable: 123 kB\n"; CHECK iter fields point into buffer with correct len.
- Negative: Init empty buffer; CHECK len 0 and no crash.
- Edge: Init buffer with no delimiter; CHECK whole buffer as one field.

### `procfs_iter_next` — `src/procfs.c:42` — before: meaningful
- Anchor: `spec_procfs_iter_next`
- Existing test(s): `tests/unit/src/procfs/procfs_iter_next.c`, `tests/unit/include/procfs/procfs_iter_next.c`
- Positive: Parse key/value pairs with ':' and '\n'; CHECK exact slices.
- Negative: Malformed line; CHECK safe skip/return 0.
- Edge: Trailing delimiter and delimiter=0; CHECK bounded parsing.

### `procfs_mem_available` — `src/procfs.c:109` — before: meaningful
- Anchor: `spec_procfs_mem_available`
- Existing test(s): `tests/unit/src/procfs/procfs_mem_available.c`, `tests/unit/include/procfs/procfs_mem_available.c`
- Positive: Read real /proc/meminfo via shim; CHECK value parsed from MemAvailable line.
- Negative: Missing MemAvailable line; CHECK 0 fallback.
- Edge: Empty/unreadable file; CHECK 0/no crash.

### `spmc_chan_init` — `src/spmc.c:8` — before: meaningful
- Anchor: `spec_spmc_chan_init`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_init.c`, `tests/unit/include/spmc/spmc_chan_init.c`
- Positive: Init cap 2; CHECK 0, closed=0, slots/cap stored.
- Negative: cap 0/NULL slots; CHECK error.
- Edge: Init twice; CHECK resets indexes/closed.

### `spmc_chan_send` — `src/spmc.c:45` — before: meaningful
- Anchor: `spec_spmc_chan_send`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_send.c`, `tests/unit/include/spmc/spmc_chan_send.c`
- Positive: Send 3 values to cap 3; CHECK 0 and slot contents.
- Negative: Full send returns nonzero and no overwrite.
- Edge: NULL channel/value returns error/no crash.

### `spmc_chan_recv` — `src/spmc.c:84` — before: stub
- Anchor: `spec_spmc_chan_recv`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_recv.c`, `tests/unit/include/spmc/spmc_chan_recv.c`
- Positive: Blocking recv after send returns FIFO values.
- Negative: Concurrent send/recv with two producers; CHECK all values received once.
- Edge: Closed+empty channel returns NULL without hang.

### `spmc_chan_try_recv` — `src/spmc.c:122` — before: meaningful
- Anchor: `spec_spmc_chan_try_recv`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_try_recv.c`, `tests/unit/include/spmc/spmc_chan_try_recv.c`
- Positive: Send one then try_recv exact value.
- Negative: Empty returns NULL.
- Edge: After close with queued data, CHECK queued data drained then NULL.

### `spmc_chan_close` — `src/spmc.c:160` — before: stub
- Anchor: `spec_spmc_chan_close`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_close.c`, `tests/unit/include/spmc/spmc_chan_close.c`
- Positive: Close channel and CHECK closed flag; recv after drain returns NULL.
- Negative: Double close idempotent.
- Edge: Close while data queued; CHECK queued data still readable.

### `spmc_chan_is_closed` — `src/spmc.c:184` — before: stub
- Anchor: `spec_spmc_chan_is_closed`
- Existing test(s): `tests/unit/src/spmc/spmc_chan_is_closed.c`, `tests/unit/include/spmc/spmc_chan_is_closed.c`
- Positive: Before close returns 0; after close returns 1.
- Negative: Double close still 1.
- Edge: NULL/no-init channel returns 1/no crash.

### `spsc_backoff` — `src/spsc.c:14` — before: stub
- Anchor: `spec_spsc_backoff`
- Existing test(s): `tests/unit/src/spsc/spsc_backoff.c`, `tests/unit/include/spsc/spsc_backoff.c`
- Positive: Call with spin=0/1/10; CHECK spin grows according to code.
- Negative: Call with large spin; CHECK cap/no overflow.
- Edge: Call repeatedly; CHECK eventual yield without hang.

### `spsc_chan_init` — `src/spsc.c:46` — before: meaningful
- Anchor: `spec_spsc_chan_init`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_init.c`, `tests/unit/include/spsc/spsc_chan_init.c`
- Positive: Init cap 1; CHECK fields and indices zero, closed 0.
- Negative: cap 0/NULL slots error.
- Edge: Init used channel; CHECK reset.

### `spsc_chan_new` — `src/spsc.c:82` — before: meaningful
- Anchor: `spec_spsc_chan_new`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_new.c`, `tests/unit/include/spsc/spsc_chan_new.c`
- Positive: Create cap 4; CHECK non-NULL slots/cap.
- Negative: Create cap 0; CHECK NULL or documented fallback.
- Edge: Create/free repeatedly; CHECK no leak.

### `spsc_chan_free` — `src/spsc.c:128` — before: stub
- Anchor: `spec_spsc_chan_free`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_free.c`, `tests/unit/include/spsc/spsc_chan_free.c`
- Positive: Free created channel; CHECK no crash under ASAN.
- Negative: Free NULL no-op.
- Edge: Double free avoided by setting pointer NULL in helper test.

### `spsc_chan_send` — `src/spsc.c:156` — before: meaningful
- Anchor: `spec_spsc_chan_send`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_send.c`, `tests/unit/include/spsc/spsc_chan_send.c`
- Positive: Send to cap 2; CHECK FIFO and 0 return.
- Negative: Full returns -1/no overwrite.
- Edge: NULL args fail safely.

### `spsc_chan_try_send` — `src/spsc.c:194` — before: meaningful
- Anchor: `spec_spsc_chan_try_send`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_try_send.c`, `tests/unit/include/spsc/spsc_chan_try_send.c`
- Positive: Try send to empty cap 1 success; second fails.
- Negative: NULL fails.
- Edge: After close send fails.

### `spsc_chan_recv` — `src/spsc.c:228` — before: meaningful
- Anchor: `spec_spsc_chan_recv`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_recv.c`, `tests/unit/include/spsc/spsc_chan_recv.c`
- Positive: Send/recv FIFO; blocking path returns exact pointer.
- Negative: Concurrent producer/consumer gets all items.
- Edge: Closed+drained returns NULL.

### `spsc_chan_try_recv` — `src/spsc.c:265` — before: meaningful
- Anchor: `spec_spsc_chan_try_recv`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_try_recv.c`, `tests/unit/include/spsc/spsc_chan_try_recv.c`
- Positive: Send then try_recv exact value.
- Negative: Empty returns NULL.
- Edge: Closed drained returns NULL.

### `spsc_chan_close` — `src/spsc.c:296` — before: stub
- Anchor: `spec_spsc_chan_close`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_close.c`, `tests/unit/include/spsc/spsc_chan_close.c`
- Positive: Close and CHECK is_closed.
- Negative: Double close idempotent.
- Edge: Close with queued item; CHECK item still recv.

### `spsc_chan_is_closed` — `src/spsc.c:320` — before: stub
- Anchor: `spec_spsc_chan_is_closed`
- Existing test(s): `tests/unit/src/spsc/spsc_chan_is_closed.c`, `tests/unit/include/spsc/spsc_chan_is_closed.c`
- Positive: Open returns 0; closed returns 1.
- Negative: NULL returns 1/no crash.
- Edge: After reinit returns 0.

### `restore_terminal` — `src/terminal.c:38` — before: stub
- Anchor: `spec_restore_terminal`
- Existing test(s): `tests/unit/src/terminal/restore_terminal.c`
- Positive: Seed G.term_saved=1 and termios; call restore_terminal(); CHECK tcsetattr called with saved attrs and flag cleared.
- Negative: Seed saved=0; CHECK no tcsetattr.
- Edge: Call with closed STDOUT_FILENO; CHECK no crash.

### `handle_signal` — `src/terminal.c:67` — before: stub
- Anchor: `spec_handle_signal`
- Existing test(s): `tests/unit/src/terminal/handle_signal.c`
- Positive: Set G.term_saved and call handle_signal(SIGINT); CHECK G.signal value/restore invoked.
- Negative: Call SIGWINCH; CHECK resize flag only.
- Edge: Call unknown signal; CHECK no state change.

### `handle_winch` — `src/terminal.c:93` — before: stub
- Anchor: `spec_handle_winch`
- Existing test(s): `tests/unit/src/terminal/handle_winch.c`
- Positive: Call handle_winch(SIGWINCH) with COLUMNS/LINES set; CHECK G.term_cols/rows updated.
- Negative: Unset env; CHECK fallback to ioctl/defaults.
- Edge: Call twice; CHECK idempotent.

### `term_clear_screen` — `src/terminal.c:117` — before: stub
- Anchor: `spec_term_clear_screen`
- Existing test(s): `tests/unit/src/terminal/term_clear_screen.c`
- Positive: Redirect stdout; call term_clear_screen(); CHECK exact ANSI sequence.
- Negative: Call twice; CHECK repeated sequence.
- Edge: Call with non-tty stdout; CHECK no crash.

### `term_home` — `src/terminal.c:142` — before: stub
- Anchor: `spec_term_home`
- Existing test(s): `tests/unit/src/terminal/term_home.c`
- Positive: Redirect stdout; CHECK cursor-home ANSI sequence.
- Negative: Call after clear; CHECK independent output.
- Edge: Non-tty no crash.

### `term_clear_and_home` — `src/terminal.c:167` — before: stub
- Anchor: `spec_term_clear_and_home`
- Existing test(s): `tests/unit/src/terminal/term_clear_and_home.c`
- Positive: Redirect stdout; CHECK combined clear+home sequence.
- Negative: Call twice; CHECK deterministic output.
- Edge: Non-tty no crash.

### `term_clear_line_end` — `src/terminal.c:191` — before: stub
- Anchor: `spec_term_clear_line_end`
- Existing test(s): `tests/unit/src/terminal/term_clear_line_end.c`
- Positive: Redirect stdout; CHECK erase-to-EOL sequence.
- Negative: Call twice; CHECK deterministic.
- Edge: Non-tty no crash.

### `term_clear_down` — `src/terminal.c:216` — before: stub
- Anchor: `spec_term_clear_down`
- Existing test(s): `tests/unit/src/terminal/term_clear_down.c`
- Positive: Redirect stdout; CHECK erase-down sequence.
- Negative: Call twice; CHECK deterministic.
- Edge: Non-tty no crash.

### `term_show_cursor` — `src/terminal.c:241` — before: stub
- Anchor: `spec_term_show_cursor`
- Existing test(s): `tests/unit/src/terminal/term_show_cursor.c`
- Positive: Redirect stdout; CHECK show-cursor sequence.
- Negative: Call twice; CHECK deterministic.
- Edge: Non-tty no crash.

### `term_hide_cursor` — `src/terminal.c:266` — before: stub
- Anchor: `spec_term_hide_cursor`
- Existing test(s): `tests/unit/src/terminal/term_hide_cursor.c`
- Positive: Redirect stdout; CHECK hide-cursor sequence.
- Negative: Call twice; CHECK deterministic.
- Edge: Non-tty no crash.

### `term_move_cursor` — `src/terminal.c:291` — before: stub
- Anchor: `spec_term_move_cursor`
- Existing test(s): `tests/unit/src/terminal/term_move_cursor.c`
- Positive: Call term_move_cursor(3,7); CHECK exact \\033[4;8H sequence.
- Negative: Zero indices; CHECK 1;1 output.
- Edge: Large indices; CHECK decimal formatting/no overflow.

### `setup_terminal` — `src/terminal.c:322` — before: stub
- Anchor: `spec_setup_terminal`
- Existing test(s): `tests/unit/src/terminal/setup_terminal.c`
- Positive: Set env TERM/COLUMNS/LINES; call setup_terminal() on pty; CHECK saved flag and sizes.
- Negative: Non-tty stdin; CHECK graceful no-crash path.
- Edge: Call twice; CHECK idempotent/no duplicate signal handlers observable.

### `get_terminal_cols` — `src/terminal.c:376` — before: stub
- Anchor: `spec_get_terminal_cols`
- Existing test(s): `tests/unit/src/terminal/get_terminal_cols.c`
- Positive: Set COLUMNS=123; CHECK 123.
- Negative: Unset COLUMNS on non-tty; CHECK fallback default.
- Edge: COLUMNS=0/garbage; CHECK clamped/default.

### `interactive_compile_include_exclude` — `src/terminal.c:417` — before: stub
- Anchor: `spec_interactive_compile_include_exclude`
- Existing test(s): `tests/unit/src/terminal/interactive_compile_include_exclude.c`
- Positive: Compile valid include/exclude regexes; CHECK JSTR_OK and G.inc_re/exc_re populated.
- Negative: Invalid regex; CHECK JSTR_ERR and err_buf message.
- Edge: Empty strings; CHECK no regex compiled.

### `interactive_file_pass` — `src/terminal.c:481` — before: stub
- Anchor: `spec_interactive_file_pass`
- Existing test(s): `tests/unit/src/terminal/interactive_file_pass.c`
- Positive: Seed files_buf and include/exclude regs; CHECK accepted/rejected names.
- Negative: Exclude match returns 0.
- Edge: Empty buffers accept all.

### `parse_interactive_flags` — `src/terminal.c:521` — before: stub
- Anchor: `spec_parse_interactive_flags`
- Existing test(s): `tests/unit/src/terminal/parse_interactive_flags.c`
- Positive: Parse "irg" into G flags; CHECK bits.
- Negative: Parse unknown char; CHECK ignored/no crash.
- Edge: Parse NULL/empty; CHECK no change.

### `get_terminal_rows` — `src/terminal.c:588` — before: stub
- Anchor: `spec_get_terminal_rows`
- Existing test(s): `tests/unit/src/terminal/get_terminal_rows.c`
- Positive: Set LINES=44; CHECK 44.
- Negative: Unset LINES on non-tty; CHECK default.
- Edge: LINES=0/garbage; CHECK fallback.

### `refresh_terminal_size` — `src/terminal.c:626` — before: no-file
- Anchor: `spec_refresh_terminal_size`
- Existing test(s): none
- Positive: Set COLUMNS/LINES and call refresh_terminal_size(); CHECK G.term_cols/rows updated.
- Negative: Unset both; CHECK defaults.
- Edge: Call with huge values; CHECK clamped to unsigned short.

### `field_buf` — `src/terminal.c:672` — before: stub
- Anchor: `spec_field_buf`
- Existing test(s): `tests/unit/src/terminal/field_buf.c`
- Positive: Call field_buf for each index 0..6; CHECK exact buffer pointer returned.
- Negative: Out-of-range index; CHECK NULL/no crash.
- Edge: NULL buffers; CHECK no crash.

### `field_affects_recompile` — `src/terminal.c:716` — before: meaningful
- Anchor: `spec_field_affects_recompile`
- Existing test(s): `tests/unit/src/terminal/field_affects_recompile.c`
- Positive: CHECK indices for find/flags/files/include/exclude return 1; rplc/backup return 0.
- Negative: Out-of-range returns 0.
- Edge: Repeated calls stable.

### `jstr_unescape_copy` — `src/terminal.c:746` — before: stub
- Anchor: `spec_jstr_unescape_copy`
- Existing test(s): `tests/unit/src/terminal/jstr_unescape_copy.c`
- Positive: Copy "\\t\\n\\\\x41" into dst; CHECK expanded chars.
- Negative: Copy plain string; CHECK byte-for-byte.
- Edge: Copy empty/NULL jstr and self-copy; CHECK no crash/correct result.

### `confirm_render_field` — `src/terminal.c:775` — before: stub
- Anchor: `spec_confirm_render_field`
- Existing test(s): `tests/unit/src/terminal/confirm_render_field.c`
- Positive: Seed field_info and buffers; call with is_active 0/1; CHECK stdout contains value and active marker only when active.
- Negative: Long value; CHECK no overflow.
- Edge: NULL info/buf and empty field name; CHECK no crash and deterministic output.

### `confirm_read_key` — `src/terminal.c:809` — before: stub
- Anchor: `spec_confirm_read_key`
- Existing test(s): `tests/unit/src/terminal/confirm_read_key.c`
- Positive: Feed 'a' via pty; CHECK returns key char and out_char='a'.
- Negative: Feed ESC; CHECK key classification.
- Edge: Closed stdin; CHECK sentinel/no hang.

### `confirm_read_key_timeout` — `src/terminal.c:922` — before: stub
- Anchor: `spec_confirm_read_key_timeout`
- Existing test(s): `tests/unit/src/terminal/confirm_read_key_timeout.c`
- Positive: Feed key before timeout; CHECK immediate return.
- Negative: No input and timeout=1; CHECK timeout sentinel quickly.
- Edge: timeout=0; CHECK nonblocking behavior.

### `grep_now_ms` — `src/terminal.c:955` — before: stub
- Anchor: `spec_grep_now_ms`
- Existing test(s): `tests/unit/src/terminal/grep_now_ms.c`
- Positive: Call twice; CHECK monotonic nonnegative values.
- Negative: Call after sleep; CHECK delta >=1ms.
- Edge: Check no overflow for realistic values.

### `grep_now_us` — `src/terminal.c:981` — before: stub
- Anchor: `spec_grep_now_us`
- Existing test(s): `tests/unit/src/terminal/grep_now_us.c`
- Positive: Call twice; CHECK us value >= ms*1000 scale relationship.
- Negative: Call after sleep; CHECK delta >=1000us.
- Edge: Check monotonic.

### `render_tui_header_and_stats` — `src/terminal.c:1010` — before: stub
- Anchor: `spec_render_tui_header_and_stats`
- Existing test(s): `tests/unit/src/terminal/render_tui_header_and_stats.c`
- Positive: Redirect stdout; call with known counts; CHECK header/stats text includes values.
- Negative: Zero counts; CHECK output.
- Edge: Very large counts; CHECK formatting.

### `grep_field_buf` — `src/terminal.c:1087` — before: stub
- Anchor: `spec_grep_field_buf`
- Existing test(s): `tests/unit/src/terminal/grep_field_buf.c`
- Positive: Call grep_field_buf for all four indices; CHECK exact buffer pointers.
- Negative: Out-of-range returns NULL.
- Edge: NULL buffers safe.

### `grep_field_affects_recompile` — `src/terminal.c:1122` — before: meaningful
- Anchor: `spec_grep_field_affects_recompile`
- Existing test(s): `tests/unit/src/terminal/grep_field_affects_recompile.c`
- Positive: CHECK find/files/include/exclude all require recompile; others/out-of-range return 0.
- Negative: Repeated calls stable.
- Edge: Boundary indices checked.

### `grep_print_line` — `src/terminal.c:1152` — before: stub
- Anchor: `spec_grep_print_line`
- Existing test(s): `tests/unit/src/terminal/grep_print_line.c`
- Positive: Seed grep_line_ty with highlight; call with is_selected 0/1 and cols=80; CHECK prefix/highlight ANSI output and return count.
- Negative: cols smaller than prefix; CHECK truncation/no OOB.
- Edge: Empty line; CHECK newline handling.

### `grep_match_cap` — `src/terminal.c:1211` — before: stub
- Anchor: `spec_grep_match_cap`
- Existing test(s): `tests/unit/src/terminal/grep_match_cap.c`
- Positive: Call repeatedly; CHECK consistent positive cap.
- Negative: Set env/global affecting cap; CHECK adjusted cap.
- Edge: Extreme env value; CHECK clamped.

### `grep_emit_selected` — `src/terminal.c:1237` — before: stub
- Anchor: `spec_grep_emit_selected`
- Existing test(s): `tests/unit/src/terminal/grep_emit_selected.c`
- Positive: Seed selected line and stdout file; call grep_emit_selected(); CHECK exact line emitted once.
- Negative: No selection; CHECK no output.
- Edge: Selection beyond vis bounds; CHECK no OOB/no crash.

### `retire_node_alloc` — `src/terminal.c:1302` — before: no-file
- Anchor: `spec_retire_node_alloc`
- Existing test(s): none
- Positive: Init return queue and call retire_node_alloc(0); CHECK non-NULL or recycled object with zeroed fields.
- Negative: Call with invalid worker; CHECK NULL/no crash.
- Edge: Call twice; CHECK independent objects.

### `grep_retire_flush` — `src/terminal.c:1317` — before: stub
- Anchor: `spec_grep_retire_flush`
- Existing test(s): `tests/unit/src/terminal/grep_retire_flush.c`
- Positive: Seed pending retire nodes; call grep_retire_flush(); CHECK all queued and pending cleared.
- Negative: No pending; CHECK 0.
- Edge: Pipeline not started; CHECK safe no-op/error.

### `grep_lines_discard` — `src/terminal.c:1351` — before: stub
- Anchor: `spec_grep_lines_discard`
- Existing test(s): `tests/unit/src/terminal/grep_lines_discard.c`
- Positive: Seed worker lines with nodes; call grep_lines_discard(); CHECK nodes returned/recycled and lines state reset.
- Negative: NULL lines; CHECK no crash.
- Edge: Call twice; CHECK idempotent.

### `grep_lines_reserve` — `src/terminal.c:1398` — before: stub
- Anchor: `spec_grep_lines_reserve`
- Existing test(s): `tests/unit/src/terminal/grep_lines_reserve.c`
- Positive: Reserve below/above current cap; CHECK capacity grows and old data preserved.
- Negative: Reserve 0; CHECK no shrink.
- Edge: Reserve huge; CHECK failure path/no crash.

### `grep_lines_append_batch` — `src/terminal.c:1432` — before: stub
- Anchor: `spec_grep_lines_append_batch`
- Existing test(s): `tests/unit/src/terminal/grep_lines_append_batch.c`
- Positive: Seed lines and two grep_line_ty; call append; CHECK copied fields/order and cap growth.
- Negative: n=0; CHECK no mutation.
- Edge: NULL src with n>0; CHECK no crash per implementation.

### `grep_msg_release_terminal` — `src/terminal.c:1449` — before: no-file
- Anchor: `spec_grep_msg_release_terminal`
- Existing test(s): none
- Positive: Seed grep message with owned terminal payload; call release; CHECK payload freed and fields reset.
- Negative: NULL msg safe.
- Edge: Message without payload; CHECK no double free.

### `grep_lines_append_batch_impl` — `src/terminal.c:1478` — before: no-file
- Anchor: `spec_grep_lines_append_batch_impl`
- Existing test(s): none
- Positive: Seed lines with existing data and append batch; CHECK exact order/count.
- Negative: Append into nil lines; CHECK allocation/copy.
- Edge: Empty/oversized n; CHECK bounded behavior.

### `grep_dup` — `src/terminal.c:1489` — before: stub
- Anchor: `spec_grep_dup`
- Existing test(s): `tests/unit/src/terminal/grep_dup.c`
- Positive: Copy jstr to NUL-terminated malloc; CHECK bytes and terminator.
- Negative: Empty jstr; CHECK empty string.
- Edge: Embedded NUL input; CHECK bounded copy.

### `grep_send_cfg` — `src/terminal.c:1521` — before: stub
- Anchor: `spec_grep_send_cfg`
- Existing test(s): `tests/unit/src/terminal/grep_send_cfg.c`
- Positive: Seed buffers and call grep_send_cfg(kind,gen,limit,...); CHECK cfg sent with copied strings and ownership rules.
- Negative: Invalid kind; CHECK no crash.
- Edge: Empty buffers; CHECK empty strings sent.

### `grep_interactive_loop` — `src/terminal.c:1579` — before: stub
- Anchor: `spec_grep_interactive_loop`
- Existing test(s): `tests/unit/src/terminal/grep_interactive_loop.c`, `tests/unit/include/terminal/grep_interactive_loop.c`
- Positive: Drive with pty and immediate quit key; CHECK loop exits and buffers left intact.
- Negative: Send field-edit keys; CHECK buffer changes/recompile flags.
- Edge: Feed garbage/resize; CHECK no crash.

### `confirm_interactive_loop` — `src/terminal.c:2016` — before: stub
- Anchor: `spec_confirm_interactive_loop`
- Existing test(s): `tests/unit/src/terminal/confirm_interactive_loop.c`, `tests/unit/include/terminal/confirm_interactive_loop.c`
- Positive: Drive with pty and immediate quit key; CHECK loop exits cleanly.
- Negative: Feed vim/edit keys; CHECK buffer/flag changes.
- Edge: Feed EOF; CHECK graceful exit.

### `terminal_active` — `src/terminal.c:2367` — before: stub
- Anchor: `spec_terminal_active`
- Existing test(s): `tests/unit/src/terminal/terminal_active.c`, `tests/unit/include/terminal/terminal_active.c`
- Positive: Call with G.terminal_active=0/1; CHECK values.
- Negative: After setup_terminal; CHECK true only with tty.
- Edge: After restore; CHECK false.

### `terminal_cols` — `src/terminal.c:2391` — before: stub
- Anchor: `spec_terminal_cols`
- Existing test(s): `tests/unit/src/terminal/terminal_cols.c`, `tests/unit/include/terminal/terminal_cols.c`
- Positive: Set G.term_cols and call; CHECK value.
- Negative: Call after refresh; CHECK updated value.
- Edge: Zero value; CHECK minimum clamp.

### `terminal_rows` — `src/terminal.c:2416` — before: stub
- Anchor: `spec_terminal_rows`
- Existing test(s): `tests/unit/src/terminal/terminal_rows.c`, `tests/unit/include/terminal/terminal_rows.c`
- Positive: Set G.term_rows and call; CHECK value.
- Negative: Call after refresh; CHECK updated value.
- Edge: Zero value; CHECK minimum clamp.

### `ui_drain_root` — `src/terminal.c:2441` — before: stub
- Anchor: `spec_ui_drain_root`
- Existing test(s): `tests/unit/src/terminal/ui_drain_root.c`
- Positive: Seed root done queue with results; call ui_drain_root(); CHECK all results processed and queue empty.
- Negative: No results; CHECK no-op.
- Edge: Error/cancel results; CHECK counters updated.

### `terminal_ui_thread` — `src/terminal.c:2477` — before: stub
- Anchor: `spec_terminal_ui_thread`
- Existing test(s): `tests/unit/src/terminal/terminal_ui_thread.c`, `tests/unit/include/terminal/terminal_ui_thread.c`
- Positive: Run terminal_ui_thread(&root) with one result and STOP; CHECK result consumed and thread exits.
- Negative: No results but STOP; CHECK prompt exit.
- Edge: NULL arg; CHECK graceful return.

### `traverse_emit` — `src/traverse.c:14` — before: stub
- Anchor: `spec_traverse_emit`
- Existing test(s): `tests/unit/src/traverse/traverse_emit.c`
- Positive: Seed root and call traverse_emit with regular file; CHECK job queued with copied path/stat.
- Negative: Call with mem_file; CHECK MEM kind and payload ownership.
- Edge: NULL/invalid path; CHECK no crash/error count.

### `JSTR_IO_FTW_FUNC` — `src/traverse.c:98` — before: no-file
- Anchor: `spec_JSTR_IO_FTW_FUNC`
- Existing test(s): none
- Positive: Call traverse_enqueue via ftw callback on temp tree; CHECK jobs queued for files only.
- Negative: Callback with directory/FTW_NS; CHECK no job.
- Edge: Callback with over-cap tree; CHECK bounded behavior/no crash.

### `traverse_thread` — `src/traverse.c:115` — before: stub
- Anchor: `spec_traverse_thread`
- Existing test(s): `tests/unit/src/traverse/traverse_thread.c`, `tests/unit/include/traverse/traverse_thread.c`
- Positive: Run traverse_thread(&root) over temp tree; CHECK all files enqueued and EOS sent.
- Negative: Empty tree; CHECK EOS only.
- Edge: NULL arg; CHECK graceful return.

### `ui_replaced_buf` — `src/ui.c:59` — before: stub
- Anchor: `spec_ui_replaced_buf`
- Existing test(s): `tests/unit/src/ui/ui_replaced_buf.c`, `tests/unit/include/ui/ui_replaced_buf.c`
- Positive: Call ui_replaced_buf("abc",3) with stdout captured; CHECK replaced text printed.
- Negative: Empty data; CHECK no output/no crash.
- Edge: Binary/NUL data; CHECK bounded output.

### `ui_report_changed` — `src/ui.c:87` — before: stub
- Anchor: `spec_ui_report_changed`
- Existing test(s): `tests/unit/src/ui/ui_report_changed.c`, `tests/unit/include/ui/ui_report_changed.c`
- Positive: Call with fname; CHECK output includes fname/status.
- Negative: Empty fname; CHECK no OOB.
- Edge: Long fname; CHECK truncation behavior.

### `ui_append` — `src/ui.c:125` — before: stub
- Anchor: `spec_ui_append`
- Existing test(s): `tests/unit/src/ui/ui_append.c`
- Positive: Append to empty jstr; CHECK bytes/len.
- Negative: Append to existing jstr; CHECK concatenation.
- Edge: Append size 0/NULL; CHECK unchanged.

### `ui_append_char` — `src/ui.c:154` — before: stub
- Anchor: `spec_ui_append_char`
- Existing test(s): `tests/unit/src/ui/ui_append_char.c`
- Positive: Append 'a' to empty jstr; CHECK len/content.
- Negative: Append to existing; CHECK at end.
- Edge: Append NUL; CHECK byte stored.

### `ui_append_line_number` — `src/ui.c:182` — before: stub
- Anchor: `spec_ui_append_line_number`
- Existing test(s): `tests/unit/src/ui/ui_append_line_number.c`
- Positive: Append 0/42/huge; CHECK decimal text.
- Negative: Append after existing data; CHECK concatenation.
- Edge: Leading-zero expectations checked.

### `render_append` — `src/ui.c:214` — before: no-file
- Anchor: `spec_render_append`
- Existing test(s): none
- Positive: Redirect render buffer; call render_append("ab",2); CHECK buffered bytes.
- Negative: Call twice; CHECK order.
- Edge: size 0/NULL safe.

### `render_append_char` — `src/ui.c:239` — before: no-file
- Anchor: `spec_render_append_char`
- Existing test(s): none
- Positive: Append 'x'; CHECK buffer.
- Negative: Append NUL; CHECK byte.
- Edge: Multiple appends; CHECK order.

### `render_append_size` — `src/ui.c:263` — before: no-file
- Anchor: `spec_render_append_size`
- Existing test(s): none
- Positive: Append 12345; CHECK decimal text.
- Negative: Append 0; CHECK "0".
- Edge: Append SIZE_MAX; CHECK no overflow.

### `preview_scan_log` — `src/ui.c:287` — before: no-file
- Anchor: `spec_preview_scan_log`
- Existing test(s): none
- Positive: Seed G.preview buffers and call preview_scan_log(); CHECK parsed log lines copied.
- Negative: Empty log; CHECK no entries.
- Edge: Malformed log; CHECK bounded parsing.

### `preview_cache_reset` — `src/ui.c:314` — before: no-file
- Anchor: `spec_preview_cache_reset`
- Existing test(s): none
- Positive: Seed cache entries and call reset; CHECK count 0 and buffers reusable.
- Negative: Call twice idempotent.
- Edge: Call with NULL state no crash.

### `preview_cache_push_line` — `src/ui.c:337` — before: no-file
- Anchor: `spec_preview_cache_push_line`
- Existing test(s): none
- Positive: Push lines up to cache cap; CHECK content/order/count.
- Negative: Push over cap; CHECK eviction/ignore per spec.
- Edge: Push empty line; CHECK stored.

### `ui_preview_capture_begin` — `src/ui.c:382` — before: stub
- Anchor: `spec_ui_preview_capture_begin`
- Existing test(s): `tests/unit/src/ui/ui_preview_capture_begin.c`
- Positive: Call begin; CHECK capture state set and prior cache cleared.
- Negative: Call twice; CHECK idempotent.
- Edge: Call after end; CHECK restart works.

### `ui_preview_capture_end` — `src/ui.c:411` — before: stub
- Anchor: `spec_ui_preview_capture_end`
- Existing test(s): `tests/unit/src/ui/ui_preview_capture_end.c`
- Positive: Begin, push lines, end with counts; CHECK cache finalized and covers query true.
- Negative: End with zero counts; CHECK empty cache.
- Edge: End without begin; CHECK no crash.

### `ui_preview_cache_covers` — `src/ui.c:440` — before: stub
- Anchor: `spec_ui_preview_cache_covers`
- Existing test(s): `tests/unit/src/ui/ui_preview_cache_covers.c`
- Positive: Seed cache covering [0,10); CHECK covers(0,10)==1.
- Negative: CHECK covers(11,10)==0.
- Edge: Zero max/empty cache returns 0/no crash.

### `ui_preview_cache_clear` — `src/ui.c:469` — before: stub
- Anchor: `spec_ui_preview_cache_clear`
- Existing test(s): `tests/unit/src/ui/ui_preview_cache_clear.c`
- Positive: Seed cache then clear; CHECK count 0/covers false.
- Negative: Clear twice idempotent.
- Edge: Clear after capture end; CHECK state consistent.

### `render_flush` — `src/ui.c:489` — before: no-file
- Anchor: `spec_render_flush`
- Existing test(s): none
- Positive: Redirect stdout; seed render buffer; call render_flush(); CHECK exact bytes and buffer reset.
- Negative: Empty buffer; CHECK no output.
- Edge: Call twice; CHECK no duplicate output.

### `render_diff_line_chars` — `src/ui.c:521` — before: no-file
- Anchor: `spec_render_diff_line_chars`
- Existing test(s): none
- Positive: Call with s="abcd", len=4, cols=3, col=0; CHECK truncated output and col=3.
- Negative: With ANSI/colors; CHECK escape preserved within cols.
- Edge: cols=0/empty s; CHECK no OOB.

### `ui_format_grep_line` — `src/ui.c:565` — before: meaningful
- Anchor: `spec_ui_format_grep_line`
- Existing test(s): `tests/unit/src/ui/ui_format_grep_line.c`, `tests/unit/include/ui/ui_format_grep_line.c`
- Positive: Format fixed line with highlight; CHECK exact fname:line prefix and red match spans.
- Negative: match_len=0; CHECK no color span.
- Edge: match_off out of range; CHECK clamped/no OOB.

### `ui_result` — `src/ui.c:621` — before: stub
- Anchor: `spec_ui_result`
- Existing test(s): `tests/unit/src/ui/ui_result.c`, `tests/unit/include/ui/ui_result.c`
- Positive: Seed normal result and args; call ui_result(); CHECK output/counters and result state.
- Negative: Error result; CHECK error path.
- Edge: NULL args/res safe.

### `ui_result_free` — `src/ui.c:685` — before: stub
- Anchor: `spec_ui_result_free`
- Existing test(s): `tests/unit/src/ui/ui_result_free.c`, `tests/unit/include/ui/ui_result_free.c`
- Positive: Allocate/return result; call ui_result_free(); CHECK return queue gets object.
- Negative: Call twice with same pointer avoided in test harness.
- Edge: NULL safe.

### `ui_grep_line` — `src/ui.c:715` — before: stub
- Anchor: `spec_ui_grep_line`
- Existing test(s): `tests/unit/src/ui/ui_grep_line.c`, `tests/unit/include/ui/ui_grep_line.c`
- Positive: Call with fname/line/data; CHECK formatted output.
- Negative: Highlight at end; CHECK no OOB.
- Edge: Empty data safe.

### `ui_ok` — `src/ui.c:762` — before: stub
- Anchor: `spec_ui_ok`
- Existing test(s): `tests/unit/src/ui/ui_ok.c`, `tests/unit/include/ui/ui_ok.c`
- Positive: Call with stdout tty/non-tty states; CHECK expected boolean.
- Negative: After write error flag; CHECK false.
- Edge: Repeated calls stable.

### `matches_reserve` — `src/ui.c:786` — before: stub
- Anchor: `spec_matches_reserve`
- Existing test(s): `tests/unit/src/ui/matches_reserve.c`
- Positive: Reserve 2/100; CHECK capacity and preserved data.
- Negative: Reserve below current cap; CHECK no shrink.
- Edge: Huge reserve; CHECK error path.

### `match_pushback` — `src/ui.c:824` — before: stub
- Anchor: `spec_match_pushback`
- Existing test(s): `tests/unit/src/ui/match_pushback.c`
- Positive: Push two regmatch_t ranges; CHECK starts/ends and count.
- Negative: Push invalid/empty match; CHECK ignored or stored per spec.
- Edge: Fill to cap; CHECK growth.

### `get_free_ram_size` — `src/ui.c:863` — before: stub
- Anchor: `spec_get_free_ram_size`
- Existing test(s): `tests/unit/src/ui/get_free_ram_size.c`
- Positive: Read shim meminfo; CHECK parsed value.
- Negative: Missing field; CHECK 0.
- Edge: Empty file; CHECK 0.

### `get_file_cache_max` — `src/ui.c:919` — before: stub
- Anchor: `spec_get_file_cache_max`
- Existing test(s): `tests/unit/src/ui/get_file_cache_max.c`
- Positive: Seed free RAM and call; CHECK computed cap.
- Negative: Tiny RAM; CHECK minimum cap.
- Edge: Huge RAM; CHECK clamp.

### `ui_file_pushback` — `src/ui.c:950` — before: stub
- Anchor: `spec_ui_file_pushback`
- Existing test(s): `tests/unit/src/ui/ui_file_pushback.c`, `tests/unit/include/ui/ui_file_pushback.c`
- Positive: Push file with buf; CHECK files array fields and ownership.
- Negative: Push duplicate; CHECK behavior per implementation.
- Edge: NULL buf/st safe.

### `line_get_start` — `src/ui.c:1005` — before: meaningful
- Anchor: `spec_line_get_start`
- Existing test(s): `tests/unit/src/ui/line_get_start.c`
- Positive: Find line starts in "ab\ncd"; CHECK 0 and 3.
- Negative: idx at end; CHECK size.
- Edge: No newline; CHECK 0.

### `line_get_end` — `src/ui.c:1038` — before: meaningful
- Anchor: `spec_line_get_end`
- Existing test(s): `tests/unit/src/ui/line_get_end.c`
- Positive: Find ends in "ab\ncd"; CHECK 2 and 5.
- Negative: idx past end; CHECK size.
- Edge: Trailing newline; CHECK end at newline.

### `line_counter_init` — `src/ui.c:1076` — before: meaningful
- Anchor: `spec_line_counter_init`
- Existing test(s): `tests/unit/src/ui/line_counter_init.c`
- Positive: Init counter on multiline data; CHECK state reset and first lookup ready.
- Negative: Empty data; CHECK no crash.
- Edge: NULL data; CHECK safe.

### `line_counter_get` — `src/ui.c:1103` — before: meaningful
- Anchor: `spec_line_counter_get`
- Existing test(s): `tests/unit/src/ui/line_counter_get.c`
- Positive: Get sequential indices; CHECK incrementing line numbers.
- Negative: Random access; CHECK monotonic.
- Edge: Out-of-range index; CHECK bounded.

### `match_line_end` — `src/ui.c:1140` — before: stub
- Anchor: `spec_match_line_end`
- Existing test(s): `tests/unit/src/ui/match_line_end.c`
- Positive: Given range inside line; CHECK end of physical line.
- Negative: Range at EOF; CHECK size.
- Edge: Embedded NUL; CHECK bounded.

### `ui_size_t_width` — `src/ui.c:1170` — before: meaningful
- Anchor: `spec_ui_size_t_width`
- Existing test(s): `tests/unit/src/ui/ui_size_t_width.c`, `tests/unit/include/ui/ui_size_t_width.c`
- Positive: 0/9/10/99/100/huge; CHECK digit counts.
- Negative: Repeated calls stable.
- Edge: SIZE_MAX; CHECK no overflow.

### `ui_print_size_t` — `src/ui.c:1203` — before: stub
- Anchor: `spec_ui_print_size_t`
- Existing test(s): `tests/unit/src/ui/ui_print_size_t.c`, `tests/unit/include/ui/ui_print_size_t.c`
- Positive: Capture output for 123; CHECK "123".
- Negative: Zero; CHECK "0".
- Edge: Huge; CHECK full decimal.

### `print_line_prefix` — `src/ui.c:1240` — before: stub
- Anchor: `spec_print_line_prefix`
- Existing test(s): `tests/unit/src/ui/print_line_prefix.c`
- Positive: Seed colors and values; CHECK exact prefix with ANSI markers.
- Negative: is_selected toggles selection color.
- Edge: Empty fname/zero line safe.

### `ui_preview_cache_render` — `src/ui.c:1296` — before: stub
- Anchor: `spec_ui_preview_cache_render`
- Existing test(s): `tests/unit/src/ui/ui_preview_cache_render.c`
- Positive: Seed cache and call with scroll offsets; CHECK expected lines rendered.
- Negative: Offset beyond cache; CHECK no output/no crash.
- Edge: Zero max lines; CHECK bounded.

### `ui_print_diff_line_chars` — `src/ui.c:1344` — before: stub
- Anchor: `spec_ui_print_diff_line_chars`
- Existing test(s): `tests/unit/src/ui/ui_print_diff_line_chars.c`, `tests/unit/include/ui/ui_print_diff_line_chars.c`
- Positive: Call with known s/cols/col; CHECK exact printed prefix and col update.
- Negative: col near cols; CHECK no overrun.
- Edge: empty/NULL safe.

### `print_diff_lines` — `src/ui.c:1397` — before: stub
- Anchor: `spec_print_diff_lines`
- Existing test(s): `tests/unit/src/ui/print_diff_lines.c`
- Positive: Seed ranges and data; CALL with colors; CHECK per-line output and count semantics.
- Negative: No ranges; CHECK no output.
- Edge: Trailing_nl=0/1; CHECK last-line handling.

### `confirm_scan_regex_matches` — `src/ui.c:1608` — before: stub
- Anchor: `spec_confirm_scan_regex_matches`
- Existing test(s): `tests/unit/src/ui/confirm_scan_regex_matches.c`
- Positive: Seed regex and buf with matches; CHECK ranges populated up to budget.
- Negative: No matches; CHECK empty ranges.
- Edge: match_budget=0; CHECK no scanning loop.

### `confirm_scan_fixed_matches` — `src/ui.c:1693` — before: stub
- Anchor: `spec_confirm_scan_fixed_matches`
- Existing test(s): `tests/unit/src/ui/confirm_scan_fixed_matches.c`
- Positive: Seed twoway and buf; CHECK ranges/paths for fixed matches.
- Negative: Empty find; CHECK bounded behavior.
- Edge: match_budget exceeded; CHECK cap.

### `ranges_reserve` — `src/ui.c:1738` — before: stub
- Anchor: `spec_ranges_reserve`
- Existing test(s): `tests/unit/src/ui/ranges_reserve.c`
- Positive: Reserve below/above cap; CHECK growth and data preserved.
- Negative: Reserve 0; CHECK no shrink.
- Edge: Huge reserve; CHECK error path.

### `ui_scan_file` — `src/ui.c:1775` — before: stub
- Anchor: `spec_ui_scan_file`
- Existing test(s): `tests/unit/src/ui/ui_scan_file.c`, `tests/unit/include/ui/ui_scan_file.c`
- Positive: Call with matching file and args; CHECK JSTR_OK and output/ranges.
- Negative: No match; CHECK success and no ranges.
- Edge: Invalid regex/NULL args; CHECK error/no crash.

### `vim_is_insert_mode` — `src/vim.c:13` — before: meaningful
- Anchor: `spec_vim_is_insert_mode`
- Existing test(s): `tests/unit/src/vim/vim_is_insert_mode.c`, `tests/unit/include/vim/vim_is_insert_mode.c`
- Positive: Set insert mode 1/0; CHECK return matches.
- Negative: Call after vim_set_state transitions; CHECK mode reflects state.
- Edge: Repeated calls stable.

### `vim_state` — `src/vim.c:51` — before: no-file
- Anchor: `spec_vim_state`
- Existing test(s): none
- Positive: Set known state via vim_set_state; CHECK vim_state() returns it.
- Negative: Call after vim_cancel_pending; CHECK pending bits cleared.
- Edge: Initial state checked in fresh test binary.

### `vim_set_state` — `src/vim.c:74` — before: no-file
- Anchor: `spec_vim_set_state`
- Existing test(s): none
- Positive: Set NORMAL/INSERT/PENDING; CHECK internal mode/cursor state via vim_is_insert_mode and keys.
- Negative: Set same state twice; CHECK idempotent.
- Edge: Set invalid state; CHECK no crash/clamped.

### `vim_set_insert_mode` — `src/vim.c:83` — before: meaningful
- Anchor: `spec_vim_set_insert_mode`
- Existing test(s): `tests/unit/src/vim/vim_set_insert_mode.c`, `tests/unit/include/vim/vim_set_insert_mode.c`
- Positive: Set 1 then 0; CHECK vim_is_insert_mode follows.
- Negative: Set twice same; CHECK stable.
- Edge: Set after pending operator; CHECK state consistent.

### `vim_cancel_pending` — `src/vim.c:120` — before: no-file
- Anchor: `spec_vim_cancel_pending`
- Existing test(s): none
- Positive: Seed pending operator via key; call cancel; CHECK pending cleared and buffer unchanged.
- Negative: Call when no pending; CHECK no-op.
- Edge: Call after mode change; CHECK mode preserved.

### `get_word_forward` — `src/vim.c:130` — before: meaningful
- Anchor: `spec_get_word_forward`
- Existing test(s): `tests/unit/src/vim/get_word_forward.c`
- Positive: Input "ab cd"; CHECK next word boundary.
- Negative: At end; CHECK size.
- Edge: Empty/punctuation-only; CHECK size/no crash.

### `get_word_backward` — `src/vim.c:169` — before: meaningful
- Anchor: `spec_get_word_backward`
- Existing test(s): `tests/unit/src/vim/get_word_backward.c`
- Positive: Input "ab cd" pos=5; CHECK previous word boundary.
- Negative: At start; CHECK 0.
- Edge: Empty; CHECK 0.

### `delete_range` — `src/vim.c:209` — before: meaningful
- Anchor: `spec_delete_range`
- Existing test(s): `tests/unit/src/vim/delete_range.c`
- Positive: Delete middle range; CHECK buffer shrinks and text correct.
- Negative: Delete full range; CHECK empty.
- Edge: start>=end/end>size; CHECK no crash/no deletion or clamp.

### `vim_handle_key` — `src/vim.c:243` — before: stub
- Anchor: `spec_vim_handle_key`
- Existing test(s): `tests/unit/src/vim/vim_handle_key.c`, `tests/unit/include/vim/vim_handle_key.c`
- Positive: Simulate h/l in NORMAL and printable in INSERT; CHECK cursor/buffer/redraw flags.
- Negative: ESC and operator sequences; CHECK pending state.
- Edge: Empty buffer/single cursor and field_count=1; CHECK no OOB.

## Phase 2 implementation notes
- Generate one source-file unit per anchor and keep existing include-header units where present; include-header units exercise the public API through linked objects.
- Use `fork()` + `waitpid()` for functions whose contract includes `exit`/`die` or long interactive loops.
- Use temp files and `dup2()` capture for printing/rendering functions; always restore stdout.
- Use a one-worker initialized pipeline (`pipeline_set_workers(1); pipeline_start(); ... pipeline_shutdown()`) for queue wrappers that need real channels; for static helpers that can initialize channels directly, do so without starting threads.
- Reset globals (`G`, `P`, `C`, `B`, active field/cursor arrays) at test start and end so per-file binaries remain independent.

## Phase 3 verification plan
- Deterministic fuzz: replace `/dev/urandom` input with a seeded xorshift generator derived from an env `FAR_FUZZ_SEED` (default fixed), keep iteration count and flags, and record seed in output.
- TSan stress: add `tests/pipeline/tsan_stress.c` plus a script that builds with `TSAN=1`, starts/stops the pipeline repeatedly with multiple workers, and exercises work/done/UI/EOS queues concurrently. Run it via the sanitizer helper and report pass/fail.
- Required commands: `python3 docs/spec_check.py`, `make test`, `tests/unit/run.sh`, `make doc-check`, and the TSan stress script if feasible.
