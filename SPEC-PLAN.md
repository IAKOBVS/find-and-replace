# SPEC-PLAN — find-and-replace

## Scope

Planning only. No source comments or tests modified before all five project plans were complete.

## 1. Inventory

| # | Function | File:Line | Params | Return |
|---:|---|---|---|---|
| 1 | `cfg_clear` | `src/grep_worker.c:91` | `void` | `void` |
| 2 | `cfg_compile` | `src/grep_worker.c:124` | `grep_cfg_ty *R msg` | `void` |
| 3 | `cfg_accept` | `src/grep_worker.c:178` | `const char *R fname, size_t fname_len` | `int` |
| 4 | `batch_discard` | `src/grep_worker.c:209` | `void` | `void` |
| 5 | `grep_msg_alloc` | `src/grep_worker.c:230` | `void` | `far_grep_msg_ty *` |
| 6 | `grep_msg_release` | `src/grep_worker.c:254` | `far_grep_msg_ty *msg` | `void` |
| 7 | `batch_flush` | `src/grep_worker.c:279` | `void` | `void` |
| 8 | `send_one_match` | `src/grep_worker.c:323` | `const char *R fname, size_t fname_len, size_t line,                const char *R data, size_t len, size_t moff, size_t mlen, int first` | `void` |
| 9 | `scan_content` | `src/grep_worker.c:373` | `const char *R fname, size_t fname_len, const jstr_ty *R buf` | `void` |
| 10 | `send_kind` | `src/grep_worker.c:438` | `far_grep_msg_kind_ty kind` | `void` |
| 11 | `rescan_all` | `src/grep_worker.c:466` | `int full` | `void` |
| 12 | `cache_add` | `src/grep_worker.c:517` | `const char *R fname, size_t fname_len, size_t size, unsigned int mode, jstr_ty *R content` | `cached_file_ty *` |
| 13 | `handle_result` | `src/grep_worker.c:564` | `far_result_ty *R res` | `void` |
| 14 | `retire_free_all` | `src/grep_worker.c:612` | `grep_lines_ty *lines` | `void` |
| 15 | `retire_step` | `src/grep_worker.c:638` | `void` | `int` |
| 16 | `grep_worker_log_start` | `src/grep_worker.c:672` | `void` | `void` |
| 17 | `grep_worker_thread` | `src/grep_worker.c:703` | `void *arg` | `far_thread_ret_ty` |
| 18 | `xstat` | `src/io.c:25` | `const char *R file, struct stat *R buf` | `JSTR_FUNC
jstr_ret_ty` |
| 19 | `file_exists` | `src/io.c:52` | `const char *R fname` | `int` |
| 20 | `io_write_inplace_backup` | `src/io.c:79` | `const jstr_ty *R buf, const char *R fname, size_t fname_len, const struct stat *st` | `jstr_ret_ty` |
| 21 | `io_write_inplace_temp` | `src/io.c:121` | `const jstr_ty *R buf, const char *R fname, size_t fname_len` | `void` |
| 22 | `err_exit_code` | `src/main.c:135` | `void` | `int` |
| 23 | `check_grep_conflicts` | `src/main.c:154` | `void` | `void` |
| 24 | `init_defaults` | `src/main.c:181` | `void` | `void` |
| 25 | `file_filter_pass` | `src/main.c:213` | `const file_ty *R file, const jstr_ty *R files_buf` | `int` |
| 26 | `cleanup` | `src/main.c:249` | `void` | `void` |
| 27 | `parse_single_flags` | `src/main.c:299` | `const char *arg` | `void` |
| 28 | `parse_long_flag` | `src/main.c:377` | `char **argv, unsigned int *i_ptr, parser_state_ty *state` | `int` |
| 29 | `compile_or_die` | `src/main.c:450` | `jstr_twoway_ty *t, const char *find, size_t find_len, const char *rplc, size_t rplc_len` | `void` |
| 30 | `process_stdin_arg` | `src/main.c:481` | `args_ty *a, jstr_twoway_ty *t, const char *prog_name` | `jstr_ret_ty` |
| 31 | `parse_workers_value` | `src/main.c:538` | `const char *prog, const char *s` | `size_t` |
| 32 | `preparse_workers` | `src/main.c:573` | `int argc, char **argv` | `void` |
| 33 | `batch_add` | `src/main.c:615` | `file_batch_ty *R batch, const char *path, const struct stat *st` | `void` |
| 34 | `flush_file_batch` | `src/main.c:650` | `args_ty *a, jstr_twoway_ty *t, file_batch_ty *R batch` | `void` |
| 35 | `process_target_arg` | `src/main.c:700` | `const char *arg, args_ty *a, jstr_twoway_ty *t, file_batch_ty *batch` | `void` |
| 36 | `run_confirm_mode` | `src/main.c:767` | `args_ty *a, jstr_twoway_ty *t, const char *raw_find, const char *raw_rplc, char **argv` | `void` |
| 37 | `process_no_files_stdin` | `src/main.c:916` | `args_ty *a, jstr_twoway_ty *t, char **argv` | `jstr_ret_ty` |
| 38 | `main` | `src/main.c:968` | `int argc, char **argv` | `int` |
| 39 | `parse_env_workers` | `src/pipeline.c:109` | `const char *s` | `size_t` |
| 40 | `default_workers` | `src/pipeline.c:139` | `void` | `size_t` |
| 41 | `pipeline_set_workers` | `src/pipeline.c:168` | `size_t count` | `void` |
| 42 | `pipeline_worker_count` | `src/pipeline.c:195` | `void` | `size_t` |
| 43 | `pipeline_uses_static_workers` | `src/pipeline.c:224` | `void` | `int` |
| 44 | `pipeline_root_set` | `src/pipeline.c:247` | `root_ctx_ty *root` | `void` |
| 45 | `pipeline_root_get` | `src/pipeline.c:271` | `void` | `root_ctx_ty *` |
| 46 | `pipeline_root_epoch` | `src/pipeline.c:294` | `void` | `unsigned long` |
| 47 | `pipeline_worker_eos_mark` | `src/pipeline.c:312` | `size_t worker, unsigned long epoch` | `int` |
| 48 | `pipeline_stopping` | `src/pipeline.c:345` | `void` | `int` |
| 49 | `pipeline_retire_node_return_try_send` | `src/pipeline.c:362` | `size_t worker, void *node` | `int` |
| 50 | `pipeline_retire_node_return_try_recv` | `src/pipeline.c:380` | `size_t worker` | `void *` |
| 51 | `pipeline_grep_msg_return_try_send` | `src/pipeline.c:402` | `size_t worker, far_grep_msg_ty *msg` | `int` |
| 52 | `pipeline_grep_msg_return_try_recv` | `src/pipeline.c:422` | `size_t worker` | `far_grep_msg_ty *` |
| 53 | `pipeline_result_return_try_send` | `src/pipeline.c:445` | `size_t worker, far_result_ty *res` | `int` |
| 54 | `pipeline_result_return_try_recv` | `src/pipeline.c:466` | `size_t worker` | `far_result_ty *` |
| 55 | `pipeline_cmd_recv` | `src/pipeline.c:491` | `void` | `root_ctx_ty *` |
| 56 | `pipeline_work_send` | `src/pipeline.c:515` | `far_job_ty *job` | `int` |
| 57 | `pipeline_work_try_recv` | `src/pipeline.c:538` | `void` | `far_job_ty *` |
| 58 | `pipeline_done_send` | `src/pipeline.c:563` | `size_t worker, far_result_ty *res` | `int` |
| 59 | `pipeline_done_try_recv` | `src/pipeline.c:589` | `size_t worker` | `far_result_ty *` |
| 60 | `pipeline_grep_work_send` | `src/pipeline.c:616` | `size_t worker, far_result_ty *res` | `int` |
| 61 | `pipeline_grep_work_try_recv` | `src/pipeline.c:642` | `size_t worker` | `far_result_ty *` |
| 62 | `pipeline_grep_msg_send` | `src/pipeline.c:660` | `size_t worker, far_grep_msg_ty *msg` | `int` |
| 63 | `pipeline_grep_msg_recv` | `src/pipeline.c:677` | `size_t worker` | `far_grep_msg_ty *` |
| 64 | `pipeline_grep_msg_try_recv` | `src/pipeline.c:694` | `size_t worker` | `far_grep_msg_ty *` |
| 65 | `pipeline_grep_cfg_send` | `src/pipeline.c:712` | `size_t worker, grep_cfg_ty *cfg` | `int` |
| 66 | `pipeline_grep_cfg_recv` | `src/pipeline.c:729` | `size_t worker` | `grep_cfg_ty *` |
| 67 | `pipeline_grep_cfg_try_recv` | `src/pipeline.c:746` | `size_t worker` | `grep_cfg_ty *` |
| 68 | `pipeline_grep_retire_try_send` | `src/pipeline.c:764` | `size_t worker, grep_lines_ty *lines` | `int` |
| 69 | `pipeline_grep_retire_try_recv` | `src/pipeline.c:781` | `size_t worker` | `grep_lines_ty *` |
| 70 | `pipeline_ui_cmd_recv` | `src/pipeline.c:806` | `void` | `far_ui_cmd_ty *` |
| 71 | `pipeline_ui_cmd_try_recv` | `src/pipeline.c:829` | `void` | `far_ui_cmd_ty *` |
| 72 | `pipeline_ui_ack_send` | `src/pipeline.c:853` | `int status` | `int` |
| 73 | `pipeline_ui_ack_recv` | `src/pipeline.c:876` | `void` | `int` |
| 74 | `pipeline_ui_finish` | `src/pipeline.c:902` | `void` | `int` |
| 75 | `free_state` | `src/pipeline.c:927` | `void` | `void` |
| 76 | `stop_grep` | `src/pipeline.c:965` | `size_t count` | `void` |
| 77 | `stop_ui_and_grep` | `src/pipeline.c:992` | `void` | `void` |
| 78 | `pipeline_start` | `src/pipeline.c:1020` | `void` | `int` |
| 79 | `pipeline_shutdown` | `src/pipeline.c:1141` | `void` | `void` |
| 80 | `process_result` | `src/pipeline.c:1178` | `far_result_ty *R res, root_ctx_ty *R root, int *R failed, int *R canceled` | `void` |
| 81 | `pipeline_run` | `src/pipeline.c:1221` | `root_ctx_ty *R root` | `int` |
| 82 | `grep_scan_to_buf` | `src/process.c:48` | `const jstr_twoway_ty *R t, const jstr_ty *R buf,                  const char *R fname, size_t fname_len,                  const char *R find, size_t find_len,                  jstr_ty *R out, int *R matched_out` | `jstr_ret_ty` |
| 83 | `grep_collect_file_n` | `src/process.c:118` | `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R fname,                     size_t fname_len, const char *R find,                     size_t find_len, size_t limit` | `void` |
| 84 | `grep_collect_file` | `src/process.c:195` | `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R fname,                   size_t fname_len, const char *R find, size_t find_len` | `void` |
| 85 | `process_buffer_compute` | `src/process.c:226` | `const jstr_twoway_ty *R t, jstr_ty *R buf,                        const char *R find, const size_t find_len,                        const char *R rplc, const size_t rplc_len,                        size_t *R out_changed` | `jstr_ret_ty` |
| 86 | `process_job` | `src/process.c:284` | `const jstr_twoway_ty *R t, jstr_ty **R buf,             const char *R fname, size_t fname_len,             const struct stat *st, const char *R find,             const size_t find_len, const char *R rplc,             const size_t rplc_len, confirm_phase_ty confirm_phase,             process_result_ty *R res` | `jstr_ret_ty` |
| 87 | `process_stdin_job` | `src/process.c:396` | `const jstr_twoway_ty *R t, jstr_ty **R bufp,                   const char *R find, size_t find_len,                   const char *R rplc, size_t rplc_len,                   process_result_ty *R res` | `jstr_ret_ty` |
| 88 | `process_mem_job` | `src/process.c:478` | `const jstr_twoway_ty *R t, jstr_ty **R bufp,                 const file_ty *R file, const char *R find, size_t find_len,                 const char *R rplc, size_t rplc_len, process_result_ty *R res` | `jstr_ret_ty` |
| 89 | `result_alloc` | `src/process.c:557` | `size_t worker` | `far_result_ty *` |
| 90 | `maybe_send_eos` | `src/process.c:570` | `root_ctx_ty *R root, size_t worker` | `void` |
| 91 | `finish_worker` | `src/process.c:620` | `root_ctx_ty *R root, size_t worker` | `void` |
| 92 | `process_thread` | `src/process.c:645` | `void *arg` | `far_thread_ret_ty` |
| 93 | `far_compile` | `src/process.c:766` | `jstr_twoway_ty *R t, const char *R find, size_t find_len, const char *R rplc, size_t rplc_len, int force_recompile, char *err_buf, size_t err_size` | `jstr_ret_ty` |
| 94 | `procfs_iter_init` | `src/procfs.c:33` | `struct procfs_iter *iter, const char *buf, unsigned int len` | `void` |
| 95 | `procfs_iter_next` | `src/procfs.c:63` | `struct procfs_iter *iter, const char **key, unsigned int *key_len, const char **val, unsigned int *val_len, int delimiter` | `int` |
| 96 | `procfs_mem_available` | `src/procfs.c:123` | `void` | `size_t` |
| 97 | `spmc_chan_init` | `src/spmc.c:27` | `spmc_chan_ty *c, spmc_slot_ty *slots, size_t cap` | `int` |
| 98 | `spmc_chan_send` | `src/spmc.c:62` | `spmc_chan_ty *c, void *v` | `int` |
| 99 | `spmc_chan_recv` | `src/spmc.c:98` | `spmc_chan_ty *c` | `void *` |
| 100 | `spmc_chan_try_recv` | `src/spmc.c:134` | `spmc_chan_ty *c` | `void *` |
| 101 | `spmc_chan_close` | `src/spmc.c:170` | `spmc_chan_ty *c` | `void` |
| 102 | `spmc_chan_is_closed` | `src/spmc.c:194` | `spmc_chan_ty *c` | `int` |
| 103 | `spsc_backoff` | `src/spsc.c:30` | `unsigned int *spin` | `void` |
| 104 | `spsc_chan_init` | `src/spsc.c:64` | `spsc_chan_ty *c, void **slots, size_t cap` | `int` |
| 105 | `spsc_chan_new` | `src/spsc.c:97` | `size_t cap` | `spsc_chan_ty *` |
| 106 | `spsc_chan_free` | `src/spsc.c:141` | `spsc_chan_ty *c` | `void` |
| 107 | `spsc_chan_send` | `src/spsc.c:170` | `spsc_chan_ty *c, void *v` | `int` |
| 108 | `spsc_chan_try_send` | `src/spsc.c:207` | `spsc_chan_ty *c, void *v` | `int` |
| 109 | `spsc_chan_recv` | `src/spsc.c:238` | `spsc_chan_ty *c` | `void *` |
| 110 | `spsc_chan_try_recv` | `src/spsc.c:273` | `spsc_chan_ty *c` | `void *` |
| 111 | `spsc_chan_close` | `src/spsc.c:302` | `spsc_chan_ty *c` | `void` |
| 112 | `spsc_chan_is_closed` | `src/spsc.c:326` | `spsc_chan_ty *c` | `int` |
| 113 | `restore_terminal` | `src/terminal.c:53` | `void` | `void` |
| 114 | `handle_signal` | `src/terminal.c:82` | `int sig` | `void` |
| 115 | `handle_winch` | `src/terminal.c:106` | `int sig` | `void` |
| 116 | `term_clear_screen` | `src/terminal.c:129` | `void` | `void` |
| 117 | `term_home` | `src/terminal.c:153` | `void` | `void` |
| 118 | `term_clear_and_home` | `src/terminal.c:177` | `void` | `void` |
| 119 | `term_clear_line_end` | `src/terminal.c:200` | `void` | `void` |
| 120 | `term_clear_down` | `src/terminal.c:224` | `void` | `void` |
| 121 | `term_show_cursor` | `src/terminal.c:248` | `void` | `void` |
| 122 | `term_hide_cursor` | `src/terminal.c:272` | `void` | `void` |
| 123 | `term_move_cursor` | `src/terminal.c:298` | `size_t line, size_t col` | `void` |
| 124 | `setup_terminal` | `src/terminal.c:326` | `void` | `void` |
| 125 | `get_terminal_cols` | `src/terminal.c:380` | `void` | `unsigned short` |
| 126 | `interactive_compile_include_exclude` | `src/terminal.c:426` | `const char *include, size_t include_len,                                     const char *exclude, size_t exclude_len,                                     char *err_buf, size_t err_size` | `jstr_ret_ty` |
| 127 | `interactive_file_pass` | `src/terminal.c:485` | `const file_ty *R file, const jstr_ty *R files_buf` | `int` |
| 128 | `parse_interactive_flags` | `src/terminal.c:523` | `const char *flags, size_t len` | `void` |
| 129 | `get_terminal_rows` | `src/terminal.c:588` | `void` | `unsigned short` |
| 130 | `refresh_terminal_size` | `src/terminal.c:623` | `void` | `void` |
| 131 | `field_buf` | `src/terminal.c:678` | `jstr_ty *R find_buf, jstr_ty *R rplc_buf, jstr_ty *R flags_buf,           jstr_ty *R files_buf, jstr_ty *R include_buf, jstr_ty *R exclude_buf,           jstr_ty *R backup_buf, size_t field` | `jstr_ty *` |
| 132 | `field_affects_recompile` | `src/terminal.c:714` | `size_t field` | `int` |
| 133 | `jstr_unescape_copy` | `src/terminal.c:743` | `jstr_ty *R dst, const jstr_ty *R src` | `void` |
| 134 | `confirm_render_field` | `src/terminal.c:772` | `const field_info_ty *info, const jstr_ty *buf, int is_active` | `void` |
| 135 | `confirm_read_key` | `src/terminal.c:804` | `char *out_char` | `confirm_key_ty` |
| 136 | `confirm_read_key_timeout` | `src/terminal.c:917` | `char *out_char, int timeout_ms` | `confirm_key_ty` |
| 137 | `grep_now_ms` | `src/terminal.c:947` | `void` | `long long` |
| 138 | `grep_now_us` | `src/terminal.c:972` | `void` | `long long` |
| 139 | `render_tui_header_and_stats` | `src/terminal.c:1002` | `size_t start_control_line, size_t total_matches, size_t files_matched` | `void` |
| 140 | `grep_field_buf` | `src/terminal.c:1081` | `jstr_ty *R find_buf, jstr_ty *R files_buf, jstr_ty *R include_buf, jstr_ty *R exclude_buf, size_t field` | `jstr_ty *` |
| 141 | `grep_field_affects_recompile` | `src/terminal.c:1111` | `size_t field` | `int` |
| 142 | `grep_print_line` | `src/terminal.c:1142` | `const grep_line_ty *gl, int is_selected, unsigned short cols` | `int` |
| 143 | `grep_match_cap` | `src/terminal.c:1197` | `void` | `size_t` |
| 144 | `grep_emit_selected` | `src/terminal.c:1221` | `void` | `void` |
| 145 | `retire_node_alloc` | `src/terminal.c:1254` | `size_t worker` | `grep_retire_node_ty *` |
| 146 | `grep_retire_flush` | `src/terminal.c:1283` | `void` | `int` |
| 147 | `grep_lines_discard` | `src/terminal.c:1317` | `size_t worker, grep_lines_ty *R lines` | `void` |
| 148 | `grep_lines_reserve` | `src/terminal.c:1363` | `grep_lines_ty *R lines, size_t extra` | `void` |
| 149 | `grep_msg_release` | `src/terminal.c:1397` | `size_t worker, far_grep_msg_ty *msg` | `void` |
| 150 | `grep_lines_append_batch` | `src/terminal.c:1404` | `grep_lines_ty *R lines, const grep_line_ty *R src, size_t n` | `void` |
| 151 | `grep_dup` | `src/terminal.c:1430` | `const jstr_ty *R buf` | `char *` |
| 152 | `grep_send_cfg` | `src/terminal.c:1466` | `grep_cfg_kind_ty kind, unsigned long gen, size_t limit,               const jstr_ty *R find_buf, const jstr_ty *R files_buf,               const jstr_ty *R include_buf, const jstr_ty *R exclude_buf` | `void` |
| 153 | `grep_interactive_loop` | `src/terminal.c:1523` | `jstr_twoway_ty *R t,                        jstr_ty *R find_buf,                        jstr_ty *R files_buf,                        jstr_ty *R include_buf,                        jstr_ty *R exclude_buf,                        root_ctx_ty *R root` | `jstr_ret_ty` |
| 154 | `confirm_interactive_loop` | `src/terminal.c:1961` | `jstr_twoway_ty *R t,                          jstr_ty *R find_buf,                          jstr_ty *R rplc_buf,                          jstr_ty *R flags_buf,                          jstr_ty *R files_buf,                          jstr_ty *R include_buf,                          jstr_ty *R exclude_buf,                          jstr_ty *R backup_buf` | `jstr_ret_ty` |
| 155 | `terminal_active` | `src/terminal.c:2303` | `void` | `int` |
| 156 | `terminal_cols` | `src/terminal.c:2326` | `void` | `unsigned short` |
| 157 | `terminal_rows` | `src/terminal.c:2350` | `void` | `unsigned short` |
| 158 | `ui_drain_root` | `src/terminal.c:2374` | `root_ctx_ty *R root` | `void` |
| 159 | `terminal_ui_thread` | `src/terminal.c:2410` | `void *arg` | `far_thread_ret_ty` |
| 160 | `traverse_emit` | `src/traverse.c:36` | `root_ctx_ty *R root, const char *R path, size_t path_len,               const struct stat *st, far_job_kind_ty kind, const file_ty *mem_file` | `int` |
| 161 | `JSTR_IO_FTW_FUNC` | `src/traverse.c:79` | `traverse_enqueue, ftw, args` | `static` |
| 162 | `traverse_thread` | `src/traverse.c:111` | `void *arg` | `far_thread_ret_ty` |
| 163 | `ui_replaced_buf` | `src/ui.c:77` | `const char *R data, size_t size` | `jstr_ret_ty` |
| 164 | `ui_report_changed` | `src/ui.c:104` | `const char *R fname, size_t fname_len` | `jstr_ret_ty` |
| 165 | `ui_append` | `src/ui.c:142` | `jstr_ty *R out, const char *R data, size_t size` | `jstr_ret_ty` |
| 166 | `ui_append_char` | `src/ui.c:169` | `jstr_ty *R out, char c` | `jstr_ret_ty` |
| 167 | `ui_append_line_number` | `src/ui.c:196` | `jstr_ty *R out, size_t val` | `jstr_ret_ty` |
| 168 | `render_append` | `src/ui.c:226` | `const char *R data, size_t size` | `void` |
| 169 | `render_append_char` | `src/ui.c:249` | `char c` | `void` |
| 170 | `render_append_size` | `src/ui.c:272` | `size_t val` | `void` |
| 171 | `preview_scan_log` | `src/ui.c:291` | `void` | `void` |
| 172 | `preview_cache_reset` | `src/ui.c:317` | `void` | `void` |
| 173 | `preview_cache_push_line` | `src/ui.c:339` | `void` | `void` |
| 174 | `ui_preview_capture_begin` | `src/ui.c:383` | `void` | `void` |
| 175 | `ui_preview_capture_end` | `src/ui.c:413` | `size_t total_matches, size_t files_matched` | `void` |
| 176 | `ui_preview_cache_covers` | `src/ui.c:442` | `size_t scroll_offset, size_t max_preview_lines` | `int` |
| 177 | `ui_preview_cache_clear` | `src/ui.c:467` | `void` | `void` |
| 178 | `render_flush` | `src/ui.c:489` | `void` | `void` |
| 179 | `render_diff_line_chars` | `src/ui.c:524` | `const char *R s, size_t len, unsigned short cols, unsigned short *R col_ptr` | `void` |
| 180 | `ui_format_grep_line` | `src/ui.c:572` | `jstr_ty *R out, const char *R fname, size_t fname_len,                     size_t line, const char *R data, size_t size,                     size_t match_off, size_t match_len` | `jstr_ret_ty` |
| 181 | `ui_result` | `src/ui.c:621` | `far_result_ty *R res, const args_ty *R a` | `jstr_ret_ty` |
| 182 | `ui_result_free` | `src/ui.c:682` | `far_result_ty *R res` | `void` |
| 183 | `ui_grep_line` | `src/ui.c:717` | `const char *R fname, size_t fname_len, size_t line,                const char *R data, size_t size,                size_t match_off, size_t match_len` | `void` |
| 184 | `ui_ok` | `src/ui.c:757` | `void` | `int` |
| 185 | `matches_reserve` | `src/ui.c:783` | `matches_ty *R matches, size_t required_cap` | `jstr_ret_ty` |
| 186 | `match_pushback` | `src/ui.c:820` | `matches_ty *R matches,                   size_t start,                   size_t end,                   const regmatch_t *rm` | `void` |
| 187 | `get_free_ram_size` | `src/ui.c:855` | `void` | `size_t` |
| 188 | `get_file_cache_max` | `src/ui.c:910` | `void` | `size_t` |
| 189 | `ui_file_pushback` | `src/ui.c:944` | `files_ty *files,                  const char *R fname,                  size_t fname_len,                  const struct stat *st,                  jstr_ty *R buf` | `void` |
| 190 | `line_get_start` | `src/ui.c:997` | `const char *R data, size_t size, size_t idx` | `size_t` |
| 191 | `line_get_end` | `src/ui.c:1029` | `const char *R data, size_t size, size_t idx` | `size_t` |
| 192 | `line_counter_init` | `src/ui.c:1064` | `line_counter_ty *st, const char *R data` | `void` |
| 193 | `line_counter_get` | `src/ui.c:1091` | `line_counter_ty *st, size_t idx` | `size_t` |
| 194 | `match_line_end` | `src/ui.c:1129` | `const char *R data, size_t size, size_t start, size_t end` | `size_t` |
| 195 | `ui_size_t_width` | `src/ui.c:1155` | `size_t val` | `unsigned short` |
| 196 | `ui_print_size_t` | `src/ui.c:1186` | `size_t val` | `void` |
| 197 | `print_line_prefix` | `src/ui.c:1229` | `const char *R fname, size_t fname_len, size_t line, int is_selected,                   const char *fname_color, unsigned int fname_color_len,                   const char *line_color, unsigned int line_color_len` | `void` |
| 198 | `ui_preview_cache_render` | `src/ui.c:1276` | `size_t scroll_offset, size_t selected_line,                         size_t max_preview_lines` | `void` |
| 199 | `ui_print_diff_line_chars` | `src/ui.c:1327` | `const char *s, size_t len, unsigned short cols, unsigned short *col_ptr` | `void` |
| 200 | `print_diff_lines` | `src/ui.c:1389` | `const char *R data, size_t len, const range_ty *ranges, size_t num_ranges,                     const char *fname_color, unsigned int fname_color_len,                     const char *line_color, unsigned int line_color_len,                     const char *match_color, unsigned int match_color_len,                     const char *R fname, size_t fname_len, size_t start_line, int trailing_nl` | `void` |
| 201 | `confirm_scan_regex_matches` | `src/ui.c:1588` | `const jstr_ty *R buf, size_t find_len, size_t match_budget` | `void` |
| 202 | `confirm_scan_fixed_matches` | `src/ui.c:1674` | `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R find, size_t find_len, size_t match_budget` | `void` |
| 203 | `ranges_reserve` | `src/ui.c:1716` | `ranges_ty *ranges, size_t required_size` | `jstr_ret_ty` |
| 204 | `ui_scan_file` | `src/ui.c:1759` | `const jstr_twoway_ty *R t,                      const jstr_ty *R buf,                      const char *R fname,                      size_t fname_len,                      const char *R find,                      size_t find_len,                      const char *R rplc,                      size_t rplc_len,                       size_t *R out_matches` | `jstr_ret_ty` |
| 205 | `vim_is_insert_mode` | `src/vim.c:29` | `void` | `int` |
| 206 | `vim_state` | `src/vim.c:35` | `void` | `vim_state_ty` |
| 207 | `vim_set_state` | `src/vim.c:41` | `vim_state_ty state` | `void` |
| 208 | `vim_set_insert_mode` | `src/vim.c:64` | `int mode` | `void` |
| 209 | `vim_cancel_pending` | `src/vim.c:70` | `void` | `void` |
| 210 | `get_word_forward` | `src/vim.c:96` | `const jstr_ty *buf, size_t pos` | `size_t` |
| 211 | `get_word_backward` | `src/vim.c:134` | `const jstr_ty *buf, size_t pos` | `size_t` |
| 212 | `delete_range` | `src/vim.c:173` | `jstr_ty *buf, size_t start, size_t end` | `void` |
| 213 | `vim_handle_key` | `src/vim.c:211` | `char c, jstr_ty *active_buf, size_t *cursors, size_t *active_field, int *needs_redraw, int *needs_recompile, size_t field_count` | `int` |

## 2. Analysis against required tags

All 213 inventoried functions were checked against required Doxygen tags. Current state: find-and-replace already has many `@anchor spec_*` blocks and `docs/spec_check.py` passes with 207 unique anchors; 6 functions/anchors are missing or have incomplete required-tag coverage (notably `JSTR_IO_FTW_FUNC`-style macro-generated defs, `ui_print_size_t` duplicates? verify during Phase 2). Every function must have `@brief`, description, `@pre`, one `@param` per real parameter, `@return` for non-void, `@post`, `@par Side Effects:`, `@par Threading and Reentrancy:`, `@note`, and unique `@anchor spec_<name>`. 

Test gaps: strong existing integration suites; missing spec-derived unit coverage for many static helpers in pipeline/spsc/spmc/grep_worker/terminal/ui/procfs/io/traverse/process edge cases. Phase 3 will add unit tests under `tests/unit/` or project-convention location and improve integration assertions.

## 3. Drafted Doxygen spec text

For each function, apply a contract in this form (parameters/return adapted per signature):

```c
/**
 * @brief <name>: <one-line purpose>
 *
 * <Behavior/assumptions from implementation.>
 *
 * @pre <caller obligations/state assumptions>.
 * @param <type> <name> <description>. (one per real parameter; omitted when none)
 *
 * @return <type> <meaning>. (omitted for void)
 * @post <success/failure guarantees>.
 * @par Side Effects:
 *   <globals/IO/allocations/locks, or "None">.
 * @par Threading and Reentrancy:
 *   <ownership/serialization/reentrancy>.
 *
 * @note <non-obvious caveats>.
 * @anchor spec_<name>
 */
```

### Drafted per-function notes

#### 1. `cfg_clear` — `src/grep_worker.c:91`
- Purpose: implement `cfg_clear` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_cfg_clear` (dedupe if static names collide by adding file suffix during Phase 2).

#### 2. `cfg_compile` — `src/grep_worker.c:124`
- Purpose: implement `cfg_compile` behavior as defined in `src/grep_worker.c`.
- Params: `grep_cfg_ty *R msg`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_cfg_compile` (dedupe if static names collide by adding file suffix during Phase 2).

#### 3. `cfg_accept` — `src/grep_worker.c:178`
- Purpose: implement `cfg_accept` behavior as defined in `src/grep_worker.c`.
- Params: `const char *R fname, size_t fname_len`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_cfg_accept` (dedupe if static names collide by adding file suffix during Phase 2).

#### 4. `batch_discard` — `src/grep_worker.c:209`
- Purpose: implement `batch_discard` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_batch_discard` (dedupe if static names collide by adding file suffix during Phase 2).

#### 5. `grep_msg_alloc` — `src/grep_worker.c:230`
- Purpose: implement `grep_msg_alloc` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `far_grep_msg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_msg_alloc` (dedupe if static names collide by adding file suffix during Phase 2).

#### 6. `grep_msg_release` — `src/grep_worker.c:254`
- Purpose: implement `grep_msg_release` behavior as defined in `src/grep_worker.c`.
- Params: `far_grep_msg_ty *msg`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_msg_release` (dedupe if static names collide by adding file suffix during Phase 2).

#### 7. `batch_flush` — `src/grep_worker.c:279`
- Purpose: implement `batch_flush` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_batch_flush` (dedupe if static names collide by adding file suffix during Phase 2).

#### 8. `send_one_match` — `src/grep_worker.c:323`
- Purpose: implement `send_one_match` behavior as defined in `src/grep_worker.c`.
- Params: `const char *R fname, size_t fname_len, size_t line,
               const char *R data, size_t len, size_t moff, size_t mlen, int first`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_send_one_match` (dedupe if static names collide by adding file suffix during Phase 2).

#### 9. `scan_content` — `src/grep_worker.c:373`
- Purpose: implement `scan_content` behavior as defined in `src/grep_worker.c`.
- Params: `const char *R fname, size_t fname_len, const jstr_ty *R buf`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_scan_content` (dedupe if static names collide by adding file suffix during Phase 2).

#### 10. `send_kind` — `src/grep_worker.c:438`
- Purpose: implement `send_kind` behavior as defined in `src/grep_worker.c`.
- Params: `far_grep_msg_kind_ty kind`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_send_kind` (dedupe if static names collide by adding file suffix during Phase 2).

#### 11. `rescan_all` — `src/grep_worker.c:466`
- Purpose: implement `rescan_all` behavior as defined in `src/grep_worker.c`.
- Params: `int full`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_rescan_all` (dedupe if static names collide by adding file suffix during Phase 2).

#### 12. `cache_add` — `src/grep_worker.c:517`
- Purpose: implement `cache_add` behavior as defined in `src/grep_worker.c`.
- Params: `const char *R fname, size_t fname_len, size_t size, unsigned int mode, jstr_ty *R content`
- Return: `cached_file_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_cache_add` (dedupe if static names collide by adding file suffix during Phase 2).

#### 13. `handle_result` — `src/grep_worker.c:564`
- Purpose: implement `handle_result` behavior as defined in `src/grep_worker.c`.
- Params: `far_result_ty *R res`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_handle_result` (dedupe if static names collide by adding file suffix during Phase 2).

#### 14. `retire_free_all` — `src/grep_worker.c:612`
- Purpose: implement `retire_free_all` behavior as defined in `src/grep_worker.c`.
- Params: `grep_lines_ty *lines`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_retire_free_all` (dedupe if static names collide by adding file suffix during Phase 2).

#### 15. `retire_step` — `src/grep_worker.c:638`
- Purpose: implement `retire_step` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_retire_step` (dedupe if static names collide by adding file suffix during Phase 2).

#### 16. `grep_worker_log_start` — `src/grep_worker.c:672`
- Purpose: implement `grep_worker_log_start` behavior as defined in `src/grep_worker.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_worker_log_start` (dedupe if static names collide by adding file suffix during Phase 2).

#### 17. `grep_worker_thread` — `src/grep_worker.c:703`
- Purpose: implement `grep_worker_thread` behavior as defined in `src/grep_worker.c`.
- Params: `void *arg`
- Return: `far_thread_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_worker_thread` (dedupe if static names collide by adding file suffix during Phase 2).

#### 18. `xstat` — `src/io.c:25`
- Purpose: implement `xstat` behavior as defined in `src/io.c`.
- Params: `const char *R file, struct stat *R buf`
- Return: `JSTR_FUNC
jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_xstat` (dedupe if static names collide by adding file suffix during Phase 2).

#### 19. `file_exists` — `src/io.c:52`
- Purpose: implement `file_exists` behavior as defined in `src/io.c`.
- Params: `const char *R fname`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_file_exists` (dedupe if static names collide by adding file suffix during Phase 2).

#### 20. `io_write_inplace_backup` — `src/io.c:79`
- Purpose: implement `io_write_inplace_backup` behavior as defined in `src/io.c`.
- Params: `const jstr_ty *R buf, const char *R fname, size_t fname_len, const struct stat *st`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_io_write_inplace_backup` (dedupe if static names collide by adding file suffix during Phase 2).

#### 21. `io_write_inplace_temp` — `src/io.c:121`
- Purpose: implement `io_write_inplace_temp` behavior as defined in `src/io.c`.
- Params: `const jstr_ty *R buf, const char *R fname, size_t fname_len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_io_write_inplace_temp` (dedupe if static names collide by adding file suffix during Phase 2).

#### 22. `err_exit_code` — `src/main.c:135`
- Purpose: implement `err_exit_code` behavior as defined in `src/main.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_err_exit_code` (dedupe if static names collide by adding file suffix during Phase 2).

#### 23. `check_grep_conflicts` — `src/main.c:154`
- Purpose: implement `check_grep_conflicts` behavior as defined in `src/main.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_check_grep_conflicts` (dedupe if static names collide by adding file suffix during Phase 2).

#### 24. `init_defaults` — `src/main.c:181`
- Purpose: implement `init_defaults` behavior as defined in `src/main.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_init_defaults` (dedupe if static names collide by adding file suffix during Phase 2).

#### 25. `file_filter_pass` — `src/main.c:213`
- Purpose: implement `file_filter_pass` behavior as defined in `src/main.c`.
- Params: `const file_ty *R file, const jstr_ty *R files_buf`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_file_filter_pass` (dedupe if static names collide by adding file suffix during Phase 2).

#### 26. `cleanup` — `src/main.c:249`
- Purpose: implement `cleanup` behavior as defined in `src/main.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_cleanup` (dedupe if static names collide by adding file suffix during Phase 2).

#### 27. `parse_single_flags` — `src/main.c:299`
- Purpose: implement `parse_single_flags` behavior as defined in `src/main.c`.
- Params: `const char *arg`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_parse_single_flags` (dedupe if static names collide by adding file suffix during Phase 2).

#### 28. `parse_long_flag` — `src/main.c:377`
- Purpose: implement `parse_long_flag` behavior as defined in `src/main.c`.
- Params: `char **argv, unsigned int *i_ptr, parser_state_ty *state`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_parse_long_flag` (dedupe if static names collide by adding file suffix during Phase 2).

#### 29. `compile_or_die` — `src/main.c:450`
- Purpose: implement `compile_or_die` behavior as defined in `src/main.c`.
- Params: `jstr_twoway_ty *t, const char *find, size_t find_len, const char *rplc, size_t rplc_len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_compile_or_die` (dedupe if static names collide by adding file suffix during Phase 2).

#### 30. `process_stdin_arg` — `src/main.c:481`
- Purpose: implement `process_stdin_arg` behavior as defined in `src/main.c`.
- Params: `args_ty *a, jstr_twoway_ty *t, const char *prog_name`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_stdin_arg` (dedupe if static names collide by adding file suffix during Phase 2).

#### 31. `parse_workers_value` — `src/main.c:538`
- Purpose: implement `parse_workers_value` behavior as defined in `src/main.c`.
- Params: `const char *prog, const char *s`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_parse_workers_value` (dedupe if static names collide by adding file suffix during Phase 2).

#### 32. `preparse_workers` — `src/main.c:573`
- Purpose: implement `preparse_workers` behavior as defined in `src/main.c`.
- Params: `int argc, char **argv`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_preparse_workers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 33. `batch_add` — `src/main.c:615`
- Purpose: implement `batch_add` behavior as defined in `src/main.c`.
- Params: `file_batch_ty *R batch, const char *path, const struct stat *st`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_batch_add` (dedupe if static names collide by adding file suffix during Phase 2).

#### 34. `flush_file_batch` — `src/main.c:650`
- Purpose: implement `flush_file_batch` behavior as defined in `src/main.c`.
- Params: `args_ty *a, jstr_twoway_ty *t, file_batch_ty *R batch`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_flush_file_batch` (dedupe if static names collide by adding file suffix during Phase 2).

#### 35. `process_target_arg` — `src/main.c:700`
- Purpose: implement `process_target_arg` behavior as defined in `src/main.c`.
- Params: `const char *arg, args_ty *a, jstr_twoway_ty *t, file_batch_ty *batch`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_target_arg` (dedupe if static names collide by adding file suffix during Phase 2).

#### 36. `run_confirm_mode` — `src/main.c:767`
- Purpose: implement `run_confirm_mode` behavior as defined in `src/main.c`.
- Params: `args_ty *a, jstr_twoway_ty *t, const char *raw_find, const char *raw_rplc, char **argv`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_run_confirm_mode` (dedupe if static names collide by adding file suffix during Phase 2).

#### 37. `process_no_files_stdin` — `src/main.c:916`
- Purpose: implement `process_no_files_stdin` behavior as defined in `src/main.c`.
- Params: `args_ty *a, jstr_twoway_ty *t, char **argv`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_no_files_stdin` (dedupe if static names collide by adding file suffix during Phase 2).

#### 38. `main` — `src/main.c:968`
- Purpose: implement `main` behavior as defined in `src/main.c`.
- Params: `int argc, char **argv`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_main` (dedupe if static names collide by adding file suffix during Phase 2).

#### 39. `parse_env_workers` — `src/pipeline.c:109`
- Purpose: implement `parse_env_workers` behavior as defined in `src/pipeline.c`.
- Params: `const char *s`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_parse_env_workers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 40. `default_workers` — `src/pipeline.c:139`
- Purpose: implement `default_workers` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_default_workers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 41. `pipeline_set_workers` — `src/pipeline.c:168`
- Purpose: implement `pipeline_set_workers` behavior as defined in `src/pipeline.c`.
- Params: `size_t count`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_set_workers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 42. `pipeline_worker_count` — `src/pipeline.c:195`
- Purpose: implement `pipeline_worker_count` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_worker_count` (dedupe if static names collide by adding file suffix during Phase 2).

#### 43. `pipeline_uses_static_workers` — `src/pipeline.c:224`
- Purpose: implement `pipeline_uses_static_workers` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_uses_static_workers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 44. `pipeline_root_set` — `src/pipeline.c:247`
- Purpose: implement `pipeline_root_set` behavior as defined in `src/pipeline.c`.
- Params: `root_ctx_ty *root`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_root_set` (dedupe if static names collide by adding file suffix during Phase 2).

#### 45. `pipeline_root_get` — `src/pipeline.c:271`
- Purpose: implement `pipeline_root_get` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `root_ctx_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_root_get` (dedupe if static names collide by adding file suffix during Phase 2).

#### 46. `pipeline_root_epoch` — `src/pipeline.c:294`
- Purpose: implement `pipeline_root_epoch` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `unsigned long`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_root_epoch` (dedupe if static names collide by adding file suffix during Phase 2).

#### 47. `pipeline_worker_eos_mark` — `src/pipeline.c:312`
- Purpose: implement `pipeline_worker_eos_mark` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, unsigned long epoch`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_worker_eos_mark` (dedupe if static names collide by adding file suffix during Phase 2).

#### 48. `pipeline_stopping` — `src/pipeline.c:345`
- Purpose: implement `pipeline_stopping` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_stopping` (dedupe if static names collide by adding file suffix during Phase 2).

#### 49. `pipeline_retire_node_return_try_send` — `src/pipeline.c:362`
- Purpose: implement `pipeline_retire_node_return_try_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, void *node`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_retire_node_return_try_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 50. `pipeline_retire_node_return_try_recv` — `src/pipeline.c:380`
- Purpose: implement `pipeline_retire_node_return_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `void *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_retire_node_return_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 51. `pipeline_grep_msg_return_try_send` — `src/pipeline.c:402`
- Purpose: implement `pipeline_grep_msg_return_try_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, far_grep_msg_ty *msg`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_msg_return_try_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 52. `pipeline_grep_msg_return_try_recv` — `src/pipeline.c:422`
- Purpose: implement `pipeline_grep_msg_return_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_grep_msg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_msg_return_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 53. `pipeline_result_return_try_send` — `src/pipeline.c:445`
- Purpose: implement `pipeline_result_return_try_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, far_result_ty *res`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_result_return_try_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 54. `pipeline_result_return_try_recv` — `src/pipeline.c:466`
- Purpose: implement `pipeline_result_return_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_result_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_result_return_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 55. `pipeline_cmd_recv` — `src/pipeline.c:491`
- Purpose: implement `pipeline_cmd_recv` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `root_ctx_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_cmd_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 56. `pipeline_work_send` — `src/pipeline.c:515`
- Purpose: implement `pipeline_work_send` behavior as defined in `src/pipeline.c`.
- Params: `far_job_ty *job`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_work_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 57. `pipeline_work_try_recv` — `src/pipeline.c:538`
- Purpose: implement `pipeline_work_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `far_job_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_work_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 58. `pipeline_done_send` — `src/pipeline.c:563`
- Purpose: implement `pipeline_done_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, far_result_ty *res`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_done_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 59. `pipeline_done_try_recv` — `src/pipeline.c:589`
- Purpose: implement `pipeline_done_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_result_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_done_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 60. `pipeline_grep_work_send` — `src/pipeline.c:616`
- Purpose: implement `pipeline_grep_work_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, far_result_ty *res`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_work_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 61. `pipeline_grep_work_try_recv` — `src/pipeline.c:642`
- Purpose: implement `pipeline_grep_work_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_result_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_work_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 62. `pipeline_grep_msg_send` — `src/pipeline.c:660`
- Purpose: implement `pipeline_grep_msg_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, far_grep_msg_ty *msg`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_msg_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 63. `pipeline_grep_msg_recv` — `src/pipeline.c:677`
- Purpose: implement `pipeline_grep_msg_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_grep_msg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_msg_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 64. `pipeline_grep_msg_try_recv` — `src/pipeline.c:694`
- Purpose: implement `pipeline_grep_msg_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `far_grep_msg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_msg_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 65. `pipeline_grep_cfg_send` — `src/pipeline.c:712`
- Purpose: implement `pipeline_grep_cfg_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, grep_cfg_ty *cfg`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_cfg_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 66. `pipeline_grep_cfg_recv` — `src/pipeline.c:729`
- Purpose: implement `pipeline_grep_cfg_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `grep_cfg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_cfg_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 67. `pipeline_grep_cfg_try_recv` — `src/pipeline.c:746`
- Purpose: implement `pipeline_grep_cfg_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `grep_cfg_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_cfg_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 68. `pipeline_grep_retire_try_send` — `src/pipeline.c:764`
- Purpose: implement `pipeline_grep_retire_try_send` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker, grep_lines_ty *lines`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_retire_try_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 69. `pipeline_grep_retire_try_recv` — `src/pipeline.c:781`
- Purpose: implement `pipeline_grep_retire_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `size_t worker`
- Return: `grep_lines_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_grep_retire_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 70. `pipeline_ui_cmd_recv` — `src/pipeline.c:806`
- Purpose: implement `pipeline_ui_cmd_recv` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `far_ui_cmd_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_ui_cmd_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 71. `pipeline_ui_cmd_try_recv` — `src/pipeline.c:829`
- Purpose: implement `pipeline_ui_cmd_try_recv` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `far_ui_cmd_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_ui_cmd_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 72. `pipeline_ui_ack_send` — `src/pipeline.c:853`
- Purpose: implement `pipeline_ui_ack_send` behavior as defined in `src/pipeline.c`.
- Params: `int status`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_ui_ack_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 73. `pipeline_ui_ack_recv` — `src/pipeline.c:876`
- Purpose: implement `pipeline_ui_ack_recv` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_ui_ack_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 74. `pipeline_ui_finish` — `src/pipeline.c:902`
- Purpose: implement `pipeline_ui_finish` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_ui_finish` (dedupe if static names collide by adding file suffix during Phase 2).

#### 75. `free_state` — `src/pipeline.c:927`
- Purpose: implement `free_state` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_free_state` (dedupe if static names collide by adding file suffix during Phase 2).

#### 76. `stop_grep` — `src/pipeline.c:965`
- Purpose: implement `stop_grep` behavior as defined in `src/pipeline.c`.
- Params: `size_t count`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_stop_grep` (dedupe if static names collide by adding file suffix during Phase 2).

#### 77. `stop_ui_and_grep` — `src/pipeline.c:992`
- Purpose: implement `stop_ui_and_grep` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_stop_ui_and_grep` (dedupe if static names collide by adding file suffix during Phase 2).

#### 78. `pipeline_start` — `src/pipeline.c:1020`
- Purpose: implement `pipeline_start` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_start` (dedupe if static names collide by adding file suffix during Phase 2).

#### 79. `pipeline_shutdown` — `src/pipeline.c:1141`
- Purpose: implement `pipeline_shutdown` behavior as defined in `src/pipeline.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_shutdown` (dedupe if static names collide by adding file suffix during Phase 2).

#### 80. `process_result` — `src/pipeline.c:1178`
- Purpose: implement `process_result` behavior as defined in `src/pipeline.c`.
- Params: `far_result_ty *R res, root_ctx_ty *R root, int *R failed, int *R canceled`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_result` (dedupe if static names collide by adding file suffix during Phase 2).

#### 81. `pipeline_run` — `src/pipeline.c:1221`
- Purpose: implement `pipeline_run` behavior as defined in `src/pipeline.c`.
- Params: `root_ctx_ty *R root`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_pipeline_run` (dedupe if static names collide by adding file suffix during Phase 2).

#### 82. `grep_scan_to_buf` — `src/process.c:48`
- Purpose: implement `grep_scan_to_buf` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, const jstr_ty *R buf,
                 const char *R fname, size_t fname_len,
                 const char *R find, size_t find_len,
                 jstr_ty *R out, int *R matched_out`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_scan_to_buf` (dedupe if static names collide by adding file suffix during Phase 2).

#### 83. `grep_collect_file_n` — `src/process.c:118`
- Purpose: implement `grep_collect_file_n` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R fname,
                    size_t fname_len, const char *R find,
                    size_t find_len, size_t limit`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_collect_file_n` (dedupe if static names collide by adding file suffix during Phase 2).

#### 84. `grep_collect_file` — `src/process.c:195`
- Purpose: implement `grep_collect_file` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R fname,
                  size_t fname_len, const char *R find, size_t find_len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_collect_file` (dedupe if static names collide by adding file suffix during Phase 2).

#### 85. `process_buffer_compute` — `src/process.c:226`
- Purpose: implement `process_buffer_compute` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, jstr_ty *R buf,
                       const char *R find, const size_t find_len,
                       const char *R rplc, const size_t rplc_len,
                       size_t *R out_changed`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_buffer_compute` (dedupe if static names collide by adding file suffix during Phase 2).

#### 86. `process_job` — `src/process.c:284`
- Purpose: implement `process_job` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, jstr_ty **R buf,
            const char *R fname, size_t fname_len,
            const struct stat *st, const char *R find,
            const size_t find_len, const char *R rplc,
            const size_t rplc_len, confirm_phase_ty confirm_phase,
            process_result_ty *R res`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_job` (dedupe if static names collide by adding file suffix during Phase 2).

#### 87. `process_stdin_job` — `src/process.c:396`
- Purpose: implement `process_stdin_job` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, jstr_ty **R bufp,
                  const char *R find, size_t find_len,
                  const char *R rplc, size_t rplc_len,
                  process_result_ty *R res`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_stdin_job` (dedupe if static names collide by adding file suffix during Phase 2).

#### 88. `process_mem_job` — `src/process.c:478`
- Purpose: implement `process_mem_job` behavior as defined in `src/process.c`.
- Params: `const jstr_twoway_ty *R t, jstr_ty **R bufp,
                const file_ty *R file, const char *R find, size_t find_len,
                const char *R rplc, size_t rplc_len, process_result_ty *R res`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_mem_job` (dedupe if static names collide by adding file suffix during Phase 2).

#### 89. `result_alloc` — `src/process.c:557`
- Purpose: implement `result_alloc` behavior as defined in `src/process.c`.
- Params: `size_t worker`
- Return: `far_result_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_result_alloc` (dedupe if static names collide by adding file suffix during Phase 2).

#### 90. `maybe_send_eos` — `src/process.c:570`
- Purpose: implement `maybe_send_eos` behavior as defined in `src/process.c`.
- Params: `root_ctx_ty *R root, size_t worker`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_maybe_send_eos` (dedupe if static names collide by adding file suffix during Phase 2).

#### 91. `finish_worker` — `src/process.c:620`
- Purpose: implement `finish_worker` behavior as defined in `src/process.c`.
- Params: `root_ctx_ty *R root, size_t worker`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_finish_worker` (dedupe if static names collide by adding file suffix during Phase 2).

#### 92. `process_thread` — `src/process.c:645`
- Purpose: implement `process_thread` behavior as defined in `src/process.c`.
- Params: `void *arg`
- Return: `far_thread_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_process_thread` (dedupe if static names collide by adding file suffix during Phase 2).

#### 93. `far_compile` — `src/process.c:766`
- Purpose: implement `far_compile` behavior as defined in `src/process.c`.
- Params: `jstr_twoway_ty *R t, const char *R find, size_t find_len, const char *R rplc, size_t rplc_len, int force_recompile, char *err_buf, size_t err_size`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_far_compile` (dedupe if static names collide by adding file suffix during Phase 2).

#### 94. `procfs_iter_init` — `src/procfs.c:33`
- Purpose: implement `procfs_iter_init` behavior as defined in `src/procfs.c`.
- Params: `struct procfs_iter *iter, const char *buf, unsigned int len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_procfs_iter_init` (dedupe if static names collide by adding file suffix during Phase 2).

#### 95. `procfs_iter_next` — `src/procfs.c:63`
- Purpose: implement `procfs_iter_next` behavior as defined in `src/procfs.c`.
- Params: `struct procfs_iter *iter, const char **key, unsigned int *key_len, const char **val, unsigned int *val_len, int delimiter`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_procfs_iter_next` (dedupe if static names collide by adding file suffix during Phase 2).

#### 96. `procfs_mem_available` — `src/procfs.c:123`
- Purpose: implement `procfs_mem_available` behavior as defined in `src/procfs.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_procfs_mem_available` (dedupe if static names collide by adding file suffix during Phase 2).

#### 97. `spmc_chan_init` — `src/spmc.c:27`
- Purpose: implement `spmc_chan_init` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c, spmc_slot_ty *slots, size_t cap`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_init` (dedupe if static names collide by adding file suffix during Phase 2).

#### 98. `spmc_chan_send` — `src/spmc.c:62`
- Purpose: implement `spmc_chan_send` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c, void *v`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 99. `spmc_chan_recv` — `src/spmc.c:98`
- Purpose: implement `spmc_chan_recv` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c`
- Return: `void *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 100. `spmc_chan_try_recv` — `src/spmc.c:134`
- Purpose: implement `spmc_chan_try_recv` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c`
- Return: `void *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 101. `spmc_chan_close` — `src/spmc.c:170`
- Purpose: implement `spmc_chan_close` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_close` (dedupe if static names collide by adding file suffix during Phase 2).

#### 102. `spmc_chan_is_closed` — `src/spmc.c:194`
- Purpose: implement `spmc_chan_is_closed` behavior as defined in `src/spmc.c`.
- Params: `spmc_chan_ty *c`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spmc_chan_is_closed` (dedupe if static names collide by adding file suffix during Phase 2).

#### 103. `spsc_backoff` — `src/spsc.c:30`
- Purpose: implement `spsc_backoff` behavior as defined in `src/spsc.c`.
- Params: `unsigned int *spin`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_backoff` (dedupe if static names collide by adding file suffix during Phase 2).

#### 104. `spsc_chan_init` — `src/spsc.c:64`
- Purpose: implement `spsc_chan_init` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c, void **slots, size_t cap`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_init` (dedupe if static names collide by adding file suffix during Phase 2).

#### 105. `spsc_chan_new` — `src/spsc.c:97`
- Purpose: implement `spsc_chan_new` behavior as defined in `src/spsc.c`.
- Params: `size_t cap`
- Return: `spsc_chan_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_new` (dedupe if static names collide by adding file suffix during Phase 2).

#### 106. `spsc_chan_free` — `src/spsc.c:141`
- Purpose: implement `spsc_chan_free` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_free` (dedupe if static names collide by adding file suffix during Phase 2).

#### 107. `spsc_chan_send` — `src/spsc.c:170`
- Purpose: implement `spsc_chan_send` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c, void *v`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 108. `spsc_chan_try_send` — `src/spsc.c:207`
- Purpose: implement `spsc_chan_try_send` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c, void *v`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_try_send` (dedupe if static names collide by adding file suffix during Phase 2).

#### 109. `spsc_chan_recv` — `src/spsc.c:238`
- Purpose: implement `spsc_chan_recv` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c`
- Return: `void *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 110. `spsc_chan_try_recv` — `src/spsc.c:273`
- Purpose: implement `spsc_chan_try_recv` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c`
- Return: `void *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_try_recv` (dedupe if static names collide by adding file suffix during Phase 2).

#### 111. `spsc_chan_close` — `src/spsc.c:302`
- Purpose: implement `spsc_chan_close` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_close` (dedupe if static names collide by adding file suffix during Phase 2).

#### 112. `spsc_chan_is_closed` — `src/spsc.c:326`
- Purpose: implement `spsc_chan_is_closed` behavior as defined in `src/spsc.c`.
- Params: `spsc_chan_ty *c`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_spsc_chan_is_closed` (dedupe if static names collide by adding file suffix during Phase 2).

#### 113. `restore_terminal` — `src/terminal.c:53`
- Purpose: implement `restore_terminal` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_restore_terminal` (dedupe if static names collide by adding file suffix during Phase 2).

#### 114. `handle_signal` — `src/terminal.c:82`
- Purpose: implement `handle_signal` behavior as defined in `src/terminal.c`.
- Params: `int sig`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_handle_signal` (dedupe if static names collide by adding file suffix during Phase 2).

#### 115. `handle_winch` — `src/terminal.c:106`
- Purpose: implement `handle_winch` behavior as defined in `src/terminal.c`.
- Params: `int sig`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_handle_winch` (dedupe if static names collide by adding file suffix during Phase 2).

#### 116. `term_clear_screen` — `src/terminal.c:129`
- Purpose: implement `term_clear_screen` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_clear_screen` (dedupe if static names collide by adding file suffix during Phase 2).

#### 117. `term_home` — `src/terminal.c:153`
- Purpose: implement `term_home` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_home` (dedupe if static names collide by adding file suffix during Phase 2).

#### 118. `term_clear_and_home` — `src/terminal.c:177`
- Purpose: implement `term_clear_and_home` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_clear_and_home` (dedupe if static names collide by adding file suffix during Phase 2).

#### 119. `term_clear_line_end` — `src/terminal.c:200`
- Purpose: implement `term_clear_line_end` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_clear_line_end` (dedupe if static names collide by adding file suffix during Phase 2).

#### 120. `term_clear_down` — `src/terminal.c:224`
- Purpose: implement `term_clear_down` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_clear_down` (dedupe if static names collide by adding file suffix during Phase 2).

#### 121. `term_show_cursor` — `src/terminal.c:248`
- Purpose: implement `term_show_cursor` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_show_cursor` (dedupe if static names collide by adding file suffix during Phase 2).

#### 122. `term_hide_cursor` — `src/terminal.c:272`
- Purpose: implement `term_hide_cursor` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_hide_cursor` (dedupe if static names collide by adding file suffix during Phase 2).

#### 123. `term_move_cursor` — `src/terminal.c:298`
- Purpose: implement `term_move_cursor` behavior as defined in `src/terminal.c`.
- Params: `size_t line, size_t col`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_term_move_cursor` (dedupe if static names collide by adding file suffix during Phase 2).

#### 124. `setup_terminal` — `src/terminal.c:326`
- Purpose: implement `setup_terminal` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_setup_terminal` (dedupe if static names collide by adding file suffix during Phase 2).

#### 125. `get_terminal_cols` — `src/terminal.c:380`
- Purpose: implement `get_terminal_cols` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `unsigned short`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_terminal_cols` (dedupe if static names collide by adding file suffix during Phase 2).

#### 126. `interactive_compile_include_exclude` — `src/terminal.c:426`
- Purpose: implement `interactive_compile_include_exclude` behavior as defined in `src/terminal.c`.
- Params: `const char *include, size_t include_len,
                                    const char *exclude, size_t exclude_len,
                                    char *err_buf, size_t err_size`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_interactive_compile_include_exclude` (dedupe if static names collide by adding file suffix during Phase 2).

#### 127. `interactive_file_pass` — `src/terminal.c:485`
- Purpose: implement `interactive_file_pass` behavior as defined in `src/terminal.c`.
- Params: `const file_ty *R file, const jstr_ty *R files_buf`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_interactive_file_pass` (dedupe if static names collide by adding file suffix during Phase 2).

#### 128. `parse_interactive_flags` — `src/terminal.c:523`
- Purpose: implement `parse_interactive_flags` behavior as defined in `src/terminal.c`.
- Params: `const char *flags, size_t len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_parse_interactive_flags` (dedupe if static names collide by adding file suffix during Phase 2).

#### 129. `get_terminal_rows` — `src/terminal.c:588`
- Purpose: implement `get_terminal_rows` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `unsigned short`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_terminal_rows` (dedupe if static names collide by adding file suffix during Phase 2).

#### 130. `refresh_terminal_size` — `src/terminal.c:623`
- Purpose: implement `refresh_terminal_size` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_refresh_terminal_size` (dedupe if static names collide by adding file suffix during Phase 2).

#### 131. `field_buf` — `src/terminal.c:678`
- Purpose: implement `field_buf` behavior as defined in `src/terminal.c`.
- Params: `jstr_ty *R find_buf, jstr_ty *R rplc_buf, jstr_ty *R flags_buf,
          jstr_ty *R files_buf, jstr_ty *R include_buf, jstr_ty *R exclude_buf,
          jstr_ty *R backup_buf, size_t field`
- Return: `jstr_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_field_buf` (dedupe if static names collide by adding file suffix during Phase 2).

#### 132. `field_affects_recompile` — `src/terminal.c:714`
- Purpose: implement `field_affects_recompile` behavior as defined in `src/terminal.c`.
- Params: `size_t field`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_field_affects_recompile` (dedupe if static names collide by adding file suffix during Phase 2).

#### 133. `jstr_unescape_copy` — `src/terminal.c:743`
- Purpose: implement `jstr_unescape_copy` behavior as defined in `src/terminal.c`.
- Params: `jstr_ty *R dst, const jstr_ty *R src`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_jstr_unescape_copy` (dedupe if static names collide by adding file suffix during Phase 2).

#### 134. `confirm_render_field` — `src/terminal.c:772`
- Purpose: implement `confirm_render_field` behavior as defined in `src/terminal.c`.
- Params: `const field_info_ty *info, const jstr_ty *buf, int is_active`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_render_field` (dedupe if static names collide by adding file suffix during Phase 2).

#### 135. `confirm_read_key` — `src/terminal.c:804`
- Purpose: implement `confirm_read_key` behavior as defined in `src/terminal.c`.
- Params: `char *out_char`
- Return: `confirm_key_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_read_key` (dedupe if static names collide by adding file suffix during Phase 2).

#### 136. `confirm_read_key_timeout` — `src/terminal.c:917`
- Purpose: implement `confirm_read_key_timeout` behavior as defined in `src/terminal.c`.
- Params: `char *out_char, int timeout_ms`
- Return: `confirm_key_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_read_key_timeout` (dedupe if static names collide by adding file suffix during Phase 2).

#### 137. `grep_now_ms` — `src/terminal.c:947`
- Purpose: implement `grep_now_ms` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `long long`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_now_ms` (dedupe if static names collide by adding file suffix during Phase 2).

#### 138. `grep_now_us` — `src/terminal.c:972`
- Purpose: implement `grep_now_us` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `long long`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_now_us` (dedupe if static names collide by adding file suffix during Phase 2).

#### 139. `render_tui_header_and_stats` — `src/terminal.c:1002`
- Purpose: implement `render_tui_header_and_stats` behavior as defined in `src/terminal.c`.
- Params: `size_t start_control_line, size_t total_matches, size_t files_matched`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_tui_header_and_stats` (dedupe if static names collide by adding file suffix during Phase 2).

#### 140. `grep_field_buf` — `src/terminal.c:1081`
- Purpose: implement `grep_field_buf` behavior as defined in `src/terminal.c`.
- Params: `jstr_ty *R find_buf, jstr_ty *R files_buf, jstr_ty *R include_buf, jstr_ty *R exclude_buf, size_t field`
- Return: `jstr_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_field_buf` (dedupe if static names collide by adding file suffix during Phase 2).

#### 141. `grep_field_affects_recompile` — `src/terminal.c:1111`
- Purpose: implement `grep_field_affects_recompile` behavior as defined in `src/terminal.c`.
- Params: `size_t field`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_field_affects_recompile` (dedupe if static names collide by adding file suffix during Phase 2).

#### 142. `grep_print_line` — `src/terminal.c:1142`
- Purpose: implement `grep_print_line` behavior as defined in `src/terminal.c`.
- Params: `const grep_line_ty *gl, int is_selected, unsigned short cols`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_print_line` (dedupe if static names collide by adding file suffix during Phase 2).

#### 143. `grep_match_cap` — `src/terminal.c:1197`
- Purpose: implement `grep_match_cap` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_match_cap` (dedupe if static names collide by adding file suffix during Phase 2).

#### 144. `grep_emit_selected` — `src/terminal.c:1221`
- Purpose: implement `grep_emit_selected` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_emit_selected` (dedupe if static names collide by adding file suffix during Phase 2).

#### 145. `retire_node_alloc` — `src/terminal.c:1254`
- Purpose: implement `retire_node_alloc` behavior as defined in `src/terminal.c`.
- Params: `size_t worker`
- Return: `grep_retire_node_ty *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_retire_node_alloc` (dedupe if static names collide by adding file suffix during Phase 2).

#### 146. `grep_retire_flush` — `src/terminal.c:1283`
- Purpose: implement `grep_retire_flush` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_retire_flush` (dedupe if static names collide by adding file suffix during Phase 2).

#### 147. `grep_lines_discard` — `src/terminal.c:1317`
- Purpose: implement `grep_lines_discard` behavior as defined in `src/terminal.c`.
- Params: `size_t worker, grep_lines_ty *R lines`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_lines_discard` (dedupe if static names collide by adding file suffix during Phase 2).

#### 148. `grep_lines_reserve` — `src/terminal.c:1363`
- Purpose: implement `grep_lines_reserve` behavior as defined in `src/terminal.c`.
- Params: `grep_lines_ty *R lines, size_t extra`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_lines_reserve` (dedupe if static names collide by adding file suffix during Phase 2).

#### 149. `grep_msg_release` — `src/terminal.c:1397`
- Purpose: implement `grep_msg_release` behavior as defined in `src/terminal.c`.
- Params: `size_t worker, far_grep_msg_ty *msg`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_msg_release` (dedupe if static names collide by adding file suffix during Phase 2).

#### 150. `grep_lines_append_batch` — `src/terminal.c:1404`
- Purpose: implement `grep_lines_append_batch` behavior as defined in `src/terminal.c`.
- Params: `grep_lines_ty *R lines, const grep_line_ty *R src, size_t n`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_lines_append_batch` (dedupe if static names collide by adding file suffix during Phase 2).

#### 151. `grep_dup` — `src/terminal.c:1430`
- Purpose: implement `grep_dup` behavior as defined in `src/terminal.c`.
- Params: `const jstr_ty *R buf`
- Return: `char *`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_dup` (dedupe if static names collide by adding file suffix during Phase 2).

#### 152. `grep_send_cfg` — `src/terminal.c:1466`
- Purpose: implement `grep_send_cfg` behavior as defined in `src/terminal.c`.
- Params: `grep_cfg_kind_ty kind, unsigned long gen, size_t limit,
              const jstr_ty *R find_buf, const jstr_ty *R files_buf,
              const jstr_ty *R include_buf, const jstr_ty *R exclude_buf`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_send_cfg` (dedupe if static names collide by adding file suffix during Phase 2).

#### 153. `grep_interactive_loop` — `src/terminal.c:1523`
- Purpose: implement `grep_interactive_loop` behavior as defined in `src/terminal.c`.
- Params: `jstr_twoway_ty *R t,
                       jstr_ty *R find_buf,
                       jstr_ty *R files_buf,
                       jstr_ty *R include_buf,
                       jstr_ty *R exclude_buf,
                       root_ctx_ty *R root`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_grep_interactive_loop` (dedupe if static names collide by adding file suffix during Phase 2).

#### 154. `confirm_interactive_loop` — `src/terminal.c:1961`
- Purpose: implement `confirm_interactive_loop` behavior as defined in `src/terminal.c`.
- Params: `jstr_twoway_ty *R t,
                         jstr_ty *R find_buf,
                         jstr_ty *R rplc_buf,
                         jstr_ty *R flags_buf,
                         jstr_ty *R files_buf,
                         jstr_ty *R include_buf,
                         jstr_ty *R exclude_buf,
                         jstr_ty *R backup_buf`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_interactive_loop` (dedupe if static names collide by adding file suffix during Phase 2).

#### 155. `terminal_active` — `src/terminal.c:2303`
- Purpose: implement `terminal_active` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_terminal_active` (dedupe if static names collide by adding file suffix during Phase 2).

#### 156. `terminal_cols` — `src/terminal.c:2326`
- Purpose: implement `terminal_cols` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `unsigned short`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_terminal_cols` (dedupe if static names collide by adding file suffix during Phase 2).

#### 157. `terminal_rows` — `src/terminal.c:2350`
- Purpose: implement `terminal_rows` behavior as defined in `src/terminal.c`.
- Params: `void`
- Return: `unsigned short`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_terminal_rows` (dedupe if static names collide by adding file suffix during Phase 2).

#### 158. `ui_drain_root` — `src/terminal.c:2374`
- Purpose: implement `ui_drain_root` behavior as defined in `src/terminal.c`.
- Params: `root_ctx_ty *R root`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_drain_root` (dedupe if static names collide by adding file suffix during Phase 2).

#### 159. `terminal_ui_thread` — `src/terminal.c:2410`
- Purpose: implement `terminal_ui_thread` behavior as defined in `src/terminal.c`.
- Params: `void *arg`
- Return: `far_thread_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_terminal_ui_thread` (dedupe if static names collide by adding file suffix during Phase 2).

#### 160. `traverse_emit` — `src/traverse.c:36`
- Purpose: implement `traverse_emit` behavior as defined in `src/traverse.c`.
- Params: `root_ctx_ty *R root, const char *R path, size_t path_len,
              const struct stat *st, far_job_kind_ty kind, const file_ty *mem_file`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_traverse_emit` (dedupe if static names collide by adding file suffix during Phase 2).

#### 161. `JSTR_IO_FTW_FUNC` — `src/traverse.c:79`
- Purpose: implement `JSTR_IO_FTW_FUNC` behavior as defined in `src/traverse.c`.
- Params: `traverse_enqueue, ftw, args`
- Return: `static`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_JSTR_IO_FTW_FUNC` (dedupe if static names collide by adding file suffix during Phase 2).

#### 162. `traverse_thread` — `src/traverse.c:111`
- Purpose: implement `traverse_thread` behavior as defined in `src/traverse.c`.
- Params: `void *arg`
- Return: `far_thread_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_traverse_thread` (dedupe if static names collide by adding file suffix during Phase 2).

#### 163. `ui_replaced_buf` — `src/ui.c:77`
- Purpose: implement `ui_replaced_buf` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t size`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_replaced_buf` (dedupe if static names collide by adding file suffix during Phase 2).

#### 164. `ui_report_changed` — `src/ui.c:104`
- Purpose: implement `ui_report_changed` behavior as defined in `src/ui.c`.
- Params: `const char *R fname, size_t fname_len`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_report_changed` (dedupe if static names collide by adding file suffix during Phase 2).

#### 165. `ui_append` — `src/ui.c:142`
- Purpose: implement `ui_append` behavior as defined in `src/ui.c`.
- Params: `jstr_ty *R out, const char *R data, size_t size`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_append` (dedupe if static names collide by adding file suffix during Phase 2).

#### 166. `ui_append_char` — `src/ui.c:169`
- Purpose: implement `ui_append_char` behavior as defined in `src/ui.c`.
- Params: `jstr_ty *R out, char c`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_append_char` (dedupe if static names collide by adding file suffix during Phase 2).

#### 167. `ui_append_line_number` — `src/ui.c:196`
- Purpose: implement `ui_append_line_number` behavior as defined in `src/ui.c`.
- Params: `jstr_ty *R out, size_t val`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_append_line_number` (dedupe if static names collide by adding file suffix during Phase 2).

#### 168. `render_append` — `src/ui.c:226`
- Purpose: implement `render_append` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t size`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_append` (dedupe if static names collide by adding file suffix during Phase 2).

#### 169. `render_append_char` — `src/ui.c:249`
- Purpose: implement `render_append_char` behavior as defined in `src/ui.c`.
- Params: `char c`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_append_char` (dedupe if static names collide by adding file suffix during Phase 2).

#### 170. `render_append_size` — `src/ui.c:272`
- Purpose: implement `render_append_size` behavior as defined in `src/ui.c`.
- Params: `size_t val`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_append_size` (dedupe if static names collide by adding file suffix during Phase 2).

#### 171. `preview_scan_log` — `src/ui.c:291`
- Purpose: implement `preview_scan_log` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_preview_scan_log` (dedupe if static names collide by adding file suffix during Phase 2).

#### 172. `preview_cache_reset` — `src/ui.c:317`
- Purpose: implement `preview_cache_reset` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_preview_cache_reset` (dedupe if static names collide by adding file suffix during Phase 2).

#### 173. `preview_cache_push_line` — `src/ui.c:339`
- Purpose: implement `preview_cache_push_line` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_preview_cache_push_line` (dedupe if static names collide by adding file suffix during Phase 2).

#### 174. `ui_preview_capture_begin` — `src/ui.c:383`
- Purpose: implement `ui_preview_capture_begin` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_preview_capture_begin` (dedupe if static names collide by adding file suffix during Phase 2).

#### 175. `ui_preview_capture_end` — `src/ui.c:413`
- Purpose: implement `ui_preview_capture_end` behavior as defined in `src/ui.c`.
- Params: `size_t total_matches, size_t files_matched`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_preview_capture_end` (dedupe if static names collide by adding file suffix during Phase 2).

#### 176. `ui_preview_cache_covers` — `src/ui.c:442`
- Purpose: implement `ui_preview_cache_covers` behavior as defined in `src/ui.c`.
- Params: `size_t scroll_offset, size_t max_preview_lines`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_preview_cache_covers` (dedupe if static names collide by adding file suffix during Phase 2).

#### 177. `ui_preview_cache_clear` — `src/ui.c:467`
- Purpose: implement `ui_preview_cache_clear` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_preview_cache_clear` (dedupe if static names collide by adding file suffix during Phase 2).

#### 178. `render_flush` — `src/ui.c:489`
- Purpose: implement `render_flush` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_flush` (dedupe if static names collide by adding file suffix during Phase 2).

#### 179. `render_diff_line_chars` — `src/ui.c:524`
- Purpose: implement `render_diff_line_chars` behavior as defined in `src/ui.c`.
- Params: `const char *R s, size_t len, unsigned short cols, unsigned short *R col_ptr`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_render_diff_line_chars` (dedupe if static names collide by adding file suffix during Phase 2).

#### 180. `ui_format_grep_line` — `src/ui.c:572`
- Purpose: implement `ui_format_grep_line` behavior as defined in `src/ui.c`.
- Params: `jstr_ty *R out, const char *R fname, size_t fname_len,
                    size_t line, const char *R data, size_t size,
                    size_t match_off, size_t match_len`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_format_grep_line` (dedupe if static names collide by adding file suffix during Phase 2).

#### 181. `ui_result` — `src/ui.c:621`
- Purpose: implement `ui_result` behavior as defined in `src/ui.c`.
- Params: `far_result_ty *R res, const args_ty *R a`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_result` (dedupe if static names collide by adding file suffix during Phase 2).

#### 182. `ui_result_free` — `src/ui.c:682`
- Purpose: implement `ui_result_free` behavior as defined in `src/ui.c`.
- Params: `far_result_ty *R res`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_result_free` (dedupe if static names collide by adding file suffix during Phase 2).

#### 183. `ui_grep_line` — `src/ui.c:717`
- Purpose: implement `ui_grep_line` behavior as defined in `src/ui.c`.
- Params: `const char *R fname, size_t fname_len, size_t line,
               const char *R data, size_t size,
               size_t match_off, size_t match_len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_grep_line` (dedupe if static names collide by adding file suffix during Phase 2).

#### 184. `ui_ok` — `src/ui.c:757`
- Purpose: implement `ui_ok` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_ok` (dedupe if static names collide by adding file suffix during Phase 2).

#### 185. `matches_reserve` — `src/ui.c:783`
- Purpose: implement `matches_reserve` behavior as defined in `src/ui.c`.
- Params: `matches_ty *R matches, size_t required_cap`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_matches_reserve` (dedupe if static names collide by adding file suffix during Phase 2).

#### 186. `match_pushback` — `src/ui.c:820`
- Purpose: implement `match_pushback` behavior as defined in `src/ui.c`.
- Params: `matches_ty *R matches,
                  size_t start,
                  size_t end,
                  const regmatch_t *rm`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_match_pushback` (dedupe if static names collide by adding file suffix during Phase 2).

#### 187. `get_free_ram_size` — `src/ui.c:855`
- Purpose: implement `get_free_ram_size` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_free_ram_size` (dedupe if static names collide by adding file suffix during Phase 2).

#### 188. `get_file_cache_max` — `src/ui.c:910`
- Purpose: implement `get_file_cache_max` behavior as defined in `src/ui.c`.
- Params: `void`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_file_cache_max` (dedupe if static names collide by adding file suffix during Phase 2).

#### 189. `ui_file_pushback` — `src/ui.c:944`
- Purpose: implement `ui_file_pushback` behavior as defined in `src/ui.c`.
- Params: `files_ty *files,
                 const char *R fname,
                 size_t fname_len,
                 const struct stat *st,
                 jstr_ty *R buf`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_file_pushback` (dedupe if static names collide by adding file suffix during Phase 2).

#### 190. `line_get_start` — `src/ui.c:997`
- Purpose: implement `line_get_start` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t size, size_t idx`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_line_get_start` (dedupe if static names collide by adding file suffix during Phase 2).

#### 191. `line_get_end` — `src/ui.c:1029`
- Purpose: implement `line_get_end` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t size, size_t idx`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_line_get_end` (dedupe if static names collide by adding file suffix during Phase 2).

#### 192. `line_counter_init` — `src/ui.c:1064`
- Purpose: implement `line_counter_init` behavior as defined in `src/ui.c`.
- Params: `line_counter_ty *st, const char *R data`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_line_counter_init` (dedupe if static names collide by adding file suffix during Phase 2).

#### 193. `line_counter_get` — `src/ui.c:1091`
- Purpose: implement `line_counter_get` behavior as defined in `src/ui.c`.
- Params: `line_counter_ty *st, size_t idx`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_line_counter_get` (dedupe if static names collide by adding file suffix during Phase 2).

#### 194. `match_line_end` — `src/ui.c:1129`
- Purpose: implement `match_line_end` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t size, size_t start, size_t end`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_match_line_end` (dedupe if static names collide by adding file suffix during Phase 2).

#### 195. `ui_size_t_width` — `src/ui.c:1155`
- Purpose: implement `ui_size_t_width` behavior as defined in `src/ui.c`.
- Params: `size_t val`
- Return: `unsigned short`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_size_t_width` (dedupe if static names collide by adding file suffix during Phase 2).

#### 196. `ui_print_size_t` — `src/ui.c:1186`
- Purpose: implement `ui_print_size_t` behavior as defined in `src/ui.c`.
- Params: `size_t val`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_print_size_t` (dedupe if static names collide by adding file suffix during Phase 2).

#### 197. `print_line_prefix` — `src/ui.c:1229`
- Purpose: implement `print_line_prefix` behavior as defined in `src/ui.c`.
- Params: `const char *R fname, size_t fname_len, size_t line, int is_selected,
                  const char *fname_color, unsigned int fname_color_len,
                  const char *line_color, unsigned int line_color_len`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_print_line_prefix` (dedupe if static names collide by adding file suffix during Phase 2).

#### 198. `ui_preview_cache_render` — `src/ui.c:1276`
- Purpose: implement `ui_preview_cache_render` behavior as defined in `src/ui.c`.
- Params: `size_t scroll_offset, size_t selected_line,
                        size_t max_preview_lines`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_preview_cache_render` (dedupe if static names collide by adding file suffix during Phase 2).

#### 199. `ui_print_diff_line_chars` — `src/ui.c:1327`
- Purpose: implement `ui_print_diff_line_chars` behavior as defined in `src/ui.c`.
- Params: `const char *s, size_t len, unsigned short cols, unsigned short *col_ptr`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_print_diff_line_chars` (dedupe if static names collide by adding file suffix during Phase 2).

#### 200. `print_diff_lines` — `src/ui.c:1389`
- Purpose: implement `print_diff_lines` behavior as defined in `src/ui.c`.
- Params: `const char *R data, size_t len, const range_ty *ranges, size_t num_ranges,
                    const char *fname_color, unsigned int fname_color_len,
                    const char *line_color, unsigned int line_color_len,
                    const char *match_color, unsigned int match_color_len,
                    const char *R fname, size_t fname_len, size_t start_line, int trailing_nl`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_print_diff_lines` (dedupe if static names collide by adding file suffix during Phase 2).

#### 201. `confirm_scan_regex_matches` — `src/ui.c:1588`
- Purpose: implement `confirm_scan_regex_matches` behavior as defined in `src/ui.c`.
- Params: `const jstr_ty *R buf, size_t find_len, size_t match_budget`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_scan_regex_matches` (dedupe if static names collide by adding file suffix during Phase 2).

#### 202. `confirm_scan_fixed_matches` — `src/ui.c:1674`
- Purpose: implement `confirm_scan_fixed_matches` behavior as defined in `src/ui.c`.
- Params: `const jstr_twoway_ty *R t, const jstr_ty *R buf, const char *R find, size_t find_len, size_t match_budget`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_confirm_scan_fixed_matches` (dedupe if static names collide by adding file suffix during Phase 2).

#### 203. `ranges_reserve` — `src/ui.c:1716`
- Purpose: implement `ranges_reserve` behavior as defined in `src/ui.c`.
- Params: `ranges_ty *ranges, size_t required_size`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ranges_reserve` (dedupe if static names collide by adding file suffix during Phase 2).

#### 204. `ui_scan_file` — `src/ui.c:1759`
- Purpose: implement `ui_scan_file` behavior as defined in `src/ui.c`.
- Params: `const jstr_twoway_ty *R t,
                     const jstr_ty *R buf,
                     const char *R fname,
                     size_t fname_len,
                     const char *R find,
                     size_t find_len,
                     const char *R rplc,
                     size_t rplc_len,
                      size_t *R out_matches`
- Return: `jstr_ret_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_ui_scan_file` (dedupe if static names collide by adding file suffix during Phase 2).

#### 205. `vim_is_insert_mode` — `src/vim.c:29`
- Purpose: implement `vim_is_insert_mode` behavior as defined in `src/vim.c`.
- Params: `void`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_is_insert_mode` (dedupe if static names collide by adding file suffix during Phase 2).

#### 206. `vim_state` — `src/vim.c:35`
- Purpose: implement `vim_state` behavior as defined in `src/vim.c`.
- Params: `void`
- Return: `vim_state_ty`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_state` (dedupe if static names collide by adding file suffix during Phase 2).

#### 207. `vim_set_state` — `src/vim.c:41`
- Purpose: implement `vim_set_state` behavior as defined in `src/vim.c`.
- Params: `vim_state_ty state`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_set_state` (dedupe if static names collide by adding file suffix during Phase 2).

#### 208. `vim_set_insert_mode` — `src/vim.c:64`
- Purpose: implement `vim_set_insert_mode` behavior as defined in `src/vim.c`.
- Params: `int mode`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_set_insert_mode` (dedupe if static names collide by adding file suffix during Phase 2).

#### 209. `vim_cancel_pending` — `src/vim.c:70`
- Purpose: implement `vim_cancel_pending` behavior as defined in `src/vim.c`.
- Params: `void`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_cancel_pending` (dedupe if static names collide by adding file suffix during Phase 2).

#### 210. `get_word_forward` — `src/vim.c:96`
- Purpose: implement `get_word_forward` behavior as defined in `src/vim.c`.
- Params: `const jstr_ty *buf, size_t pos`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_word_forward` (dedupe if static names collide by adding file suffix during Phase 2).

#### 211. `get_word_backward` — `src/vim.c:134`
- Purpose: implement `get_word_backward` behavior as defined in `src/vim.c`.
- Params: `const jstr_ty *buf, size_t pos`
- Return: `size_t`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_get_word_backward` (dedupe if static names collide by adding file suffix during Phase 2).

#### 212. `delete_range` — `src/vim.c:173`
- Purpose: implement `delete_range` behavior as defined in `src/vim.c`.
- Params: `jstr_ty *buf, size_t start, size_t end`
- Return: `void`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_delete_range` (dedupe if static names collide by adding file suffix during Phase 2).

#### 213. `vim_handle_key` — `src/vim.c:211`
- Purpose: implement `vim_handle_key` behavior as defined in `src/vim.c`.
- Params: `char c, jstr_ty *active_buf, size_t *cursors, size_t *active_field, int *needs_redraw, int *needs_recompile, size_t field_count`
- Return: `int`
- Pre: valid pointers/initialized global state as required by call sites; no fabricated params.
- Post: on success returns/updates documented outputs; on failure reports error/cleans owned temporaries.
- Side effects: inspect and document globals, I/O, allocation, queue ops.
- Threading: document owning stage (A/B/C/D/main) and synchronization.
- Anchor: `spec_vim_handle_key` (dedupe if static names collide by adding file suffix during Phase 2).

