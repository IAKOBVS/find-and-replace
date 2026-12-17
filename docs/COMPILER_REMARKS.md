# Compiler Remarks Build Output

Generated 2026-11-27 from a temporary, non-default build. No Makefile, `compile` script, or source file was changed.

Compiler: `cc (GCC) 16.2.1 20260810`  
Optimization level: project default `-O2 -march=native`  
Remark flags: `-fopt-info-all`  
Exit status: `0`

Temporary build command:

```sh
repo=/home/james/.local/src/iakobvs-workspace/find-and-replace
tmp=/tmp/far-gcc-remarks
make -C "$repo" CCACHE= BUILD_DIR="$tmp" \
  EXTRA_CFLAGS='-fopt-info-all' "$tmp/find-and-replace"
```

The output below is captured verbatim from stdout/stderr. Make may interleave diagnostics because compiler remarks are written to stderr.

## Raw output

```text
make: Entering directory '/home/james/.local/src/iakobvs-workspace/find-and-replace'
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c -o /tmp/far-gcc-remarks/main.o
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c -o /tmp/far-gcc-remarks/io.o
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c -o /tmp/far-gcc-remarks/traverse.o
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c -o /tmp/far-gcc-remarks/process.o
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c -o /tmp/far-gcc-remarks/terminal.o
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c -o /tmp/far-gcc-remarks/vim.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:94:6: optimized:   Inlining jstr_io_writefile_len_j/272 into io_write_inplace_backup/343 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:88:6: note: Considering inline candidate file_exists/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:88:6: optimized:  Inlining file_exists/342 into io_write_inplace_backup/343.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:132:6: optimized:   Inlining jstr_io_writefilefd_len_j/270 into io_write_inplace_temp/344 (always_inline).
/usr/local/include/jstr/macros.h:897:12: missed:   not inlinable: jstr_internal_verr.constprop/369 -> __errno_location/356, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/369 -> strerror/357, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/369 -> fprintf/359, function body not available
/usr/local/include/jstr/macros.h:902:8: missed:   not inlinable: jstr_internal_verr.constprop/369 -> vfprintf/360, function body not available
/usr/local/include/jstr/macros.h:934:2: missed:   not inlinable: jstr_internal_errdie.constprop/368 -> __builtin_va_start/353, function body not available
/usr/local/include/jstr/macros.h:935:2: missed:   not inlinable: jstr_internal_errdie.constprop/368 -> jstr_internal_verr.constprop/369, function not inlinable
/usr/local/include/jstr/macros.h:936:2: missed:   not inlinable: jstr_internal_errdie.constprop/368 -> /usr/local/include/jstr/builder.h:119:42: __builtin_va_end/354optimized: , function body not available
/usr/local/include/jstr/macros.h:937:2: missed:   not inlinable: jstr_internal_errdie.constprop/368 -> exit/355, function body not available
  Inlining /home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:137:3: jstr_empty/31missed:  into jstr_empty_j/32  not inlinable:  (always_inline).
io_write_inplace_temp/344 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:136:6: missed:   not inlinable: io_write_inplace_temp/344 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:136:6: missed:   not inlinable: io_write_inplace_temp/344 -> rename/352, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:135:3: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:134:6: missed:   not inlinable: io_write_inplace_temp/344 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:134:6: missed:   not inlinable: io_write_inplace_temp/344 -> close/365, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:133:3: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:132:6: missed:   not inlinable: io_write_inplace_temp/344 -> __builtin_expect/346, function body not available
/usr/local/include/jstr/io.h:338:76: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_io_writefilefd_len/366, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:131:3: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:130:6: missed:   not inlinable: io_write_inplace_temp/344 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:129:21: missed:   not inlinable: io_write_inplace_temp/344 -> mkstemp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:128:6: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_stpcpy_len/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:127:12: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_mempcpy/350, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:126:3: missed:   not inlinable: io_write_inplace_temp/344 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:125:6: missed:   not inlinable: io_write_inplace_temp/344 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:94:6: missed:   not inlinable: io_write_inplace_backup/343 -> __builtin_expect/346, function body not available
/usr/local/include/jstr/io.h:384:122: missed:   not inlinable: io_write_inplace_backup/343 -> jstr_io_writefile_len/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:90:6: missed:   not inlinable: io_write_inplace_backup/343 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:90:6: missed:   not inlinable: io_write_inplace_backup/343 -> rename/352, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:89:3: missed:   not inlinable: io_write_inplace_backup/343 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:88:6: missed:   not inlinable: io_write_inplace_backup/343 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:55:9: missed:   not inlinable: io_write_inplace_backup/343 -> access/347, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:87:2: missed:   not inlinable: io_write_inplace_backup/343 -> jstr_strcpy_len/351, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:86:12: missed:   not inlinable: io_write_inplace_backup/343 -> jstr_mempcpy/350, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:85:3: missed:   not inlinable: io_write_inplace_backup/343 -> jstr_internal_errdie.constprop/368, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:84:6: missed:   not inlinable: io_write_inplace_backup/343 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:55:9: missed:   not inlinable: file_exists/342 -> access/347, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:29:6: missed:   not inlinable: xstat/341 -> __builtin_expect/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:29:6: missed:   not inlinable: xstat/341 -> stat/345, function body not available
Unit growth for small function inlining: 146->146 (0%)

Inlined 3 calls, eliminated 2 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:973:3: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:987:3: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1054:3: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1054:3: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:158:3: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:158:3: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:505:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:505:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:507:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:507:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: _3 = strerror (err_2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: ret_7 = fprintf (stderr.0_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", line_5(D), func_6(D), err_2, _3);
/usr/local/include/jstr/macros.h:902:8: missed: statement clobbers memory: ret_11 = vfprintf (stderr.1_8, fmt_9(D), args_10(D));
/usr/local/include/jstr/macros.h:903:5: note: ***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/macros.h:903:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:853:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:853:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:858:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:858:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:941:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:941:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:943:4: optimized: simplified fprintf to __builtin_fputs
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:943:4: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: note: Considering inline candidate traverse_emit/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: missed:   will not early inline: traverse_enqueue/343->traverse_emit/342, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:128:10: optimized:   Inlining jstr_io_ftw/292 into traverse_thread/344 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:157:11: note: Considering inline candidate traverse_emit/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:157:11: missed:   will not early inline: traverse_thread/344->traverse_emit/342, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:147:10: note: Considering inline candidate traverse_emit/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:147:10: missed:   will not early inline: traverse_thread/344->traverse_emit/342, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: note: Considering inline candidate traverse_emit/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: missed:   will not early inline: traverse_thread/344->traverse_emit/342, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: note: Considering inline candidate traverse_emit/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: missed:   will not early inline: traverse_thread/344->traverse_emit/342, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:275:6: optimized:   Inlining jstr_empty_j/32 into vim_handle_key/352 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:229:6: optimized:   Inlining jstr_empty_j/32 into vim_handle_key/352 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:431:29: note: Considering inline candidate get_word_backward/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:431:29: missed:   will not early inline: vim_handle_key/352->get_word_backward/350, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:423:29: note: Considering inline candidate get_word_forward/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:423:29: missed:   will not early inline: vim_handle_key/352->get_word_forward/349, growth 48 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:415:4: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:415:4: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:406:4: /usr/local/include/jstr/builder.h:119:42: optimized:   Inlining jstr_empty/31 into jstr_empty_j/32 (always_inline).
/usr/local/include/jstr/macros.h:934:2: missed: statement clobbers memory: __builtin_va_start (&args, 0);
/usr/local/include/jstr/macros.h:935:2: missed: statement clobbers memory: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", line_1(D), func_2(D), fmt_3(D), &args);
/usr/local/include/jstr/macros.h:936:2: missed: statement clobbers memory: __builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: statement clobbers memory: exit (1);
/usr/local/include/jstr/macros.h:937:2: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: optimized:  Inlining err_exit_code/344 into check_grep_conflicts/345.
/usr/local/include/jstr/builder.h:119:42: optimized:   Inlining jstr_empty/31 into jstr_empty_j/32 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:351:4: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:351:4: optimized:  Inlining err_exit_code/344 into parse_single_flags/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:326:4: note: Considering inline candidate check_grep_conflicts/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:326:4: missed:   will not early inline: parse_single_flags/349->check_grep_conflicts/345, call is cold and code would grow at least by 10
note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:406:4: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:389:3: note: Considering inline candidate vim_cancel_pending/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:389:3: optimized:  Inlining vim_cancel_pending/348 into vim_handle_key/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:384:3: note: Considering inline candidate vim_cancel_pending/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:384:3: optimized:  Inlining vim_cancel_pending/348 into vim_handle_key/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:362:4: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:362:4: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:350:4: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:350:4: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:312:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:312:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:303:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:303:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:294:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:294:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:293:25: note: Considering inline candidate get_word_backward/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:293:25: missed:   will not early inline: vim_handle_key/352->get_word_backward/350, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:285:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:285:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:284:23: note: Considering inline candidate get_word_forward/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:284:23: missed:   will not early inline: vim_handle_key/352->get_word_forward/349, growth 48 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:264:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:264:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:256:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:256:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:248:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:248:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:247:25: note: Considering inline candidate get_word_backward/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:247:25: missed:   will not early inline: vim_handle_key/352->get_word_backward/350, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:238:6: note: Considering inline candidate delete_range/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:238:6: missed:   will not early inline: vim_handle_key/352->delete_range/351, growth 18 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:237:23: note: Considering inline candidate get_word_forward/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:237:23: missed:   will not early inline: vim_handle_key/352->get_word_forward/349, growth 48 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:186:7: missed:   not inlinable: matcher.part.0/365 -> jstr_re_match_len/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:183:7: missed:   not inlinable: matcher/345 -> jstr_re_match_len/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:176:2: missed:   not inlinable: traverse_thread/344 -> pipeline_root_set/347, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:174:4: missed:   not inlinable: traverse_thread/344 -> __atomic_fetch_add_8/356, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:173:7: missed:   not inlinable: traverse_thread/344 -> __builtin_expect/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:173:7: missed:   not inlinable: traverse_thread/344 -> pipeline_work_send/354, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:172:3: missed:   not inlinable: traverse_thread/344 -> memset/353, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:165:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_4/350, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:164:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_4/350, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:163:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_8/349, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:157:11: missed:   not inlinable: traverse_thread/344 -> traverse_emit/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:154:5: missed:   not inlinable: traverse_thread/344 -> memset/353, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:147:10: missed:   not inlinable: traverse_thread/344 -> traverse_emit/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:146:4: missed:   not inlinable: traverse_thread/344 -> memset/353, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: missed:   not inlinable: traverse_thread/344 -> traverse_emit/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: missed:   not inlinable: traverse_thread/344 -> strlen/352, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: missed:   not inlinable: traverse_thread/344 -> traverse_emit/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: missed:   not inlinable: traverse_thread/344 -> strlen/352, function body not available
/usr/local/include/jstr/io.h:1906:198: missed:   not inlinable: traverse_thread/344 -> jstr_io_ftw_len/359, function body not available
/usr/local/include/jstr/io.h:1906:223: missed:   not inlinable: traverse_thread/344 -> strlen/352, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:123:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_8/349, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:122:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_4/350, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:121:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_8/349, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:120:3: missed:   not inlinable: traverse_thread/344 -> __atomic_store_1/348, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:119:3: missed:   not inlinable: traverse_thread/344 -> pipeline_root_set/347, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:116:29: missed:   not inlinable: traverse_thread/344 -> pipeline_cmd_recv/346, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: missed:   not inlinable: traverse_enqueue/343 -> traverse_emit/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:86:6: missed:   not inlinable: traverse_enqueue/343 -> memcmp/358, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:82:21: missed:   not inlinable: traverse_enqueue/343 -> jstr_memrchr/357, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:74:3: missed:   not inlinable: traverse_emit/342 -> free/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:73:3: missed:   not inlinable: traverse_emit/342 -> free/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:66:6: missed:   not inlinable: traverse_emit/342 -> __builtin_expect/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:66:6: missed:   not inlinable: traverse_emit/342 -> pipeline_work_send/354, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:57:3: missed:   not inlinable: traverse_emit/342 -> memcpy/362, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:53:4: missed:   not inlinable: traverse_emit/342 -> __atomic_fetch_add_8/356, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:52:7: missed:   not inlinable: traverse_emit/342 -> __builtin_expect/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:51:23: missed:   not inlinable: traverse_emit/342 -> malloc/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:46:3: missed:   not inlinable: traverse_emit/342 -> __atomic_fetch_add_8/356, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:45:6: missed:   not inlinable: traverse_emit/342 -> __builtin_expect/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:44:22: missed:   not inlinable: traverse_emit/342 -> malloc/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:42:6: missed:   not inlinable: traverse_emit/342 -> __builtin_expect/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:42:6: missed:   not inlinable: traverse_emit/342 -> __atomic_load_1/360, function body not available
optimized:  Inlined matcher.part.0/365 into matcher/345 which now has time 23.045000 and size 25, net change of -7.
Unit growth for small function inlining: 301->294 (-3%)

Inlined 2 calls, eliminated 2 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: note: Considering inline candidate parse_workers_value/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: missed:   will not early inline: preparse_workers/354->parse_workers_value/353, growth 36 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: note: Considering inline candidate parse_workers_value/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: missed:   will not early inline: preparse_workers/354->parse_workers_value/353, growth 36 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: optimized:   Inlining jstr_pushback_j/61 into process_buffer_compute/345 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:246:16: optimized:   Inlining jstr_rplcn_len_exec_j/187 into process_buffer_compute/345 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:241:15: optimized:   Inlining jstr_re_rplcn_backref_len_exec_j/332 into process_buffer_compute/345 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:29:6: missed: statement clobbers memory: _1 = stat (file_6(D), buf_7(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:29:5: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:413:3: note: Considering inline candidate check_grep_conflicts/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:413:3: missed:   will not early inline: parse_long_flag/350->check_grep_conflicts/345, call is cold and code would grow at least by 10
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:402:4: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:402:4: optimized:  Inlining err_exit_code/344 into parse_long_flag/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:389:4: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:389:4: optimized:  Inlining err_exit_code/344 into parse_long_flag/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:517:3: optimized:   Inlining jstr_empty_j/32 into process_mem_job/348 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:506:4: optimized:   Inlining jstr_empty_j/32 into process_mem_job/348 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:498:7: optimized:   Inlining jstr_io_readfile_len_j/284 into process_mem_job/348 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:497:7: optimized:   Inlining jstr_reserve_j/34 into process_mem_job/348 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:496:3: optimized:   Inlining jstr_empty_j/32 into process_mem_job/348 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:502:6: note: Considering inline candidate process_buffer_compute/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:502:6: missed:   will not early inline: process_mem_job/348->process_buffer_compute/345, call is cold and code would grow at least by 53
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:55:9: missed: statement clobbers memory: _1 = access (fname_4(D), 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:55:29: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: optimized:  Inlining err_exit_code/344 into compile_or_die/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:508:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:508:3: optimized:  Inlining err_exit_code/344 into process_stdin_arg/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:492:2: note: Considering inline candidate compile_or_die/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:492:2: missed:   will not early inline: process_stdin_arg/352->compile_or_die/351, call is cold and code would grow at least by 17
/usr/local/include/jstr/builder.h:119:42: optimized:   Inlining jstr_empty/31 into jstr_empty_j/32 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:144:6: missed:   not inlinable: get_word_backward.part.0.isra/360 -> __ctype_b_loc/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:20: missed:   not inlinable: get_word_backward.part.0.isra/360 -> __ctype_b_loc/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:423:29: missed:   not inlinable: vim_handle_key/352 -> get_word_forward/349, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:415:4: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:406:4: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:362:4: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:350:4: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:312:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:303:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:294:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:285:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:284:23: missed:   not inlinable: vim_handle_key/352 -> get_word_forward/349, --param max-inline-insns-auto limit reached
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: vim_handle_key/352 -> __builtin_expect/353, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:264:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:256:6: missed:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:248:6: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:431:3: missed: optimized:   not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
  Inlining jstr_empty_j/32 into /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:238:6: process_stdin_job/347missed:  (always_inline).
  not inlinable: vim_handle_key/352 -> delete_range/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:237:23: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:418:3: vim_handle_key/352optimized:  -> get_word_forward/349, --param max-inline-insns-auto limit reached
  Inlining jstr_empty_j/32/usr/local/include/jstr/builder.h:98:6:  into missed: process_stdin_job/347 (always_inline).
  not inlinable: vim_handle_key/352 -> __builtin_expect/353, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:182:2: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:415:6: optimized:   not inlinable: delete_range/351  Inlining  -> jstr_io_readstdin_j/289memmove/354 into , function body not available
process_stdin_job/347 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:414:2: optimized: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:103:6:   Inlining missed: jstr_empty_j/32 into process_stdin_job/347  not inlinable:  (always_inline).
get_word_forward/349 -> __ctype_b_loc/355, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:431:29: missed:   not inlinable: vim_handle_key/352 -> get_word_backward/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:293:25: missed:   not inlinable: vim_handle_key/352 -> get_word_backward/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:247:25: missed:   not inlinable: vim_handle_key/352 -> get_word_backward/350, --param max-inline-insns-auto limit reached
optimized:  Inlined get_word_backward.part.0.isra/360 into get_word_backward/350 which now has time 232.922433 and size 60, net change of -8.
Unit growth for small function inlining: 651->643 (-2%)

Inlined 6 calls, eliminated 3 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:436:7: note: Considering inline candidate process_buffer_compute/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:436:7: missed:   will not early inline: process_stdin_job/347->process_buffer_compute/345, call is cold and code would grow at least by 53
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:425:7: note: Considering inline candidate grep_scan_to_buf/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:425:7: optimized:  Inlining grep_scan_to_buf/342 into process_stdin_job/347.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:674:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:674:3: optimized:  Inlining err_exit_code/344 into flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:655:2: note: Considering inline candidate compile_or_die/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:655:2: missed:   will not early inline: flush_file_batch/356->compile_or_die/351, call is cold and code would grow at least by 17
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:42:6: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_28, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:44:22: missed: statement clobbers memory: job_34 = malloc (192);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:51:23: missed: statement clobbers memory: _10 = malloc (_9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:57:3: missed: statement clobbers memory: memcpy (_10, path_36(D), path_len_37(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:61:10: missed: not vectorized: more than one data ref in stmt: *job_34.st = *st_44(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:66:6: missed: statement clobbers memory: _17 = pipeline_work_send (job_34);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:53:4: missed: statement clobbers memory: __atomic_fetch_add_8 (_14, 1, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:73:3: missed: statement clobbers memory: free (_23);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:74:3: missed: statement clobbers memory: free (job_34);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:46:3: missed: statement clobbers memory: __atomic_fetch_add_8 (_8, 1, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: node 0xbe322a8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: op template: *job_34.root = root_27(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	stmt 0 *job_34.root = root_27(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	stmt 1 *job_34.mem_file = mem_file_49(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	children 0xbe32348
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: node (external) 0xbe32348 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	{ root_27(D), mem_file_49(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** Analysis succeeded with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: node 0xbe322a8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: op template: *job_34.root = root_27(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	stmt 0 *job_34.root = root_27(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	stmt 1 *job_34.mem_file = mem_file_49(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	children 0xbe32348
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: node (external) 0xbe32348 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: 	{ root_27(D), mem_file_49(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1270:36: note: Considering inline candidate retire_node_alloc/383/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: .
note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1270:36: note: missed: ***** Re-trying analysis with vector mode V4QI
  will not early inline: grep_lines_discard/385->retire_node_alloc/383, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:63:12: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:86:12: missed: statement clobbers memory: p_25 = jstr_mempcpy (&bak, fname_23(D), fname_len_21(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:87:2: missed: statement clobbers memory: jstr_strcpy_len (p_25, _7, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:55:9: missed: statement clobbers memory: _35 = access (&bak, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:90:6: missed: statement clobbers memory: _10 = rename (fname_23(D), &bak);
/usr/local/include/jstr/io.h:384:122: missed: statement clobbers memory: _34 = jstr_io_writefile_len (_33, _32, fname_23(D), 577, _14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:89:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 89, &__PRETTY_FUNCTION__, "Can\'t make a backup file because suffixed filename (%s) already exists.\n", &bak);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:85:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 85, &__PRETTY_FUNCTION__, "Suffix length is too large to create a backup file (%zu >= %zu).\n", _2, 4096);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:85:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:85:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:928:3: note: Considering inline candidate compile_or_die/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:928:3: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:584:29:   will not early inline: note: process_no_files_stdin/359->compile_or_die/351, call is cold and code would grow at least by 17
Considering inline candidate result_alloc/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:584:29: missed:   will not early inline: maybe_send_eos/350->result_alloc/349, call is cold and code would grow at least by 15
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1147:30: note: Considering inline candidate get_terminal_rows/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1147:30: missed:   will not early inline: grep_match_cap/380->get_terminal_rows/363, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:614:2: note: Considering inline candidate maybe_send_eos/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:614:2: missed:   will not early inline: finish_worker/351->maybe_send_eos/350, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:741:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:741:3: optimized:  Inlining err_exit_code/344 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:739:3: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:739:3: optimized:  Inlining flush_file_batch/356 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:735:5: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:735:5: optimized:  Inlining err_exit_code/344 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:722:3: note: Considering inline candidate compile_or_die/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:722:3: missed:   will not early inline: process_target_arg/357->compile_or_die/351, call is cold and code would grow at least by 17
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:721:3: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:721:3: optimized:  Inlining flush_file_batch/356 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:719:3: note: Considering inline candidate batch_add/355.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:719:3: missed:   will not early inline: process_target_arg/357->batch_add/355, call is cold and code would grow at least by 12
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:708:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:708:3: optimized:  Inlining err_exit_code/344 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:706:3: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:706:3: optimized:  Inlining flush_file_batch/356 into process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:251:8: optimized:   Inlining putc_unlocked/8 into term_hide_cursor/356 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:199:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: note: optimized: Considering inline candidate   Inlining grep_collect_file_n/343putc_unlocked/8.
 into term_clear_screen/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:199:2: missed:   will not early inline: grep_collect_file/344->grep_collect_file_n/343, call is cold and code would grow at least by 76
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:182:2: missed: statement clobbers memory: memmove (_9, _8, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:359:2: optimized:   Inlining jstr_empty_j/32 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:349:3: optimized:   Inlining jstr_empty_j/32 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:332:3: optimized:   Inlining jstr_empty_j/32 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:312:6: optimized:   Inlining jstr_io_readfile_len_j/284 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:310:7: optimized:   Inlining jstr_reserve_j/34 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:308:2: optimized:   Inlining jstr_empty_j/32 into process_job/346 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:341:6: note: Considering inline candidate process_buffer_compute/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:341:6: missed:   will not early inline: process_job/346->process_buffer_compute/345, call is cold and code would grow at least by 53
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:326:7: note: Considering inline candidate grep_scan_to_buf/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:326:7: optimized:  Inlining grep_scan_to_buf/342 into process_job/346.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:178:11: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: optimized:   Inlining putc_unlocked/8 into term_home/351 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: note: Considering inline candidate term_home/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed:   will not early inline: term_clear_and_home/352->term_home/351, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: note: Considering inline candidate term_clear_screen/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed:   will not early inline: term_clear_and_home/352->term_clear_screen/350, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: optimized:   Inlining putc_unlocked/8 into term_clear_line_end/353 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:862:7: optimized:   Inlining getchar_unlocked/5 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:815:3: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:792:4: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: optimized:   Inlining jstr_append_len_j/43 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:782:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:781:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:780:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:779:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:778:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:777:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:776:2: optimized:   Inlining jstr_empty_j/32 into run_confirm_mode/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:875:8: note: Considering inline candidate file_filter_pass/347.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:875:8: missed:   will not early inline: run_confirm_mode/358->file_filter_pass/347, call is cold and code would grow at least by 30
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:864:4: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:864:4: optimized:  Inlining cleanup/348 into run_confirm_mode/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:859:4: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:859:4: optimized:  Inlining cleanup/348 into run_confirm_mode/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:854:4: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:854:4: optimized:  Inlining cleanup/348 into run_confirm_mode/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:840:9: note: Considering inline candidate file_filter_pass/347.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:840:9: missed:   will not early inline: run_confirm_mode/358->file_filter_pass/347, call is cold and code would grow at least by 30
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: optimized:   Inlining putc_unlocked/8 into term_clear_down/354 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:127:12: missed: statement clobbers memory: p_23 = jstr_mempcpy (&bak, fname_20(D), fname_len_18(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:128:6: missed: statement clobbers memory: jstr_stpcpy_len (p_23, ".far_tmp_XXXXXX", 15);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:129:21: missed: statement clobbers memory: fd_tmp_26 = mkstemp (&bak);
/usr/local/include/jstr/io.h:338:76: missed: statement clobbers memory: _37 = jstr_io_writefilefd_len (_36, _35, fd_tmp_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:134:6: missed: statement clobbers memory: _11 = close (fd_tmp_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:136:6: missed: statement clobbers memory: _15 = rename (&bak, fname_20(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:137:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 137, &__PRETTY_FUNCTION__, "Can\'t rename temp file (%s) to original file (%s).\n", &bak, fname_20(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:135:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 135, &__PRETTY_FUNCTION__, "Can\'t close temp file (%s).\n", &bak);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:133:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 133, &__PRETTY_FUNCTION__, "Can\'t write replacements to temp file (%s).\n", &bak);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:131:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 131, &__PRETTY_FUNCTION__, "Can\'t make a file (%s) to temporarily write replacements to.\n", &bak);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:126:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c", 126, &__PRETTY_FUNCTION__, "Filename (%s) is too large to create a backup file (%zu >= %zu).\n", fname_20(D), _1, 4096);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:718:4: note: Considering inline candidate maybe_send_eos/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:718:4: missed:   will not early inline: process_thread/352->maybe_send_eos/350/home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:126:3: , growth 6 exceeds --param early-inlining-insns divided by number of calls
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:698:6: ***** Analysis failed with vector mode V4DI
note: Considering inline candidate /home/james/.local/src/iakobvs-workspace/find-and-replace/src/io.c:126:3: process_mem_job/348note: .
***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:698:6: missed:   will not early inline: process_thread/352->process_mem_job/348, call is cold and code would grow at least by 25
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:693:6: note: Considering inline candidate process_stdin_job/347.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:693:6: missed:   will not early inline: process_thread/352->process_stdin_job/347, call is cold and code would grow at least by 39
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:687:6: note: Considering inline candidate process_job/346.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:687:6: missed:   will not early inline: process_thread/352->process_job/346, call is cold and code would grow at least by 85
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:677:31: note: Considering inline candidate result_alloc/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:677:31: missed:   will not early inline: process_thread/352->result_alloc/349, call is cold and code would grow at least by 15
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:674:5: note: Considering inline candidate finish_worker/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:674:5: missed:   will not early inline: process_thread/352->finish_worker/351, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:666:6: note: Considering inline candidate finish_worker/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:666:6: missed:   will not early inline: process_thread/352->finish_worker/351, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: optimized:   Inlining putc_unlocked/8 into term_show_cursor/355 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:82:21: missed: statement clobbers memory: base_17 = jstr_memrchr (_3, 47, _2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:86:6: missed: statement clobbers memory: _9 = memcmp (_8, ".far_tmp_", 9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: missed: statement clobbers memory: _21 = traverse_emit (args_14(D), _3, _2, _10, 0, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: note: ***** Analysis failed with vector mode V16HI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:89:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V16HI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1184:8: optimized:   Inlining fputc_unlocked/7 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1183:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1182:8: optimized:   Inlining fputc_unlocked/7 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1181:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1179:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1178:8: optimized:   Inlining fputc_unlocked/7 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1177:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1176:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1175:8: optimized:   Inlining putc_unlocked/8 into grep_emit_selected/381 (always_inline).
BB 11 is always executed in loop 3
BB 6 is always executed in loop 2
BB 8 is always executed in loop 1
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1082:2: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1082:2: optimized:  Inlining cleanup/348 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1079:3: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1079:3: optimized:  Inlining cleanup/348 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1076:12: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1076:12: optimized:  Inlining err_exit_code/344 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1075:5: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1075:5: optimized:  Inlining cleanup/348 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1070:10: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1070:10: optimized:  Inlining err_exit_code/344 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1069:3: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1069:3: optimized:  Inlining cleanup/348 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1063:5: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1063:5: optimized:  Inlining err_exit_code/344 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1062:5: note: Considering inline candidate cleanup/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1062:5: optimized:  Inlining cleanup/348 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1061:8: note: Considering inline candidate process_no_files_stdin/359.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1061:8: missed:   will not early inline: main/360->process_no_files_stdin/359, call is cold and code would grow at least by 52
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1058:3: note: Considering inline candidate run_confirm_mode/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1058:3: missed:   will not early inline: main/360->run_confirm_mode/358, call is cold and code would grow at least by 403
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1055:3: note: Considering inline candidate err_exit_code/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1055:3: optimized:  Inlining err_exit_code/344 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1051:2: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1051:2: optimized:  Inlining flush_file_batch/356 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1049:3: note: Considering inline candidate process_target_arg/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1049:3: missed:   will not early inline: main/360->process_target_arg/357, call is cold and code would grow at least by 120
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1046:10: note: Considering inline candidate process_stdin_arg/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1046:10: missed:   will not early inline: main/360->process_stdin_arg/352, call is cold and code would grow at least by 24
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1045:4: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1045:4: optimized:  Inlining flush_file_batch/356 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1034:4: note: Considering inline candidate parse_single_flags/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1034:4: missed:   will not early inline: main/360->parse_single_flags/349, call is cold and code would grow at least by 95
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1031:9: note: Considering inline candidate parse_long_flag/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1031:9: missed:   will not early inline: main/360->parse_long_flag/350, call is cold and code would grow at least by 122
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1027:5: note: Considering inline candidate check_grep_conflicts/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1027:5: missed:   will not early inline: main/360->check_grep_conflicts/345, call is cold and code would grow at least by 10
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: note: Considering inline candidate parse_workers_value/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: missed:   will not early inline: main/360->parse_workers_value/353, growth 36 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1013:4: note: Considering inline candidate flush_file_batch/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1013:4: optimized:  Inlining flush_file_batch/356 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1006:2: note: Considering inline candidate preparse_workers/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1006:2: missed:   will not early inline: main/360->preparse_workers/354, call is cold and code would grow at least by 64
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1004:2: note: Considering inline candidate init_defaults/346.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1004:2: optimized:  Inlining init_defaults/346 into main/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:28: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:104:29: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:107:30: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:729:9: optimized:   Inlining putc_unlocked/8 into confirm_render_field/368 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:727:9: optimized:   Inlining putc_unlocked/8 into confirm_render_field/368 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:725:9: optimized:   Inlining putc_unlocked/8 into confirm_render_field/368 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:730:2: note: Considering inline candidate term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:730:2: missed:   will not early inline: confirm_render_field/368->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:183:7: missed: statement clobbers memory: _3 = jstr_re_match_len (&G.include_re, fname_8(D), _2, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:186:7: missed: statement clobbers memory: _12 = jstr_re_match_len (&G.exclude_re, fname_8(D), _11, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:186:6: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:186:6: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:403:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:25: missed: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:25: missed: SLP build failed.
  not inlinable: process_stdin_job.isra/430 -> memset/369, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:408:18: missed:   not inlinable: process_stdin_job.isra/430 -> malloc/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:409:7: missed:   not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/io.h:1107:56: missed:   not inlinable: process_stdin_job.isra/430 -> jstr_io_readstdin/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:415:6: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:104:26: process_stdin_job.isra/430missed:  -> __builtin_expect/359couldn't vectorize loop
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:104:26: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:416:7: missed: missed: not vectorized: latch block not empty.
  not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:421:20: missed:   not inlinable: process_stdin_job.isra/430 -> malloc/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:422:7: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:107:69:   not inlinable: missed: process_stdin_job.isra/430 -> couldn't vectorize loop
__builtin_expect/359/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:107:69: , function body not available
missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:97:1: note: vectorized 0 loops in function.
missed:   not inlinable: process_stdin_job.isra/430 -> grep_scan_to_buf.part.0.isra/428, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:425:7: missed:   not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_stdin_job.isra/430 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:436:7: missed:   not inlinable: process_stdin_job.isra/430 -> process_buffer_compute/345, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:436:7: missed:   not inlinable: process_stdin_job.isra/430 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:107:30: __builtin_expect/359missed: , function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:446:3: failed: evolution of base is not affine.
missed:   not inlinable: process_stdin_job.isra/430 -> jstr_free_j/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:447:3: missed:   not inlinable: process_stdin_job.isra/430 -> free/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:483:2: missed:   not inlinable: process_mem_job.isra/429 -> memset/369, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:490:19: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:104:29: missed: missed:   not inlinable: failed: evolution of base is not affine.
process_mem_job.isra/429 -> malloc/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:491:8: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:98:6: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:28: missed: missed:   not inlinable: failed: evolution of base is not affine.
process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: process_mem_job.isra/429 -> jstr_reserve/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:497:7: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/io.h:803:123: missed:   not inlinable: process_mem_job.isra/429 -> jstr_io_readfile_len/378, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:498:7: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:502:6: missed:   not inlinable: process_mem_job.isra/429 -> process_buffer_compute/345, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:502:6: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:510:7: missed:   not inlinable: process_mem_job.isra/429 -> io_write_inplace_backup/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:510:7: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:513:3: missed:   not inlinable: process_mem_job.isra/429 -> io_write_inplace_temp/374, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_mem_job.isra/429 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:84:8: missed:   not inlinable: grep_scan_to_buf.part.0.isra/428 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:84:8: missed:   not inlinable: grep_scan_to_buf.part.0.isra/428 -> ui_format_grep_line/379, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:75:36: missed:   not inlinable: grep_scan_to_buf.part.0.isra/428 -> jstr_memmem_exec/357, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:69:15: missed:   not inlinable: grep_scan_to_buf.part.0.isra/428 -> jstr_re_search_len/356, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:61:20: missed:   not inlinable: grep_scan_to_buf.part.0.isra/428 -> memchr/354, function body not available
/usr/local/include/jstr/macros.h:897:12: missed:   not inlinable: jstr_internal_verr.constprop/427 -> __errno_location/364, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/427 -> strerror/365, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/427 -> fprintf/367, function body not available
/usr/local/include/jstr/macros.h:902:8: missed:   not inlinable: jstr_internal_verr.constprop/427 -> vfprintf/368, function body not available
/usr/local/include/jstr/macros.h:934:2: missed:   not inlinable: jstr_internal_errdie.constprop/426 -> __builtin_va_start/361, function body not available
/usr/local/include/jstr/macros.h:935:2: missed:   not inlinable: jstr_internal_errdie.constprop/426 -> jstr_internal_verr.constprop/427, function not inlinable
/usr/local/include/jstr/macros.h:936:2: missed:   not inlinable: jstr_internal_errdie.constprop/426 -> __builtin_va_end/362, function body not available
/usr/local/include/jstr/macros.h:937:2: missed:   not inlinable: jstr_internal_errdie.constprop/426 -> exit/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:575:2: missed:   not inlinable: maybe_send_eos.part.0/422 -> __atomic_store_4/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:576:6: missed:   not inlinable: maybe_send_eos.part.0/422 -> __atomic_load_8/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:576:72: missed:   not inlinable: maybe_send_eos.part.0/422 -> pipeline_worker_count/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:578:6: missed:   not inlinable: maybe_send_eos.part.0/422/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:25:  -> note: __atomic_load_8/402, function body not available
***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:579:6: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:25: maybe_send_eos.part.0/422note:  -> __atomic_load_8/402, function body not available
***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:581:6: missed:   not inlinable: maybe_send_eos.part.0/422 -> __atomic_exchange_1/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:583:2: missed:   not inlinable: maybe_send_eos.part.0/422 -> __atomic_store_4/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:584:29: missed:   not inlinable: maybe_send_eos.part.0/422 -> result_alloc/349, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:586:15: missed:   not inlinable: maybe_send_eos.part.0/422 -> __atomic_load_8/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:587:41: missed:   not inlinable: maybe_send_eos.part.0/422 -> pipeline_grep_work_send/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:587:80: missed:   not inlinable: maybe_send_eos.part.0/422 -> pipeline_done_send/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:589:3: missed:   not inlinable: maybe_send_eos.part.0/422 -> jstr_internal_errdie.constprop/426, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:564:3: missed:   not inlinable: result_alloc.part.0/417 -> jstr_internal_errdie.constprop/426, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:791:4: missed:   not inlinable: far_compile/353 -> jstr_memmem_comp/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:787:6: missed:   not inlinable: far_compile/353 -> snprintf/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:785:8: missed:   not inlinable: far_compile/353 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:771:7: missed:   not inlinable: far_compile/353 -> regerror/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:769:9: missed:   not inlinable: far_compile/353 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:768:21: missed:   not inlinable: far_compile/353 -> jstr_re_comp/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:763:5: missed:   not inlinable: far_compile/353 -> jstr_re_free/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:723:2: missed:   not inlinable: process_thread/352 -> free/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:722:3: missed:   not inlinable: process_thread/352 -> jstr_free_j/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:717:4: missed:   not inlinable: process_thread/352 -> __atomic_fetch_add_8/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:716:5: missed:   not inlinable: process_thread/352 -> jstr_internal_errdie.constprop/426, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:714:82: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1120:8:   not inlinable: process_thread/352optimized:  -> pipeline_done_send/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:714:43: missed:   Inlining   not inlinable: putchar_unlocked/9process_thread/352 into  -> grep_print_line/379pipeline_grep_work_send/394 (always_inline).
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:713:4: missed:   not inlinable: process_thread/352 -> free/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:709:7: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1119:9: process_thread/352optimized:  -> jstr_internal_errdie.constprop/426, function not inlinable
  Inlining putc_unlocked/8/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:708:10:  into missed: grep_print_line/379 (always_inline).
  not inlinable: process_thread/352 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:707:23: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1116:9: process_thread/352optimized:  -> malloc/371  Inlining , function body not available
putc_unlocked/8 into grep_print_line/379 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:698:6: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1109:8: process_thread/352optimized:  -> process_mem_job.isra/429  Inlining , --param max-inline-insns-auto limit reached
putc_unlocked/8 into grep_print_line/379 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:693:6: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1108:8:   not inlinable: optimized: process_thread/352 ->   Inlining process_stdin_job.isra/430putc_unlocked/8, --param max-inline-insns-auto limit reached
 into grep_print_line/379 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:687:6: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1107:8: optimized:   not inlinable:   Inlining process_thread/352putc_unlocked/8 ->  into process_job/346grep_print_line/379, --param max-inline-insns-auto limit reached
 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:682:8: missed:   not inlinable: process_thread/352/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1106:8:  -> optimized: __builtin_expect/359, function body not available
  Inlining /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:682:8: putc_unlocked/8missed:  into grep_print_line/379  not inlinable:  (always_inline).
process_thread/352 -> __atomic_load_1/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1105:8: optimized: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:677:31: missed:   Inlining fputc_unlocked/7  not inlinable:  into process_thread/352grep_print_line/379 ->  (always_inline).
result_alloc/349, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:673:5: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1104:8: optimized:   not inlinable: process_thread/352  Inlining  -> putc_unlocked/8__atomic_store_1/392 into , function body not available
grep_print_line/379/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:669:5:  (always_inline).
missed:   not inlinable: process_thread/352 -> spsc_backoff/391/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1102:8: , function body not available
optimized: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:665:9: missed:   Inlining putc_unlocked/8  not inlinable:  into process_thread/352grep_print_line/379 ->  (always_inline).
__atomic_load_1/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:661:28: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1101:8:   not inlinable: optimized: process_thread/352 ->   Inlining pipeline_work_try_recv/389fputc_unlocked/7, function body not available
 into /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:655:4: grep_print_line/379missed:  (always_inline).
  not inlinable: process_thread/352 -> nanosleep/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1100:8: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:651:7: optimized: missed:   Inlining   not inlinable: putc_unlocked/8process_thread/352 into  -> grep_print_line/379pipeline_root_get/385 (always_inline).
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:650:31: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1099:9: process_thread/352optimized:  -> pipeline_root_epoch/388  Inlining , function body not available
putc_unlocked/8/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:647:4:  into missed: grep_print_line/379 (always_inline).
  not inlinable: process_thread/352 -> nanosleep/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:644:8: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1097:8: optimized:   not inlinable: process_thread/352  Inlining  -> putc_unlocked/8pipeline_stopping/386 into , function body not available
grep_print_line/379/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:642:29:  (always_inline).
missed:   not inlinable: process_thread/352 -> pipeline_root_get/385/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1096:9: , function body not available
optimized:   Inlining putc_unlocked/8/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:613:2:  into missed: grep_print_line/379 (always_inline).
  not inlinable: finish_worker/351 -> __atomic_fetch_add_8/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1094:8: optimized:   Inlining /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:573:7: putc_unlocked/8missed:  into grep_print_line/379  not inlinable:  (always_inline).
maybe_send_eos/350 -> __atomic_load_1/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:565:2: missed:   not inlinable: result_alloc/349 -> memset/369, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:563:6: missed:   not inlinable: result_alloc/349 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:562:26: missed:   not inlinable: result_alloc/349 -> calloc/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:560:23: missed:   not inlinable: result_alloc/349 -> pipeline_result_return_try_recv/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:366:3: missed:   not inlinable: process_job/346 -> free/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:365:3: missed:   not inlinable: process_job/346 -> jstr_free_j/375, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:356:3: missed:   not inlinable: process_job/346 -> io_write_inplace_temp/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:353:7: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:353:7: missed:   not inlinable: process_job/346 -> io_write_inplace_backup/373, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:341:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:341:6: missed:   not inlinable: process_job/346 -> process_buffer_compute/345, --param max-inline-insns-auto limit reached
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:326:7: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
missed:   not inlinable: process_job/346 -> grep_scan_to_buf.part.0.isra/428, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:323:7: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:322:20: missed:   not inlinable: process_job/346 -> malloc/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:314:6: missed:   not inlinable: process_job/346 -> jstr_io_isbinary_atleast/372, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:312:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/io.h:803:123: missed:   not inlinable: process_job/346 -> jstr_io_readfile_len/378, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:310:7: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: process_job/346 -> jstr_reserve/377, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:303:7: missed:   not inlinable: process_job/346 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:302:18: missed:   not inlinable: process_job/346 -> malloc/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:296:42: missed:   not inlinable: process_job/346 -> isatty/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:296:18: missed:   not inlinable: process_job/346 -> isatty/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:293:2: missed:   not inlinable: process_job/346 -> memset/369, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: missed:   not inlinable: process_buffer_compute/345 -> jstr_internal_errdie.constprop/426, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: missed:   not inlinable: process_buffer_compute/345 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/builder.h:1069:60: missed:   not inlinable: process_buffer_compute/345 -> jstr_pushback/384, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:247:7: missed:   not inlinable: process_buffer_compute/345 -> __builtin_expect/359, function body not available
BB 13 is always executed in loop 3
/usr/local/include/jstr/replace.h:2094:211: missed: BB 7 is always executed in loop 2
  not inlinable: process_buffer_compute/345BB 10 is always executed in loop 1
 -> jstr_rplcn_len_exec/383, function body not available
loop 3's coldest_outermost_loop is 3, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:243:4: hotter_than_inner_loop is NULL
missed: loop 2's coldest_outermost_loop is 2,   not inlinable: hotter_than_inner_loop is NULL
process_buffer_compute/345 -> loop 1's coldest_outermost_loop is 1, jstr_re_errdie/380hotter_than_inner_loop is NULL
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:242:7: missed:   not inlinable: process_buffer_compute/345 -> __builtin_expect/359, function body not available
/usr/local/include/jstr/regex.h:1661:197: missed:   not inlinable: process_buffer_compute/345 -> jstr_re_rplcn_backref_len_exec/382, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:199:2: missed:   not inlinable: grep_collect_file/344 -> grep_collect_file_n/343, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:153:5: missed:   not inlinable: grep_collect_file_n/343 -> jstr_internal_errdie.constprop/426, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:153:5: missed:   not inlinable: grep_collect_file_n/343 -> __builtin_expect/359, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:152:47: missed:   not inlinable: grep_collect_file_n/343 -> realloc/358, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:141:36: missed:   not inlinable: grep_collect_file_n/343 -> jstr_memmem_exec/357, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:135:15: missed:   not inlinable: grep_collect_file_n/343 -> jstr_re_search_len/356, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:127:20: missed:   not inlinable: grep_collect_file_n/343 -> memchr/354, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:614:2: optimized:  Inlined maybe_send_eos/431 into finish_worker/351 which now has time 35.865600 and size 16, net change of +6.
missed:   not inlinable: maybe_send_eos/350 -> maybe_send_eos.part.0/422, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:718:4: optimized:  Inlined maybe_send_eos/350 into process_thread/352 which now has time 918.563743 and size 195, net change of -6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:666:6: optimized:  Inlined finish_worker/432 into process_thread/352 which now has time 934.437235 and size 205, net change of +10.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:674:5: optimized:  Inlined finish_worker/351 into process_thread/352 which now has time 940.610078 and size 215, net change of -6.
optimized:  Inlined result_alloc.part.0/417 into result_alloc/349 which now has time 35.500000 and size 26, net change of +5.
Unit growth for small function inlining: 1026->1035 (0%)

Inlined 28 calls, eliminated 13 functions

cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c -o /tmp/far-gcc-remarks/procfs.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:110:25: note: considering unrolling loop 3 at BB 14
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:104:26: note: considering unrolling loop 2 at BB 8
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:107:69: note: considering unrolling loop 1 at BB 11
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 11 is always executed in loop 3
BB 14 is always executed in loop 2
BB 4 is always executed in loop 4
BB 4 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is 4
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is 4
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:381:7: missed:   not inlinable: parse_long_flag.isra/452 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:383:7: missed:   not inlinable: parse_long_flag.isra/452 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:384:4: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:386:22: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_re_comp/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:387:7: missed:   not inlinable: parse_long_flag.isra/452 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:388:4: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_re_err/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:389:4: missed:   not inlinable: parse_long_flag.isra/452 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:394:7: missed:   not inlinable: parse_long_flag.isra/452 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:396:7: missed:   not inlinable: parse_long_flag.isra/452 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:397:4: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:399:22: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_re_comp/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:400:7: missed:   not inlinable: parse_long_flag.isra/452 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:401:4: missed:   not inlinable: parse_long_flag.isra/452 -> jstr_re_err/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:402:4: missed:   not inlinable: parse_long_flag.isra/452 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:411:7: missed:   not inlinable: parse_long_flag.isra/452 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:414:7: missed:   not inlinable: parse_long_flag.isra/452 -> isatty/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:414:31: missed:   not inlinable: parse_long_flag.isra/452 -> isatty/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:418:7: missed:   not inlinable: parse_long_flag.isra/452 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:422:7: missed:   not inlinable: parse_long_flag.isra/452 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:423:3: missed:   not inlinable: parse_long_flag.isra/452 -> printf/366, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:424:3: missed:   not inlinable: parse_long_flag.isra/452 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:485:3: missed:   not inlinable: process_stdin_arg.isra/451 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:487:3: missed:   not inlinable: process_stdin_arg.isra/451 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:489:3: missed:   not inlinable: process_stdin_arg.isra/451 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:492:2: missed:   not inlinable: process_stdin_arg.isra/451 -> compile_or_die/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:497:2: missed:   not inlinable: process_stdin_arg.isra/451 -> memset/389, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:503:6: missed:   not inlinable: process_stdin_arg.isra/451 -> pipeline_run/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:503:6: missed:   not inlinable: process_stdin_arg.isra/451 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:505:4: missed:   not inlinable: process_stdin_arg.isra/451 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:507:4: missed:   not inlinable: process_stdin_arg.isra/451 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:508:3: missed:   not inlinable: process_stdin_arg.isra/451 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:228:7: missed:   not inlinable: file_filter_pass.constprop.isra/450 -> jstr_re_match_len/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:225:7: missed:   not inlinable: file_filter_pass.constprop.isra/450 -> jstr_re_match_len/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:221:21: missed:   not inlinable: file_filter_pass.constprop.isra/450 -> jstr_memrchr/393, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:217:7: missed:   not inlinable: file_filter_pass.constprop.isra/450 -> jstr_strstr_len/406, function body not available
/usr/local/include/jstr/macros.h:897:12: missed:   not inlinable: jstr_internal_verr.constprop/449 -> __errno_location/381, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/449 -> strerror/382, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/449 -> fprintf/375, function body not available
/usr/local/include/jstr/macros.h:902:8: missed:   not inlinable: jstr_internal_verr.constprop/449 -> vfprintf/383, function body not available
/usr/local/include/jstr/macros.h:934:2: missed:   not inlinable: jstr_internal_errdie.constprop/448 -> __builtin_va_start/379, function body not available
/usr/local/include/jstr/macros.h:935:2: missed:   not inlinable: jstr_internal_errdie.constprop/448 -> jstr_internal_verr.constprop/449, function not inlinable
/usr/local/include/jstr/macros.h:936:2: missed:   not inlinable: jstr_internal_errdie.constprop/448 -> __builtin_va_end/380, function body not available
/usr/local/include/jstr/macros.h:937:2: missed:   not inlinable: jstr_internal_errdie.constprop/448 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:655:2: missed:   not inlinable: flush_file_batch.part.0/417 -> compile_or_die/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:660:2: missed:   not inlinable: flush_file_batch.part.0/417 -> memset/389, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:668:26: missed:   not inlinable: flush_file_batch.part.0/417 -> pipeline_run/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:669:6: missed:   not inlinable: flush_file_batch.part.0/417 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:671:4: missed:   not inlinable: flush_file_batch.part.0/417 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:673:4: missed:   not inlinable: flush_file_batch.part.0/417 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:674:3: missed:   not inlinable: flush_file_batch.part.0/417 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:158:3: missed:   not inlinable: check_grep_conflicts.part.0/410 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: missed:   not inlinable: check_grep_conflicts.part.0/410 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed:   not inlinable: main/360 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed:   not inlinable: main/360 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed:   not inlinable: main/360 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1074:8: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1074:8: missed:   not inlinable: main/360 -> pipeline_ui_finish/377, function body not available
/usr/local/include/jstr/macros.h:899:8: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1073:49: missed: missed:   not inlinable: main/360 -> isatty/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1073:25: missed: statement clobbers memory:   not inlinable: _3 = strerror (err_2);
main/360 -> isatty/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: /usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: main/360 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1068:3: missed: statement clobbers memory: ret_7 = fprintf (stderr.1_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", line_5(D), func_6(D), err_2, _3);
  not inlinable: main/360 -> fprintf/375/usr/local/include/jstr/macros.h:902:8: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1067:6: missed: statement clobbers memory: ret_10 = vfprintf (stderr.2_8, "%s", args_9(D));
  not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1063:5: missed:   not inlinable: main/360 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed:   not inlinable: main/360 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1061:8: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/macros.h:903:5: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1058:3: note: missed: ***** Analysis failed with vector mode V8SI
  not inlinable: main/360/usr/local/include/jstr/macros.h:903:5:  -> note: run_confirm_mode/358, --param max-inline-insns-auto limit reached
***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1055:3: missed:   not inlinable: main/360 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1054:3: missed:   not inlinable: main/360 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1053:6: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1053:6: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1053:6: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1052:2: missed:   not inlinable: main/360 -> free/372, function body not available
missed:   not inlinable: main/360 -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1049:3: missed:   not inlinable: main/360 -> process_target_arg/357, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1046:10: missed:   not inlinable: main/360 -> process_stdin_arg.isra/451, --param max-inline-insns-auto limit reached
missed:   not inlinable: main/360 -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1034:4: missed:   not inlinable: main/360 -> parse_single_flags/349, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1031:9: missed:   not inlinable: main/360 -> parse_long_flag.isra/452, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1027:5: missed:   not inlinable: main/360 -> check_grep_conflicts/345, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1024:25: missed:   not inlinable: main/360 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: missed:   not inlinable: main/360 -> pipeline_set_workers/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: missed:   not inlinable: main/360 -> parse_workers_value/353, --param max-inline-insns-auto limit reached
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:48:   not inlinable: main/360missed:  -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1008:3: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: main/360missed:  -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1007:6: missed: statement clobbers memory: _12 = strlen (_11);
  not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1007:6: missed:   not inlinable: main/360/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:152:26:  -> missed: pipeline_start/368failed: evolution of base is not affine.
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:154:5: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1003:15: missed:   not inlinable: statement clobbers memory: main/360memset (&st, 0, 144);
 -> jstr_unescape_p/367, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:996:15: missed:   not inlinable: main/360 -> jstr_unescape_p/367, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:987:3: missed:   not inlinable: main/360 -> __builtin_fputs/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:984:4: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:117:6:   not inlinable: missed: main/360 -> couldn't vectorize loop
printf/366, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:117:6: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:983:41: missed: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
  not inlinable: main/360 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:173:6: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:983:8: missed: missed: couldn't vectorize loop
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:173:6: main/360missed:  -> not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:979:8: missed:   not inlinable: main/360 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:976:6: missed:   not inlinable: main/360 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:973:3: missed:   not inlinable: main/360 -> __builtin_fputs/363, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:972:6: missed:   not inlinable: main/360 -> __builtin_expect/361/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:137:25: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:943:4: couldn't vectorize loop
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: missed:   not inlinable: statement clobbers memory: process_no_files_stdin/359_12 = strlen (_11);
 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:941:4: missed:   not inlinable: process_no_files_stdin/359 -> __builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:939:6: missed:   not inlinable: process_no_files_stdin/359 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:939:6: missed:   not inlinable: process_no_files_stdin/359 -> pipeline_run/390/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:151:25: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:933:2: couldn't vectorize loop
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:154:5: missed:   not inlinable: statement clobbers memory: process_no_files_stdin/359memset (&st, 0, 144);
 -> memset/389/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:112:1: , function body not available
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:928:3: vectorized 0 loops in function.
missed:   not inlinable: process_no_files_stdin/359 -> compile_or_die/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:922:3: missed:   not inlinable: process_no_files_stdin/359 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:921:6: missed:   not inlinable: process_no_files_stdin/359 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:920:3: missed:   not inlinable: process_no_files_stdin/359 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:152:26: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:919:45: missed: missed: failed: evolution of base is not affine.
  not inlinable: process_no_files_stdin/359/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:154:5:  -> missed: __builtin_expect/361, function body not available
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:919:6: memset (&st, 0, 144);
missed:   not inlinable: process_no_files_stdin/359 -> __builtin_expect/361/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:48: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:891:3: failed: evolution of base is not affine.
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11:   not inlinable: missed: run_confirm_mode/358 -> free/372statement clobbers memory: , function body not available
_12 = strlen (_11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:889:5: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:888:8: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:888:8: missed:   not inlinable: run_confirm_mode/358 -> pipeline_run/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:882:4: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:116:29: run_confirm_mode/358missed:  -> memset/389, function body not available
statement clobbers memory: root_43 = pipeline_cmd_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:119:3: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:875:8: statement clobbers memory: missed: pipeline_root_set (root_43);
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:120:3: run_confirm_mode/358missed:  -> file_filter_pass.constprop.isra/450, --param max-inline-insns-auto limit reached
statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_45, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:871:3: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:121:3: missed: missed:   not inlinable: statement clobbers memory: run_confirm_mode/358__atomic_store_8 (__atomic_store_ptr_47, 0, 0);
 -> jstr_internal_errdie.constprop/448/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:122:3: , function not inlinable
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:871:3: statement clobbers memory: missed: __atomic_store_4 (__atomic_store_ptr_49, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:123:3:   not inlinable: missed: run_confirm_mode/358 -> statement clobbers memory: __builtin_expect/361__atomic_store_8 (__atomic_store_ptr_51, 0, 0);
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:871:3: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:870:44: missed:   not inlinable: run_confirm_mode/358 -> malloc/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:154:5: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:865:4: missed: missed:   not inlinable: statement clobbers memory: run_confirm_mode/358memset (&st, 0, 144);
 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed:   not inlinable: run_confirm_mode/358/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:157:11:  -> missed: pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:863:10: statement clobbers memory: missed: ret_59 = traverse_emit (root_43, _22, _21, &st, 2, file_54);
  not inlinable: run_confirm_mode/358 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:146:4: fwrite_unlocked/400missed: , function body not available
statement clobbers memory: memset (&st, 0, 144);
/usr/include/bits/stdio.h:75:10: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:147:10: missed: missed:   not inlinable: run_confirm_mode/358statement clobbers memory:  -> ret_65 = traverse_emit (root_43, 0B, 0, &st, 1, 0B);
__uflow/405, function body not available
/usr/include/bits/stdio.h:75:10: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:860:4: missed: missed:   not inlinable: statement clobbers memory: run_confirm_mode/358_12 = strlen (_11);
 -> exit/374/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:139:11: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: ret_69 = traverse_emit (root_43, _11, _12, _10, 0, 0B);
  not inlinable: run_confirm_mode/358 -> pipeline_shutdown/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:858:4: missed: missed: statement clobbers memory:   not inlinable: _7 = strlen (_6);
run_confirm_mode/358 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:134:10: __builtin_fwrite/373missed: , function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:857:7: statement clobbers memory: missed: ret_72 = traverse_emit (root_43, _6, _7, _5, 0, 0B);
  not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/io.h:1906:223: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:857:7: missed: missed: statement clobbers memory:   not inlinable: _87 = strlen (_4);
run_confirm_mode/358 -> /usr/local/include/jstr/io.h:1906:198: fflush/401missed: , function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:855:4: missed: statement clobbers memory: _89 = jstr_io_ftw_len (_4, _88, traverse_enqueue, root_43, 34, iftmp.5_36, 0B);
  not inlinable: run_confirm_mode/358 -> exit/374/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:163:3: , function body not available
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_47, prephitmp_107, 3);
  not inlinable: run_confirm_mode/358/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:164:3:  -> missed: pipeline_shutdown/408, function body not available
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:853:4: __atomic_store_4 (__atomic_store_ptr_74, 1, 3);
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:165:3: missed:   not inlinable: run_confirm_mode/358statement clobbers memory:  -> __atomic_store_4 (__atomic_store_ptr_49, prephitmp_111, 3);
__builtin_fwrite/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:852:7: missed:   not inlinable: run_confirm_mode/358/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:172:3:  -> missed: __builtin_expect/361, function body not available
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:852:7: memset (_27, 0, 144);
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:173:7:   not inlinable: missed: run_confirm_mode/358 -> statement clobbers memory: fwrite_unlocked/400_29 = pipeline_work_send (_28);
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:174:4: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:848:10: missed: missed: statement clobbers memory:   not inlinable: __atomic_fetch_add_8 (__atomic_store_ptr_38, 1, 0);
run_confirm_mode/358 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:176:2: fwrite_unlocked/400missed: , function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:843:4: statement clobbers memory: missed: pipeline_root_set (0B);
  not inlinable: run_confirm_mode/358 -> ui_scan_file/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:840:9: missed:   not inlinable: run_confirm_mode/358 -> file_filter_pass.constprop.isra/450, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:823:17: missed:   not inlinable: run_confirm_mode/358 -> jstr_unescape_p/367, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:820:17: missed:   not inlinable: run_confirm_mode/358 -> jstr_unescape_p/367, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:817:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:817:3: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:817:3: missed:   not inlinable: run_confirm_mode/358 -> confirm_interactive_loop/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:815:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:815:3: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:792:4: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:792:4: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: missed:   not inlinable: run_confirm_mode/358 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: missed:   not inlinable: run_confirm_mode/358 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: missed:   not inlinable: run_confirm_mode/358 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: run_confirm_mode/358 -> jstr_append_len/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: missed:   not inlinable: run_confirm_mode/358 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:784:30: missed:   not inlinable: run_confirm_mode/358 -> isatty/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:784:6: missed:   not inlinable: run_confirm_mode/358 -> isatty/376, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: run_confirm_mode/358note:  -> __builtin_expect/361***** Analysis failed with vector mode V4DI
, function body not available
/usr/local/include/jstr/builder.h:98:6: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: missed: note:   not inlinable: ***** The result for vector mode V32QI would be the same
run_confirm_mode/358 -> __builtin_expect/361, function body not available
/usr/local/include/jstr/builder.h:98:6: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: note:   not inlinable: run_confirm_mode/358***** Re-trying analysis with vector mode V16QI
 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:774:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:773:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:772:3: missed:   not inlinable: run_confirm_mode/358 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:771:6: missed:   not inlinable: run_confirm_mode/358 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:741:3: missed:   not inlinable: process_target_arg/357 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:740:3: missed:   not inlinable: process_target_arg/357 -> fprintf/375, function body not available
missed:   not inlinable: process_target_arg/357 -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:735:5: missed:   not inlinable: process_target_arg/357 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:734:5: missed:   not inlinable: process_target_arg/357 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:733:8: missed:   not inlinable: process_target_arg/357 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:733:8: missed:   not inlinable: process_target_arg/357 -> pipeline_run/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:728:4: missed:   not inlinable: process_target_arg/357 -> memset/389, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:722:3: missed:   not inlinable: process_target_arg/357 -> compile_or_die/351, --param max-inline-insns-auto limit reached
missed:   not inlinable: process_target_arg/357 -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:716:8: missed:   not inlinable: process_target_arg/357 -> jstr_re_match_len/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:713:24: missed:   not inlinable: process_target_arg/357 -> jstr_memrchr/393, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:711:28: missed:   not inlinable: process_target_arg/357 -> strlen/371, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:708:3: missed:   not inlinable: process_target_arg/357 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:707:3: missed:   not inlinable: process_target_arg/357 -> fprintf/375, function body not available
missed:   not inlinable: process_target_arg/357 -> flush_file_batch.part.0/417, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:705:6: missed:   not inlinable: process_target_arg/357 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:704:12: missed:   not inlinable: process_target_arg/357 -> xstat/392, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:622:4: missed:   not inlinable: batch_add/355 -> jstr_internal_errdie.constprop/448, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:621:7: missed:   not inlinable: batch_add/355 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:620:53: missed:   not inlinable: batch_add/355 -> realloc/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: missed:   not inlinable: preparse_workers/354 -> pipeline_set_workers/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: missed:   not inlinable: preparse_workers/354 -> parse_workers_value/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:590:15: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: missed: note:   not inlinable: ***** Analysis failed with vector mode V16QI
preparse_workers/354 -> strncmp/378, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: note:   not inlinable: preparse_workers/354***** Re-trying analysis with vector mode V8QI
 -> pipeline_set_workers/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: missed:   not inlinable: preparse_workers/354 -> parse_workers_value/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:587:5: missed:   not inlinable: preparse_workers/354 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:586:5: missed:   not inlinable: preparse_workers/354 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:584:8: missed:   not inlinable: preparse_workers/354 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:580:37: missed:   not inlinable: preparse_workers/354 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:580:8: missed:   not inlinable: preparse_workers/354 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:578:8: missed:   not inlinable: preparse_workers/354 -> strcmp/364, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:550:3: missed:   not inlinable: parse_workers_value/353 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:549:3: missed:   not inlinable: parse_workers_value/353 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:547:26: missed:   not inlinable: parse_workers_value/353 -> strtoul/384, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:545:2: missed:   not inlinable: parse_workers_value/353 -> __errno_location/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:543:3: missed:   not inlinable: parse_workers_value/353 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:542:3: missed:   not inlinable: parse_workers_value/353 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: missed:   not inlinable: compile_or_die/351 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:455:3: missed:   not inlinable: compile_or_die/351 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:454:6: missed:   not inlinable: compile_or_die/351 -> far_compile/391, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:351:4: missed:   not inlinable: parse_single_flags/349 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:350:4: missed:   not inlinable: parse_single_flags/349 -> fprintf/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:348:4: missed:   not inlinable: parse_single_flags/349 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:347:4: missed:   not inlinable: parse_single_flags/349 -> printf/366, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:333:4: missed:   not inlinable: parse_single_flags/349 -> exit/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:332:4: missed:   not inlinable: parse_single_flags/349 -> printf/366, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:157:6: missed:   not inlinable: check_grep_conflicts/345 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:157:6: missed:   not inlinable: check_grep_conflicts/345 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:157:6: missed:   not inlinable: check_grep_conflicts/345 -> __builtin_expect/361, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:719:3: optimized: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18:  Inlined note: batch_add/355 into ***** Analysis failed with vector mode V8QI
process_target_arg/357 which now has time 68.943644 and size 158, net change of -19.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1006:2: optimized:  Inlined preparse_workers/354 into main/360 which now has time 1074.156229 and size 355, net change of -7.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1061:8: optimized:  Inlined process_no_files_stdin/359 into main/360 which now has time 1081.247543 and size 422, net change of -16.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:326:4: optimized:  Inlined check_grep_conflicts/453 into parse_single_flags/349 which now has time 96.718720 and size 111, net change of +10.
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:170:18: note:   not inlinable: check_grep_conflicts/345***** Analysis failed with vector mode V4QI
 -> check_grep_conflicts.part.0/410, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:413:3: optimized:  Inlined check_grep_conflicts/454 into parse_long_flag.isra/452 which now has time 61.218812 and size 156, net change of +10.
Unit growth for small function inlining: 1604->1582 (-2%)
BB 11 is always executed in loop 3
BB 16 is always executed in loop 2
BB 4 is always executed in loop 4
BB 4 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is 4
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:281:8: loop 2's coldest_outermost_loop is 1, 
Inlined 55 calls, eliminated 16 functions

optimized: hotter_than_inner_loop is 4
  Inlining putchar_unlocked/9 into term_move_cursor/357 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:279:8: optimized:   Inlining putchar_unlocked/9 into term_move_cursor/357 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:277:8: optimized:   Inlining putc_unlocked/8 into term_move_cursor/357 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:971:8: optimized:   Inlining putchar_unlocked/9 into render_tui_header_and_stats/375 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:969:8: optimized:   Inlining putc_unlocked/8 into render_tui_header_and_stats/375 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:968:9: optimized:   Inlining putchar_unlocked/9 into render_tui_header_and_stats/375 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:964:9: optimized:   Inlining putchar_unlocked/9 into render_tui_header_and_stats/375 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:958:8: optimized:   Inlining putchar_unlocked/9 into render_tui_header_and_stats/375 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:970:2: note: Considering inline candidate term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:970:2: missed:   will not early inline: render_tui_header_and_stats/375->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:957:2: note: Considering inline candidate term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:957:2: missed:   will not early inline: render_tui_header_and_stats/375->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:952:2: note: Considering inline candidate term_move_cursor/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:952:2: missed:   will not early inline: render_tui_header_and_stats/375->term_move_cursor/357, call is cold and code would grow at least by 47
/usr/local/include/jstr/macros.h:934:2: missed: statement clobbers memory: __builtin_va_start (&args, 0);
/usr/local/include/jstr/macros.h:935:2: missed: statement clobbers memory: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", line_1(D), func_2(D), "%s", &args);
/usr/local/include/jstr/macros.h:936:2: missed: statement clobbers memory: __builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: statement clobbers memory: exit (1);
/usr/local/include/jstr/macros.h:937:2: note: ***** Analysis failed with vector mode VOID
BB 7 is always executed in loop 4
BB 9 is always executed in loop 5
BB 5 is always executed in loop 6
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:145:21: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:148:22: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:20: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:828:7: optimized: Condition chain with 5 BBs transformed into a switch statement.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:761:5: optimized: Condition chain with 10 BBs transformed into a switch statement.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:547:26: missed: statement clobbers memory: v_13 = strtoul (s_9(D), &end, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:874:9: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:549:3: note: missed: Considering inline candidate confirm_read_key/369statement clobbers memory: .
fprintf (stderr.31_7, "%s: invalid worker count \'%s\'.\n", prog_15(D), s_9(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:550:3: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:874:9: statement clobbers memory: missed: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:542:3:   will not early inline: missed: confirm_read_key_timeout/370->confirm_read_key/369statement clobbers memory: , call is cold and code would grow at least by 130
fprintf (stderr.28_2, "%s: invalid worker count \'%s\'.\n", prog_15(D), iftmp.27_8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:543:3: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:560:23: missed: statement clobbers memory: res_8 = pipeline_result_return_try_recv (worker_6(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:562:26: missed: statement clobbers memory: res_10 = calloc (1, 232);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:565:2: missed: statement clobbers memory: memset (_14, 0, 224);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:564:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 564, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:564:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:564:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Analysis failed with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:539:1: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:152:26: note: considering unrolling loop 2 at BB 16
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:138:35: note: considering unrolling loop 3 at BB 11
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:116:29: note: considering unrolling loop 4 at BB 4
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:145:18: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:145:18: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/traverse.c:117:6: note: considering unrolling loop 1 at BB 3
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1351:2: note: Considering inline candidate grep_lines_reserve/386.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1351:2: missed:   will not early inline: grep_lines_append_batch/388->grep_lines_reserve/386, call is cold and code would grow at least by 13
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1430:17: note: Considering inline candidate grep_dup/389.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1430:17: missed:   will not early inline: grep_send_cfg/390->grep_dup/389, growth 17 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1428:17: note: Considering inline candidate grep_dup/389.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1428:17: missed:   will not early inline: grep_send_cfg/390->grep_dup/389, growth 17 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1426:15: note: Considering inline candidate grep_dup/389.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1426:15: missed:   will not early inline: grep_send_cfg/390->grep_dup/389, growth 17 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1424:14: note: Considering inline candidate grep_dup/389.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1424:14: missed:   will not early inline: grep_send_cfg/390->grep_dup/389, growth 17 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:148:65: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:148:65: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:587:41: missed: statement clobbers memory: send_ret_17 = pipeline_grep_work_send (worker_13(D), eos_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:319:6: optimized:   Inlining putc_unlocked/8 into setup_terminal/358 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:326:3: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:326:3: optimized:  Inlining restore_terminal/348 into setup_terminal/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:324:2: note: Considering inline candidate term_hide_cursor/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:324:2: missed:   will not early inline: setup_terminal/358->term_hide_cursor/356, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:323:2: note: Considering inline candidate term_clear_and_home/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:323:2: optimized:  Inlining term_clear_and_home/352 into setup_terminal/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:320:3: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:320:3: optimized:  Inlining restore_terminal/348 into setup_terminal/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:575:2: missed: statement clobbers memory: __atomic_store_4 (__atomic_store_ptr_2, 2, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:576:6: missed: statement clobbers memory: _4 = __atomic_load_8 (__atomic_load_ptr_3, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:576:72: missed: statement clobbers memory: _5 = pipeline_worker_count ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:578:6: missed: statement clobbers memory: _7 = __atomic_load_8 (__atomic_load_ptr_6, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:579:6: missed: statement clobbers memory: _9 = __atomic_load_8 (__atomic_load_ptr_8, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:581:6: missed: statement clobbers memory: _11 = __atomic_exchange_1 (__atomic_exchange_ptr_10, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:583:2: missed: statement clobbers memory: __atomic_store_4 (__atomic_store_ptr_2, 3, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:584:29: missed: statement clobbers memory: eos_14 = result_alloc (worker_13(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:586:15: missed: statement clobbers memory: _15 = __atomic_load_8 (__atomic_load_ptr_8, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:587:80: missed: statement clobbers memory: send_ret_18 = pipeline_done_send (worker_13(D), eos_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:587:41: missed: statement clobbers memory: send_ret_17 = pipeline_grep_work_send (worker_13(D), eos_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:589:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 589, &__PRETTY_FUNCTION__, "%s", "Can\'t publish root EOS.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:589:3: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:589:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:17: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:17: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:135:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:145:21: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:148:22: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:20: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:83:2: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:83:2: optimized:  Inlining restore_terminal/348 into handle_signal/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: optimized:   Inlining jstr_assign_len_j/58 into jstr_unescape_copy/367 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:693:2: optimized:   Inlining jstr_empty_j/32 into jstr_unescape_copy/367 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:139:11: note: ***** Analysis failed with vector mode V4QI
BB 9 is always executed in loop 4
BB 11 is always executed in loop 5
BB 7 is always executed in loop 6
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:454:6: missed: statement clobbers memory: _1 = far_compile (t_4(D), find_5(D), find_len_6(D), rplc_7(D), rplc_len_8(D), 0, &err_buf, 256);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:455:3: missed: statement clobbers memory: fprintf (stderr.39_2, "find-and-replace error: %s\n", &err_buf);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: missed: statement clobbers memory: exit (_15);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:456:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: optimized:   Inlining jstr_reserve_j/34 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1815:5: optimized:   Inlining jstr_empty_j/32 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1688:12: optimized:   Inlining putchar_unlocked/9 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1685:12: optimized:   Inlining putc_unlocked/8 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: optimized:   Inlining putc_unlocked/8 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1681:12: optimized:   Inlining putc_unlocked/8 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1675:10: optimized:   Inlining putchar_unlocked/9 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1673:10: optimized:   Inlining putc_unlocked/8 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1666:10: optimized:   Inlining putchar_unlocked/9 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1651:11: optimized:   Inlining putchar_unlocked/9 into grep_interactive_loop/391 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1856:2: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1856:2: optimized:  Inlining restore_terminal/348 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1853:17: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1853:17: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1843:31: note: Considering inline candidate grep_field_buf/377.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1843:31: optimized:  Inlining grep_field_buf/377 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1838:10: note: Considering inline candidate grep_field_affects_recompile/378.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1838:10: optimized:  Inlining grep_field_affects_recompile/378 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1818:9: note: Considering inline candidate grep_field_affects_recompile/378.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1818:9: optimized:  Inlining grep_field_affects_recompile/378 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1807:9: note: Considering inline candidate grep_field_affects_recompile/378.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1807:9: optimized:  Inlining grep_field_affects_recompile/378 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1795:4: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1795:4: optimized:  Inlining restore_terminal/348 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1781:9: note: Considering inline candidate grep_field_affects_recompile/378.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1781:9: optimized:  Inlining grep_field_affects_recompile/378 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1719:5: note: Considering inline candidate grep_emit_selected/381.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1719:5: missed:   will not early inline: grep_interactive_loop/391->grep_emit_selected/381, call is cold and code would grow at least by 191
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1718:5: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1718:5: optimized:  Inlining restore_terminal/348 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1712:25: note: Considering inline candidate grep_field_buf/377.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1712:25: optimized:  Inlining grep_field_buf/377 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1708:24: note: Considering inline candidate confirm_read_key_timeout/370.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1708:24: missed:   will not early inline: grep_interactive_loop/391->confirm_read_key_timeout/370/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:148:65: , call is cold and code would grow at least by 13
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1698:4: note: Considering inline candidate term_show_cursor/355.
considering unrolling loop 5 at BB 17
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1698:4: missed:   will not early inline: considering unrolling loop with constant number of iterations
grep_interactive_loop/391->term_show_cursor/355considering unrolling loop with runtime-computable number of iterations
, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1697:4: note: Considering inline candidate term_move_cursor/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1697:4: missed:   will not early inline: grep_interactive_loop/391->term_move_cursor/357, call is cold and code would grow at least by 47
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1691:4: note: Considering inline candidate term_clear_down/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1691:4: missed:   will not early inline: grep_interactive_loop/391->term_clear_down/354, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:145:18: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1686:5: note: note: Considering inline candidate considering unrolling loop 7 at BB 13
term_clear_line_end/353.
considering unrolling loop with constant number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1686:5: missed: considering unrolling loop with runtime-computable number of iterations
  will not early inline: grep_interactive_loop/391->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1678:26: note: Considering inline candidate grep_field_buf/377.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1678:26: optimized: note:  Inlining grep_field_buf/377 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1674:4: note: Considering inline candidate Considering inline candidate term_clear_line_end/353procfs_iter_next/13.
.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1674:4: missed:   will not early inline: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: grep_interactive_loop/391/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:142:17: missed: ->note: term_clear_line_end/353, call is cold and code would grow at least by 23
  will not early inline: considering unrolling loop 6 at BB 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1665:4: procfs_mem_available/14note: ->Considering inline candidate procfs_iter_next/13considering unrolling loop with constant number of iterations
term_clear_line_end/353, call is cold and code would grow at least by 38
.
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:137:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1665:4: note: missed: Considering inline candidate   will not early inline: procfs_iter_init/12grep_interactive_loop/391.
->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:137:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1658:4: optimized: note:  Inlining Considering inline candidate procfs_iter_init/12term_move_cursor/357 into .
procfs_mem_available/14.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1658:4: missed:   will not early inline: grep_interactive_loop/391->term_move_cursor/357, call is cold and code would grow at least by 47
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1654:4: note: Considering inline candidate term_clear_down/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1654:4: missed:   will not early inline: grep_interactive_loop/391->term_clear_down/354, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1650:5: note: Considering inline candidate term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1650:5: missed:   will not early inline: grep_interactive_loop/391->term_clear_line_end/353, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1645:5: note: Considering inline candidate grep_print_line/379.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1645:5: missed:   will not early inline: grep_interactive_loop/391->grep_print_line/379, call is cold and code would grow at least by 321
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1639:12: note: Considering inline candidate get_terminal_cols/359.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1639:12: missed:   will not early inline: grep_interactive_loop/391->get_terminal_cols/359, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1627:32: note: Considering inline candidate get_terminal_rows/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1627:32: missed:   will not early inline: grep_interactive_loop/391->get_terminal_rows/363, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1620:5: note: Considering inline candidate grep_send_cfg/390.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1620:5: missed:   will not early inline: grep_interactive_loop/391->grep_send_cfg/390, call is cold and code would grow at least by 62
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1622:57: note: Considering inline candidate grep_match_cap/380.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1622:57: optimized:  Inlining grep_match_cap/380 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1614:5: note: Considering inline candidate grep_lines_discard/385.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1614:5: missed:   will not early inline: grep_interactive_loop/391->grep_lines_discard/385, growth 31 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1610:44: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1610:44: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1607:5: note: Considering inline candidate term_home/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1607:5: missed:   will not early inline: grep_interactive_loop/391->term_home/351, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1604:5: note: Considering inline candidate term_clear_and_home/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1604:5: optimized:  Inlining term_clear_and_home/352 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1602:18: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1602:18: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1597:42: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1597:42: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1590:24: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1590:24: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1586:4: note: Considering inline candidate grep_emit_selected/381.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1586:4: missed:   will not early inline: grep_interactive_loop/391->grep_emit_selected/381, call is cold and code would grow at least by 191
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1585:4: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1585:4: optimized:  Inlining restore_terminal/348 into grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1573:8: note: Considering inline candidate grep_now_us/372.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1573:8: missed:   will not early inline: grep_interactive_loop/391->grep_now_us/372, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1572:4: note: Considering inline candidate grep_msg_release/387.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1572:4: missed:   will not early inline: grep_interactive_loop/391->grep_msg_release/387, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1564:5: note: Considering inline candidate grep_msg_release/387.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1564:5: missed:   will not early inline: grep_interactive_loop/391->grep_msg_release/387, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1561:5: note: Considering inline candidate grep_lines_append_batch/388.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1561:5: missed:   will not early inline: grep_interactive_loop/391->grep_lines_append_batch/388, growth 9 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1557:5: note: Considering inline candidate grep_msg_release/387.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1557:5: missed:   will not early inline: grep_interactive_loop/391->grep_msg_release/387, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1529:34: note: Considering inline candidate grep_now_us/372.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1529:34: missed:   will not early inline: grep_interactive_loop/391->grep_now_us/372, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1504:9: note: Considering inline candidate grep_retire_flush/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1504:9: missed:   will not early inline: grep_interactive_loop/391->grep_retire_flush/384, call is cold and code would grow at least by 13
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1490:26: note: Considering inline candidate grep_now_ms/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1490:26: missed:   will not early inline: grep_interactive_loop/391->grep_now_ms/371, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1472:2: note: Considering inline candidate setup_terminal/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1472:2: missed:   will not early inline: grep_interactive_loop/391->setup_terminal/358, call is cold and code would grow at least by 85
/usr/local/include/jstr/replace.h:2094:211: missed: statement clobbers memory: _58 = jstr_rplcn_len_exec (t_36(D), pretmp_26, _27, _28, find_38(D), find_len_39(D), rplc_40(D), rplc_len_41(D), _16);
/usr/local/include/jstr/regex.h:1661:197: missed: statement clobbers memory: _54 = jstr_re_rplcn_backref_len_exec (&G.regex, pretmp_26, _27, _28, rplc_40(D), rplc_len_41(D), _11, 10, _10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:243:4: missed: statement clobbers memory: jstr_re_errdie (_54, &G.regex, "%s", "Regex replacement failed.\n");
/usr/local/include/jstr/builder.h:1069:60: missed: statement clobbers memory: _62 = jstr_pushback (pretmp_26, _27, _28, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 251, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:251:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:158:3: missed: statement clobbers memory: __builtin_fwrite ("find-and-replace error: --grep cannot be combined with -i or -c.\n", 1, 65, stderr.33_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: missed: statement clobbers memory: exit (_4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:159:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed:   not inlinable: procfs_mem_available/14 -> procfs_iter_next/13, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:144:23: missed:   not inlinable: procfs_mem_available/14 -> strtoul/20, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:143:48: missed:   not inlinable: procfs_mem_available/14 -> memcmp/19, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:132:2: missed:   not inlinable: procfs_mem_available/14 -> close/18, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:131:24: missed:   not inlinable: procfs_mem_available/14 -> read/17, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:127:17: missed:   not inlinable: procfs_mem_available/14 -> open/16, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:78:41: missed:   not inlinable: procfs_iter_next/13 -> memchr/15, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:70:40: missed:   not inlinable: procfs_iter_next/13 -> memchr/15, function body not available
Unit growth for small function inlining: 116->116 (0%)

Inlined 1 calls, eliminated 0 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:671:4: missed: statement clobbers memory: fprintf (stderr.44_25, "find-and-replace: error processing \'%s\' (find=\"%s\", replace=\"%s\").\n", _24, _22, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:32:16: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:32:16: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:655:2: missed: statement clobbers memory: compile_or_die (t_6(D), _5, _4, _3, _2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:660:2: missed: statement clobbers memory: memset (&root.st, 0, 144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:668:26: missed: statement clobbers memory: ret_15 = pipeline_run (&root);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:673:4: missed: statement clobbers memory: fprintf (pretmp_52, "find-and-replace: error processing %zu files (find=\"%s\", replace=\"%s\").\n", _20, pretmp_51, pretmp_18);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:671:4: missed: statement clobbers memory: fprintf (pretmp_52, "find-and-replace: error processing \'%s\' (find=\"%s\", replace=\"%s\").\n", _24, pretmp_51, pretmp_18);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:674:3: missed: statement clobbers memory: exit (_31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: node 0x28739dc8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: op template: root.a = a_1(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	stmt 0 root.a = a_1(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	stmt 1 root.t = t_6(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	children 0x28739e68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: node (external) 0x28739e68 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	{ a_1(D), t_6(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Analysis succeeded with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: node 0x28739dc8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: op template: root.a = a_1(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	stmt 0 root.a = a_1(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	stmt 1 root.t = t_6(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	children 0x28739e68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: node (external) 0x28739e68 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: 	{ a_1(D), t_6(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:38:9: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: note: ***** Analysis failed with vector mode V8SI
***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:38:9: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:665:9: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:45:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:45:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:68:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:68:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c -o /tmp/far-gcc-remarks/grep_worker.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:75:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:75:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
BB 7 is always executed in loop 1
BB 5 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:61:20: missed: statement clobbers memory: nl_7 = memchr (p_4, 10, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:87:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:87:6: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:49:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:61:20: missed: statement clobbers memory: nl_7 = memchr (p_4, 10, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:61:20: missed: statement clobbers memory: nl_7 = memchr (p_4, 10, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:75:36: missed: statement clobbers memory: hit_24 = jstr_memmem_exec (t_21(D), p_4, line_len_10, find_22(D), find_len_23(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:69:15: missed: statement clobbers memory: _15 = jstr_re_search_len (&G.regex, line_data_14, line_len_10, &rm, _13);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:84:8: missed: statement clobbers memory: _34 = ui_format_grep_line (out_28(D), fname_29(D), fname_len_30(D), line_31, line_data_14, line_len_10, moff_32, mlen_33);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:60:25: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:60:25: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
BB 17 is always executed in loop 5
BB 14 is always executed in loop 4
BB 11 is always executed in loop 3
BB 8 is always executed in loop 2
BB 19 is always executed in loop 1
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
BB 7 is always executed in loop 1
BB 5 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:70:40: missed: statement clobbers memory: line_end_28 = memchr (prephitmp_61, 10, _2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: _3 = strerror (err_2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: ret_7 = fprintf (stderr.25_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", line_5(D), func_6(D), err_2, _3);
/usr/local/include/jstr/macros.h:902:8: missed: statement clobbers memory: ret_11 = vfprintf (stderr.26_8, fmt_9(D), args_10(D));
/usr/local/include/jstr/macros.h:903:5: note: ***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/macros.h:903:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:93:26: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:93:26: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:60:25: note: considering unrolling loop 1 at BB 3
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:91:26: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:91:26: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: optimized:   Inlining jstr_reserve_j/34 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2141:5: optimized:   Inlining jstr_empty_j/32 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2024:12: optimized:   Inlining putchar_unlocked/9 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2007:11: optimized:   Inlining putchar_unlocked/9 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1967:11: optimized:   Inlining putchar_unlocked/9 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1965:11: optimized:   Inlining putc_unlocked/8 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: optimized:   Inlining putc_unlocked/8 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1962:11: optimized:   Inlining putc_unlocked/8 into confirm_interactive_loop/392 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2181:2: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2181:2: optimized:  Inlining restore_terminal/348 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2168:31: note: Considering inline candidate field_buf/365.
/usr/local/include/jstr/macros.h:934:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2168:31: missed: optimized:  Inlining field_buf/365 into confirm_interactive_loop/392.
statement clobbers memory: __builtin_va_start (&args, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2163:10: /usr/local/include/jstr/macros.h:935:2: note: missed: Considering inline candidate field_affects_recompile/366.
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2163:10: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", line_1(D), func_2(D), fmt_3(D), &args);
optimized:  Inlining /usr/local/include/jstr/macros.h:936:2: field_affects_recompile/366missed:  into confirm_interactive_loop/392statement clobbers memory: .
__builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2144:9: statement clobbers memory: note: exit (1);
Considering inline candidate field_affects_recompile/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2144:9: optimized:  Inlining /usr/local/include/jstr/macros.h:937:2: field_affects_recompile/366note:  into confirm_interactive_loop/392***** Analysis failed with vector mode VOID
.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2134:9: note: Considering inline candidate field_affects_recompile/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2134:9: optimized:  Inlining field_affects_recompile/366 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2123:4: note: Considering inline candidate restore_terminal/348.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2123:4: optimized:  Inlining restore_terminal/348 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2109:9: note: Considering inline candidate field_affects_recompile/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2109:9: optimized:  Inlining field_affects_recompile/366 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2047:25: note: Considering inline candidate field_buf/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2047:25: optimized:  Inlining field_buf/365 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2043:24: note: Considering inline candidate confirm_read_key/369.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2043:24: missed:   will not early inline: confirm_interactive_loop/392->confirm_read_key/369, call is cold and code would grow at least by 130
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2036:4: note: Considering inline candidate term_show_cursor/355.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2036:4: missed:   will not early inline: confirm_interactive_loop/392->term_show_cursor/355, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2035:4: note: Considering inline candidate term_move_cursor/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2035:4: missed:   will not early inline: confirm_interactive_loop/392->term_move_cursor/357, call is cold and code would grow at least by 47
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2028:4: note: Considering inline candidate term_clear_down/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2028:4: missed:   will not early inline: confirm_interactive_loop/392->term_clear_down/354, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2022:5: note: Considering inline candidate confirm_render_field/368.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2022:5: missed:   will not early inline: confirm_interactive_loop/392->confirm_render_field/368, growth 101 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2021:26: note: Considering inline candidate field_buf/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2021:26: optimized:  Inlining field_buf/365 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2018:4: note: Considering inline candidate render_tui_header_and_stats/375.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2018:4: missed:   will not early inline: confirm_interactive_loop/392->render_tui_header_and_stats/375, call is cold and code would grow at least by 103
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2012:4: note: Considering inline candidate term_clear_down/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2012:4: missed:   will not early inline: confirm_interactive_loop/392->term_clear_down/354, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2006:5: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:312:6: Considering inline candidate missed: term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2006:5: missed:   will not early inline: confirm_interactive_loop/392->statement clobbers memory: term_clear_line_end/353delete_range (active_buf_183(D), _66, _62);
, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1986:11: note: Considering inline candidate interactive_file_pass/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1986:11: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:303:6: missed: missed:   will not early inline: confirm_interactive_loop/392->statement clobbers memory: interactive_file_pass/361delete_range (active_buf_183(D), 0, _58);
, call is cold and code would grow at least by 30
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1966:5: note: Considering inline candidate term_clear_line_end/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1966:5: missed:   will not early inline: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:293:25: confirm_interactive_loop/392missed: ->term_clear_line_end/353, call is cold and code would grow at least by 23
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1960:5: start_pos_198 = get_word_backward (active_buf_183(D), _51);
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:294:6: Considering inline candidate /home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:86:26: missed: term_clear_and_home/352missed: .
statement clobbers memory: couldn't vectorize loop
delete_range (active_buf_183(D), start_pos_198, _51);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1960:5: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:86:26: optimized: missed: SLP build failed.
 Inlining term_clear_and_home/352 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:284:23: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: statement clobbers memory: note: end_pos_205 = get_word_forward (active_buf_183(D), _47);
Considering inline candidate /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:285:6: get_terminal_rows/363missed: .
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: delete_range (active_buf_183(D), _47, end_pos_205);
missed:   will not early inline: confirm_interactive_loop/392->get_terminal_rows/363, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1942:17: note: Considering inline candidate interactive_compile_include_exclude/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1942:17: missed:   will not early inline: confirm_interactive_loop/392->/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:406:4: interactive_compile_include_exclude/360missed: , growth 46 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1935:5: note: statement clobbers memory: delete_range (active_buf_183(D), prephitmp_317, _135);
Considering inline candidate parse_interactive_flags/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1935:5: missed:   will not early inline: confirm_interactive_loop/392->parse_interactive_flags/362, call is cold and code would grow at least by 59
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:423:29: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1930:5: missed: note: Considering inline candidate statement clobbers memory: term_home/351_156 = get_word_forward (active_buf_183(D), _155);
.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1930:5: missed:   will not early inline: confirm_interactive_loop/392->term_home/351, call is cold and code would grow at least by 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1926:5: note: Considering inline candidate term_clear_and_home/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1926:5: optimized:  Inlining term_clear_and_home/352 into confirm_interactive_loop/392.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:431:29: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1924:4: note: statement clobbers memory: _167 = get_word_backward (active_buf_183(D), _166);
Considering inline candidate jstr_unescape_copy/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1924:4: missed:   will not early inline: confirm_interactive_loop/392->jstr_unescape_copy/367, call is cold and code would grow at least by 20
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1923:4: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:415:4: missed: Considering inline candidate jstr_unescape_copy/367.
statement clobbers memory: delete_range (active_buf_183(D), _146, _145);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1923:4: missed:   will not early inline: confirm_interactive_loop/392->jstr_unescape_copy/367, call is cold and code would grow at least by 20
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1895:2: note: Considering inline candidate setup_terminal/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:350:4: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1895:2: missed: missed:   will not early inline: statement clobbers memory: confirm_interactive_loop/392delete_range (active_buf_183(D), _84, _80);
->setup_terminal/358, call is cold and code would grow at least by 85
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:362:4: missed: statement clobbers memory: delete_range (active_buf_183(D), _95, _91);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:264:6: missed: statement clobbers memory: delete_range (active_buf_183(D), _34, _30);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:256:6: missed: statement clobbers memory: delete_range (active_buf_183(D), 0, _26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:247:25: missed: statement clobbers memory: start_pos_223 = get_word_backward (active_buf_183(D), _19);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:248:6: missed: statement clobbers memory: delete_range (active_buf_183(D), start_pos_223, _19);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:237:23: missed: statement clobbers memory: end_pos_229 = get_word_forward (active_buf_183(D), _9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:238:6: missed: statement clobbers memory: delete_range (active_buf_183(D), _9, end_pos_229);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:84:26: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:84:26: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:68:19: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:68:19: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:64:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:70:40: missed: statement clobbers memory: line_end_28 = memchr (prephitmp_61, 10, _2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:70:40: missed: statement clobbers memory: line_end_28 = memchr (prephitmp_61, 10, _2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:78:41: missed: statement clobbers memory: delim_pos_30 = memchr (prephitmp_61, delimiter_29(D), prephitmp_65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:99:12: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:99:12: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 17 is always executed in loop 5
BB 14 is always executed in loop 4
BB 11 is always executed in loop 3
BB 8 is always executed in loop 2
BB 19 is always executed in loop 1
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:232:23: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/vim.c:232:23: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:217:7: missed: statement clobbers memory: _5 = jstr_strstr_len (ISRA.112_22(D), ISRA.113_21(D), _2, _1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:221:21: missed: statement clobbers memory: base_8 = jstr_memrchr (ISRA.112_22(D), 47, ISRA.113_21(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:225:7: missed: statement clobbers memory: _16 = jstr_re_match_len (&G.include_re, base_12, base_len_14, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:228:7: missed: statement clobbers memory: _18 = jstr_re_match_len (&G.exclude_re, base_12, base_len_14, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:228:6: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:228:6: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:93:26: note: considering unrolling loop 5 at BB 23
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:91:26: note: considering unrolling loop 4 at BB 20
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:86:26: note: considering unrolling loop 3 at BB 16
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:84:26: note: considering unrolling loop 2 at BB 10
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:79:6: note: considering unrolling loop 1 at BB 26
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 7 is always executed in loop 1
BB 5 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:127:20: missed: statement clobbers memory: nl_42 = memchr (p_25, 10, _3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:167:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:167:6: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:119:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:127:20: missed: statement clobbers memory: nl_42 = memchr (p_25, 10, _3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:127:20: missed: statement clobbers memory: nl_42 = memchr (p_25, 10, _3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:141:36: missed: statement clobbers memory: hit_47 = jstr_memmem_exec (t_44(D), p_25, line_len_27, find_45(D), find_len_46(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:135:15: missed: statement clobbers memory: _8 = jstr_re_search_len (&G.regex, line_data_28, line_len_27, &rm, _7);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:152:47: missed: statement clobbers memory: tmp_58 = realloc (pretmp_87, prephitmp_82);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:153:5: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 153, &__PRETTY_FUNCTION__, "%s", "Out of memory allocating grep results.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: node 0x24473978 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: op template: *_23.content_len = line_len_27;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	stmt 0 *_23.content_len = line_len_27;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	stmt 1 *_23.match_off = moff_41;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	children 0x24473ab8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: node (external) 0x24473ab8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	{ line_len_27, moff_41 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: Cost model analysis for part in loop 1:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2229:9: note: note: ***** Analysis succeeded with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: SLPing BB part
Considering inline candidate /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: get_terminal_cols/359note: .
Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: node 0x244738d8 (max_nunits=2, refcnt=1)/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2229:9: missed:  vector(2) long unsigned int
  will not early inline: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: terminal_cols/394note: ->get_terminal_cols/359op template: , call is cold and code would grow at least by 43
*_23.content_len = line_len_27;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	stmt 0 *_23.content_len = line_len_27;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	stmt 1 *_23.match_off = moff_41;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	children 0x24473838
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: node (external) 0x24473838 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: 	{ line_len_27, moff_41 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: Cost model analysis for part in loop 1:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2252:9: note: Considering inline candidate get_terminal_rows/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2252:9: missed:   will not early inline: terminal_rows/395->get_terminal_rows/363, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: optimized:   Inlining /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: jstr_append_len_j/43note:  into terminal_ui_thread/397***** Analysis failed with vector mode V8QI
 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: optimized:   Inlining jstr_append_len_j/43 into terminal_ui_thread/397 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:332:4: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2335:4: optimized: optimized:   Inlining jstr_append_len_j/43 into simplified terminal_ui_thread/397printf (always_inline).
 to __builtin_puts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2333:3: optimized:   Inlining jstr_empty_j/32 into terminal_ui_thread/397 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2332:3: optimized:   Inlining jstr_empty_j/32 into terminal_ui_thread/397 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2331:3: optimized:   Inlining jstr_empty_j/32 into terminal_ui_thread/397 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2330:3: optimized:   Inlining jstr_empty_j/32 into terminal_ui_thread/397 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:160:53: note: ***** Analysis failed with vector mode V4QI
BB 7 is always executed in loop 1
BB 5 is always executed in loop 1
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2340:3: note: Considering inline candidate grep_interactive_loop/391.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2340:3: missed:   will not early inline: terminal_ui_thread/397->grep_interactive_loop/391, call is cold and code would grow at least by 845
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2326:4: note: Considering inline candidate ui_drain_root/396.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2326:4: missed:   will not early inline: terminal_ui_thread/397->ui_drain_root/396, call is cold and code would grow at least by 10
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed: statement clobbers memory: _5 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:124:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed: statement clobbers memory: _5 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:127:17: missed: statement clobbers memory: fd_11 = open ("/proc/meminfo", 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:131:24: missed: statement clobbers memory: nread_13 = read (fd_11, &buf, 4096);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:132:2: missed: statement clobbers memory: close (fd_11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: missed: statement clobbers memory: _5 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:143:48: missed: statement clobbers memory: _3 = memcmp (key.2_2, "MemAvailable", 12);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:144:23: missed: statement clobbers memory: kib_18 = strtoul (val.3_4, 0B, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:36:12: note: ***** Analysis failed with vector mode V4QI
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:987:3: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:973:3: optimized: simplified __builtin_fputs to __builtin_fwrite
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/procfs.c:142:9: note: considering unrolling loop 1 at BB 12
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:126:25: note: considering unrolling loop 1 at BB 3
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:199:2: missed: statement clobbers memory: grep_collect_file_n (t_2(D), buf_3(D), fname_4(D), fname_len_5(D), find_6(D), find_len_7(D), 18446744073709551615);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:200:1: note: ***** Analysis failed with vector mode VOID
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c -o /tmp/far-gcc-remarks/spsc.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:461:7: missed:   not inlinable: interactive_file_pass.isra/573 -> jstr_strstr_len/466, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:465:21: missed:   not inlinable: interactive_file_pass.isra/573 -> jstr_memrchr/467, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:469:7: missed:   not inlinable: interactive_file_pass.isra/573 -> jstr_re_match_len/468, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:472:7: missed:   not inlinable: interactive_file_pass.isra/573 -> jstr_re_match_len/468, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1092:6: missed:   not inlinable: grep_print_line.isra/572 -> ui_ok/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1092:6: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1097:8: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1097:8: missed:   not inlinable: grep_print_line.isra/572 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1103:2: missed:   not inlinable: grep_print_line.isra/572 -> ui_print_size_t/410, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1106:8: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1106:8: missed:   not inlinable: grep_print_line.isra/572 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1108:8: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1108:8: missed:   not inlinable: grep_print_line.isra/572 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1113:57: missed:   not inlinable: grep_print_line.isra/572 -> ui_size_t_width/441, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1114:3: missed:   not inlinable: grep_print_line.isra/572 -> ui_print_diff_line_chars/442, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1116:9: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1116:9: missed:   not inlinable: grep_print_line.isra/572 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_print_line.isra/572 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_print_line.isra/572 -> __overflow/443, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1236:7: missed:   not inlinable: grep_retire_flush.isra/571 -> pipeline_grep_retire_try_send/425, function body not available
/usr/local/include/jstr/macros.h:897:12: missed:   not inlinable: jstr_internal_verr.constprop/570 -> __errno_location/449, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/570 -> strerror/450, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/570 -> fprintf/451, function body not available
/usr/local/include/jstr/macros.h:902:8: missed:   not inlinable: jstr_internal_verr.constprop/570 -> vfprintf/452, function body not available
/usr/local/include/jstr/macros.h:934:2: missed:   not inlinable: jstr_internal_errdie.constprop/569 -> __builtin_va_start/447, function body not available
/usr/local/include/jstr/macros.h:935:2: missed:   not inlinable: jstr_internal_errdie.constprop/569 -> jstr_internal_verr.constprop/570, function not inlinable
/usr/local/include/jstr/macros.h:936:2: missed:   not inlinable: jstr_internal_errdie.constprop/569 -> __builtin_va_end/448, function body not available
/usr/local/include/jstr/macros.h:937:2: missed:   not inlinable: jstr_internal_errdie.constprop/569 -> exit/416, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:405:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> jstr_re_free/462, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:410:19: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> jstr_re_comp/463, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:411:7: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:412:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> regerror/464, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:413:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> snprintf/465, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:420:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> jstr_re_free/462, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:425:19: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> jstr_re_comp/463, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:426:7: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:427:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> regerror/464, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:428:4: missed:   not inlinable: interactive_compile_include_exclude.constprop/568 -> snprintf/465, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:871:18: missed:   not inlinable: confirm_read_key_timeout.constprop/567 -> poll/444, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:874:9: missed:   not inlinable: confirm_read_key_timeout.constprop/567 -> confirm_read_key/369, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1271:6: missed:   not inlinable: grep_lines_discard.constprop/566 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed:   not inlinable: grep_lines_discard.constprop/566 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1274:3: missed:   not inlinable: grep_lines_discard.constprop/566 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1278:7: missed:   not inlinable: grep_lines_discard.constprop/566 -> pipeline_grep_retire_try_send/425, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1315:44: missed:   not inlinable: grep_lines_reserve.constprop/565 -> realloc/427, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1316:6: missed:   not inlinable: grep_lines_reserve.constprop/565 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1317:3: missed:   not inlinable: grep_lines_reserve.constprop/565 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1352:2: missed:   not inlinable: grep_lines_append_batch.constprop/564 -> memcpy/426, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed:   not inlinable: restore_terminal.part.0/519 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed:   not inlinable: restore_terminal.part.0/519 -> write/453, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1381:3: missed:   not inlinable: grep_dup.part.0/518 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2351:3: missed:   not inlinable: terminal_ui_thread/397 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2350:3: missed:   not inlinable: terminal_ui_thread/397 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed:   not inlinable: terminal_ui_thread/397 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2340:3: missed:   not inlinable: terminal_ui_thread/397 -> grep_interactive_loop/391, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: missed:   not inlinable: terminal_ui_thread/397 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: terminal_ui_thread/397 -> jstr_append_len/476, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: missed:   not inlinable: terminal_ui_thread/397 -> strlen/455, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: missed:   not inlinable: terminal_ui_thread/397 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: terminal_ui_thread/397 -> jstr_append_len/476, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: missed:   not inlinable: terminal_ui_thread/397 -> strlen/455, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2335:4: missed:   not inlinable: terminal_ui_thread/397 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2335:4: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: terminal_ui_thread/397 -> jstr_append_len/476, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: terminal_ui_thread/397 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2327:4: missed:   not inlinable: terminal_ui_thread/397 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2319:4: missed:   not inlinable: terminal_ui_thread/397 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2315:30: missed:   not inlinable: terminal_ui_thread/397 -> pipeline_ui_cmd_recv/469, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2283:25: missed:   not inlinable: ui_drain_root/396 -> pipeline_worker_count/473, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:17: missed:   not inlinable: ui_drain_root/396 -> pipeline_done_try_recv/475, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2286:4: missed:   not inlinable: ui_drain_root/396 -> ui_result_free/474, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2278:10: missed:   not inlinable: ui_drain_root/396 -> pipeline_worker_count/473, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:10: missed:   not inlinable: ui_drain_root/396 -> __atomic_load_8/472, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2280:4: missed:   not inlinable: ui_drain_root/396 -> nanosleep/471, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2276:3: missed:   not inlinable: ui_drain_root/396 -> __atomic_store_1/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2252:9: missed:   not inlinable: terminal_rows/395 -> get_terminal_rows/363, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2229:9: missed:   not inlinable: terminal_cols/394 -> get_terminal_cols/359, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2170:10: missed:   not inlinable: confirm_interactive_loop/392 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2167:5: missed:   not inlinable: confirm_interactive_loop/392 -> vim_handle_key/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2157:6: missed:   not inlinable: confirm_interactive_loop/392 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: missed:   not inlinable: confirm_interactive_loop/392 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: confirm_interactive_loop/392 -> jstr_reserve/446, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2154:8: missed:   not inlinable: confirm_interactive_loop/392 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2152:5: missed:   not inlinable: confirm_interactive_loop/392 -> vim_set_insert_mode/399, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2129:5: missed:   not inlinable: confirm_interactive_loop/392 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2125:4: missed:   not inlinable: confirm_interactive_loop/392 -> exit/416, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2124:10: missed:   not inlinable: confirm_interactive_loop/392 -> fwrite_unlocked/408, function body not available
missed:   not inlinable: confirm_interactive_loop/392 -> restore_terminal.part.0/519, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2115:4: missed:   not inlinable: confirm_interactive_loop/392 -> vim_set_insert_mode/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2105:5: missed:   not inlinable: confirm_interactive_loop/392 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2084:4: missed:   not inlinable: confirm_interactive_loop/392 -> vim_cancel_pending/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2067:4: missed:   not inlinable: confirm_interactive_loop/392 -> vim_cancel_pending/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2043:24: missed:   not inlinable: confirm_interactive_loop/392 -> confirm_read_key/369, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2038:10: missed:   not inlinable: confirm_interactive_loop/392 -> fflush/412, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2036:4: missed:   not inlinable: confirm_interactive_loop/392 -> term_show_cursor/355, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2035:4: missed:   not inlinable: confirm_interactive_loop/392 -> term_move_cursor/357, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2028:4: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_down/354, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2022:5: missed:   not inlinable: confirm_interactive_loop/392 -> confirm_render_field/368, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2018:4: missed:   not inlinable: confirm_interactive_loop/392 -> render_tui_header_and_stats/375, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2012:4: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_down/354, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2006:5: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2005:11: missed:   not inlinable: confirm_interactive_loop/392 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1990:6: missed:   not inlinable: confirm_interactive_loop/392 -> ui_scan_file/457, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1966:5: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: missed:   not inlinable: confirm_interactive_loop/392 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: missed:   not inlinable: confirm_interactive_loop/392 -> strlen/455, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1963:11: missed:   not inlinable: confirm_interactive_loop/392 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed:   not inlinable: confirm_interactive_loop/392 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_screen/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: missed:   not inlinable: confirm_interactive_loop/392 -> get_terminal_rows/363, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1946:6: missed:   not inlinable: confirm_interactive_loop/392 -> jstr_strcpy_len/456, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1946:6: missed:   not inlinable: confirm_interactive_loop/392 -> strlen/455, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1940:16: missed:   not inlinable: confirm_interactive_loop/392 -> far_compile/454, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1930:5: missed:   not inlinable: confirm_interactive_loop/392 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed:   not inlinable: confirm_interactive_loop/392 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed:   not inlinable: confirm_interactive_loop/392 -> term_clear_screen/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1924:4: missed:   not inlinable: confirm_interactive_loop/392 -> jstr_unescape_copy/367, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1923:4: missed:   not inlinable: confirm_interactive_loop/392 -> jstr_unescape_copy/367, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1921:8: missed:   not inlinable: confirm_interactive_loop/392 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1921:8: missed:   not inlinable: confirm_interactive_loop/392 -> ui_ok/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1896:2: missed:   not inlinable: confirm_interactive_loop/392 -> vim_set_insert_mode/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1895:2: missed:   not inlinable: confirm_interactive_loop/392 -> setup_terminal/358, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1844:10: missed:   not inlinable: grep_interactive_loop/391 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1842:5: missed:   not inlinable: grep_interactive_loop/391 -> vim_handle_key/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1832:6: missed:   not inlinable: grep_interactive_loop/391 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: missed:   not inlinable: grep_interactive_loop/391 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: grep_interactive_loop/391 -> jstr_reserve/446, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1829:8: missed:   not inlinable: grep_interactive_loop/391 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1827:5: missed:   not inlinable: grep_interactive_loop/391 -> vim_set_insert_mode/399, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1802:5: missed:   not inlinable: grep_interactive_loop/391 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1797:4: missed:   not inlinable: grep_interactive_loop/391 -> exit/416, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1796:10: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
missed:   not inlinable: grep_interactive_loop/391 -> restore_terminal.part.0/519, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1787:4: missed:   not inlinable: grep_interactive_loop/391 -> vim_set_insert_mode/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1777:5: missed:   not inlinable: grep_interactive_loop/391 -> memmove/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1755:4: missed:   not inlinable: grep_interactive_loop/391 -> vim_cancel_pending/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1738:4: missed:   not inlinable: grep_interactive_loop/391 -> vim_cancel_pending/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1720:5: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1719:5: missed:   not inlinable: grep_interactive_loop/391 -> grep_emit_selected/381, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1700:10: missed:   not inlinable: grep_interactive_loop/391 -> fflush/412, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1698:4: missed:   not inlinable: grep_interactive_loop/391 -> term_show_cursor/355, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1697:4: missed:   not inlinable: grep_interactive_loop/391 -> term_move_cursor/357, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1691:4: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_down/354, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1686:5: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1685:12: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1685:12: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1681:12: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1681:12: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1674:4: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1672:4: missed:   not inlinable: grep_interactive_loop/391 -> ui_print_size_t/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1670:10: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1669:4: missed:   not inlinable: grep_interactive_loop/391 -> ui_print_size_t/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1668:10: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1665:4: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1663:11: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1661:11: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1660:8: missed:   not inlinable: grep_interactive_loop/391 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1658:4: missed:   not inlinable: grep_interactive_loop/391 -> term_move_cursor/357, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1654:4: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_down/354, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1650:5: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1649:11: missed:   not inlinable: grep_interactive_loop/391 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1645:5: missed:   not inlinable: grep_interactive_loop/391 -> grep_print_line.isra/572, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1639:12: missed:   not inlinable: grep_interactive_loop/391 -> get_terminal_cols/359, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1627:32: missed:   not inlinable: grep_interactive_loop/391 -> get_terminal_rows/363, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1147:30: missed:   not inlinable: grep_interactive_loop/391 -> get_terminal_rows/363, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1607:5: missed:   not inlinable: grep_interactive_loop/391 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed:   not inlinable: grep_interactive_loop/391 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed:   not inlinable: grep_interactive_loop/391 -> term_clear_screen/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1600:8: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1600:8: missed:   not inlinable: grep_interactive_loop/391 -> ui_ok/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1594:4: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1587:4: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1586:4: missed:   not inlinable: grep_interactive_loop/391 -> grep_emit_selected/381, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1556:6: missed:   not inlinable: grep_interactive_loop/391 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1551:5: missed:   not inlinable: grep_interactive_loop/391 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1545:5: missed:   not inlinable: grep_interactive_loop/391 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1543:5: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_ui_ack_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1531:10: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_grep_msg_try_recv/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:18: missed:   not inlinable: grep_interactive_loop/391 -> pipeline_ui_cmd_try_recv/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1524:6: missed:   not inlinable: grep_interactive_loop/391 -> __atomic_store_1/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1476:2: missed:   not inlinable: grep_interactive_loop/391 -> vim_set_insert_mode/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1473:6: missed:   not inlinable: grep_interactive_loop/391 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1472:2: missed:   not inlinable: grep_interactive_loop/391 -> setup_terminal/358, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1437:3: missed:   not inlinable: grep_send_cfg/390 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1436:3: missed:   not inlinable: grep_send_cfg/390 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1435:3: missed:   not inlinable: grep_send_cfg/390 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1434:3: missed:   not inlinable: grep_send_cfg/390 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1433:3: missed:   not inlinable: grep_send_cfg/390 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1432:6: missed:   not inlinable: grep_send_cfg/390 -> pipeline_grep_cfg_send/436, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1430:17: missed:   not inlinable: grep_send_cfg/390 -> grep_dup/389, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1428:17: missed:   not inlinable: grep_send_cfg/390 -> grep_dup/389, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1426:15: missed:   not inlinable: grep_send_cfg/390 -> grep_dup/389, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1424:14: missed:   not inlinable: grep_send_cfg/390 -> grep_dup/389, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1417:3: missed:   not inlinable: grep_send_cfg/390 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1416:6: missed:   not inlinable: grep_send_cfg/390 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1415:42: missed:   not inlinable: grep_send_cfg/390 -> calloc/434, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1382:2: missed:   not inlinable: grep_dup/389 -> memcpy/426, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1380:6: missed:   not inlinable: grep_dup/389 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1379:26: missed:   not inlinable: grep_dup/389 -> malloc/432, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1345:3: missed:   not inlinable: grep_msg_release/387 -> free/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1344:6: missed:   not inlinable: grep_msg_release/387 -> pipeline_grep_msg_return_try_send/429, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1207:3: missed:   not inlinable: retire_node_alloc/383 -> memset/433, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1205:33: missed:   not inlinable: retire_node_alloc/383 -> malloc/432, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1203:53: missed:   not inlinable: retire_node_alloc/383 -> pipeline_retire_node_return_try_recv/431, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1183:8: missed:   not inlinable: grep_emit_selected/381 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1183:8: missed:   not inlinable: grep_emit_selected/381 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1180:2: missed:   not inlinable: grep_emit_selected/381 -> ui_print_size_t/410, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1176:8: missed:   not inlinable: grep_emit_selected/381 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1176:8: missed:   not inlinable: grep_emit_selected/381 -> __builtin_constant_p/411, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: grep_emit_selected/381 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:970:2: missed:   not inlinable: render_tui_header_and_stats/375 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:966:2: missed:   not inlinable: render_tui_header_and_stats/375 -> ui_print_size_t/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:965:8: missed:   not inlinable: render_tui_header_and_stats/375 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:962:2: missed:   not inlinable: render_tui_header_and_stats/375 -> ui_print_size_t/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:961:8: missed:   not inlinable: render_tui_header_and_stats/375 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: render_tui_header_and_stats/375 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:957:2: missed:   not inlinable: render_tui_header_and_stats/375 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:956:9: missed:   not inlinable: render_tui_header_and_stats/375 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:954:9: missed:   not inlinable: render_tui_header_and_stats/375 -> fwrite_unlocked/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:953:6: missed:   not inlinable: render_tui_header_and_stats/375 -> vim_is_insert_mode/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:952:2: missed:   not inlinable: render_tui_header_and_stats/375 -> term_move_cursor/357, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:923:2: missed:   not inlinable: grep_now_us/372 -> clock_gettime/430, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed:   not inlinable: grep_now_ms/371 -> clock_gettime/430, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed:   not inlinable: confirm_read_key/369 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:814:9: missed:   not inlinable: confirm_read_key/369 -> read/445, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:809:9: missed:   not inlinable: confirm_read_key/369 -> read/445, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:804:4: missed:   not inlinable: confirm_read_key/369 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:798:4: missed:   not inlinable: confirm_read_key/369 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:792:12: missed:   not inlinable: confirm_read_key/369 -> read/445, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:788:3: missed:   not inlinable: confirm_read_key/369 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:785:3: missed:   not inlinable: confirm_read_key/369 -> tcgetattr/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:755:18: missed:   not inlinable: confirm_read_key/369 -> read/445, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:730:2: missed:   not inlinable: confirm_render_field/368 -> term_clear_line_end/353, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:729:9: missed:   not inlinable: confirm_render_field/368 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:729:9: missed:   not inlinable: confirm_render_field/368 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:727:9: missed:   not inlinable: confirm_render_field/368 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:727:9: missed:   not inlinable: confirm_render_field/368 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:725:9: missed:   not inlinable: confirm_render_field/368 -> fwrite_unlocked/408, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: confirm_render_field/368 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:725:9: missed:   not inlinable: confirm_render_field/368 -> __builtin_constant_p/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed:   not inlinable: confirm_render_field/368 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed:   not inlinable: confirm_render_field/368 -> ui_ok/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:696:15: missed:   not inlinable: jstr_unescape_copy/367 -> jstr_unescape_p/460, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: missed:   not inlinable: jstr_unescape_copy/367 -> jstr_internal_errdie.constprop/569, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: missed:   not inlinable: jstr_unescape_copy/367 -> __builtin_expect/398, function body not available
/usr/local/include/jstr/builder.h:1001:103: missed:   not inlinable: jstr_unescape_copy/367 -> jstr_assign_len/461, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: jstr_unescape_copy/367 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:573:11: missed:   not inlinable: get_terminal_rows/363 -> jstr_atoi/440, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:571:15: missed:   not inlinable: get_terminal_rows/363 -> getenv/439, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:568:6: missed:   not inlinable: get_terminal_rows/363 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:566:6: missed:   not inlinable: get_terminal_rows/363 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:564:6: missed:   not inlinable: get_terminal_rows/363 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:365:11: missed:   not inlinable: get_terminal_cols/359 -> jstr_atoi/440, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:363:14: missed:   not inlinable: get_terminal_cols/359 -> getenv/439, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:360:6: missed:   not inlinable: get_terminal_cols/359 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:358:6: missed:   not inlinable: get_terminal_cols/359 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:356:6: missed:   not inlinable: get_terminal_cols/359 -> ioctl/438, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:332:2: missed:   not inlinable: setup_terminal/358 -> signal/423, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:331:2: missed:   not inlinable: setup_terminal/358 -> signal/423, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:330:2: missed:   not inlinable: setup_terminal/358 -> signal/423, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:329:2: missed:   not inlinable: setup_terminal/358 -> atexit/422, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:325:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:325:6: missed:   not inlinable: setup_terminal/358 -> fflush/412, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed:   not inlinable: setup_terminal/358 -> term_home/351, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed:   not inlinable: setup_terminal/358 -> term_clear_screen/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:319:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: setup_terminal/358 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:315:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:315:6: missed:   not inlinable: setup_terminal/358 -> tcsetattr/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:305:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:305:6: missed:   not inlinable: setup_terminal/358 -> tcgetattr/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed:   not inlinable: setup_terminal/358 -> isatty/419, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed:   not inlinable: setup_terminal/358 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed:   not inlinable: setup_terminal/358 -> isatty/419, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: term_move_cursor/357 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: term_move_cursor/357 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:280:2: missed:   not inlinable: term_move_cursor/357 -> ui_print_size_t/410, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: term_move_cursor/357 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: term_move_cursor/357 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:278:2: missed:   not inlinable: term_move_cursor/357 -> ui_print_size_t/410, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_move_cursor/357 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_move_cursor/357 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:275:6: missed:   not inlinable: term_move_cursor/357 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:275:6: missed:   not inlinable: term_move_cursor/357 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_hide_cursor/356 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_hide_cursor/356 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:249:6: missed:   not inlinable: term_hide_cursor/356 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:249:6: missed:   not inlinable: term_hide_cursor/356 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_show_cursor/355 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_show_cursor/355 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:225:6: missed:   not inlinable: term_show_cursor/355 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:225:6: missed:   not inlinable: term_show_cursor/355 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_down/354 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_down/354 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:201:6: missed:   not inlinable: term_clear_down/354 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:201:6: missed:   not inlinable: term_clear_down/354 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_line_end/353 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_line_end/353 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:177:6: missed:   not inlinable: term_clear_line_end/353 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:177:6: missed:   not inlinable: term_clear_line_end/353 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_home/351 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_home/351 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:130:6: missed:   not inlinable: term_home/351 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:130:6: missed:   not inlinable: term_home/351 -> ui_ok/406, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_screen/350 -> __overflow/443, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: term_clear_screen/350 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:106:6: missed:   not inlinable: term_clear_screen/350 -> __builtin_expect/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:106:6: missed:   not inlinable: term_clear_screen/350 -> ui_ok/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:84:2: missed:   not inlinable: handle_signal/349 -> _exit/424, function body not available
missed:   not inlinable: handle_signal/349 -> restore_terminal.part.0/519, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1270:36: optimized:  Inlined retire_node_alloc/383 into grep_lines_discard.constprop/566 which now has time 50.275518 and size 49, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1351:2: optimized:  Inlined grep_lines_reserve.constprop/565 into grep_lines_append_batch.constprop/564 which now has time 57.210000 and size 39, net change of -8.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1573:8: optimized:  Inlined grep_now_us/574 into grep_interactive_loop/391 which now has time 7400.243706 and size 865, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1986:11: optimized:  Inlined interactive_file_pass.isra/573 into confirm_interactive_loop/392 which now has time 1877.121134 and size 741, net change of -10.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1708:24: optimized:  Inlined confirm_read_key_timeout.constprop/567 into grep_interactive_loop/391 which now has time 7463.223503 and size 878, net change of -7.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1504:9: optimized:  Inlined grep_retire_flush.isra/571 into grep_interactive_loop/391 which now has time 8423.821945 and size 891, net change of -4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1561:5: optimized:  Inlined grep_lines_append_batch.constprop/564 into grep_interactive_loop/391 which now has time 8669.961121 and size 921, net change of -9.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1529:34: optimized:  Inlined grep_now_us/372 into grep_interactive_loop/391 which now has time 8703.820938 and size 927, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:324:2: optimized:  Inlined term_hide_cursor/356 into setup_terminal/358 which now has time 228.420976 and size 112, net change of -4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2326:4: optimized:  Inlined ui_drain_root/396 into terminal_ui_thread/397 which now has time 3436.856377 and size 166, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1572:4: optimized:  Inlined grep_msg_release/575 into grep_interactive_loop/391 which now has time 8882.954453 and size 932, net change of +5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1557:5: optimized:  Inlined grep_msg_release/576 into grep_interactive_loop/391 which now has time 8961.647278 and size 937, net change of +5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1942:17: optimized:  Inlined interactive_compile_include_exclude.constprop/568 into confirm_interactive_loop/392 which now has time 1882.574903 and size 787, net change of -11.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1614:5: optimized:  Inlined grep_lines_discard.constprop/566 into grep_interactive_loop/391 which now has time 8979.635010 and size 976, net change of -10.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1935:5: optimized:  Inlined parse_interactive_flags/362 into confirm_interactive_loop/392 which now has time 1976.796936 and size 846, net change of -6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1564:5: optimized:  Inlined grep_msg_release/387 into grep_interactive_loop/391 which now has time 9023.082901 and size 981, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1620:5: optimized:  Inlined grep_send_cfg/390 into grep_interactive_loop/391 which now has time 9083.150482 and size 1045, net change of -13.
optimized:  Inlined grep_dup.part.0/518 into grep_dup/389 which now has time 28.244428 and size 29, net change of +5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1590:24: optimized:  Inlined grep_now_ms/577 into grep_interactive_loop/391 which now has time 9094.262772 and size 1051, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1597:42: optimized:  Inlined grep_now_ms/578 into grep_interactive_loop/391 which now has time 9105.130585 and size 1057, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1602:18: optimized:  Inlined grep_now_ms/579 into grep_interactive_loop/391 which now has time 9113.133240 and size 1063, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1490:26: optimized:  Inlined grep_now_ms/580 into grep_interactive_loop/391 which now has time 9118.533249 and size 1069, net change of +6.
optimized:  Inlined restore_terminal.part.0/581 into restore_terminal/348 which now has time 10.667200 and size 16, net change of +9.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1853:17: optimized:  Inlined grep_now_ms/582 into grep_interactive_loop/391 which now has time 9120.631668 and size 1075, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1610:44: optimized:  Inlined grep_now_ms/371 into grep_interactive_loop/391 which now has time 9121.952103 and size 1081, net change of -5.
optimized:  Inlined restore_terminal.part.0/583 into setup_terminal/358 which now has time 228.660006 and size 121, net change of +9.
optimized:  Inlined restore_terminal.part.0/584 into setup_terminal/358 which now has time 228.875133 and size 130, net change of +9.
optimized:  Inlined restore_terminal.part.0/585 into grep_interactive_loop/391 which now has time 9122.941849 and size 1090, net change of +9.
optimized:  Inlined restore_terminal.part.0/586 into confirm_interactive_loop/392 which now has time 1977.532404 and size 855, net change of +9.
optimized:  Inlined restore_terminal.part.0/587 into grep_interactive_loop/391 which now has time 9123.054916 and size 1099, net change of +9.
optimized:  Inlined restore_terminal.part.0/588 into grep_interactive_loop/391 which now has time 9123.065536 and size 1108, net change of +9.
Unit growth for small function inlining: 3602->3609 (0%)
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:941:4: missed: statement clobbers memory: __builtin_fwrite ("Failed grep on stdin.\n", 1, 22, stderr.69_662);
/usr/include/bits/stdio.h:75:10: missed: statement clobbers memory: _594 = __uflow (stdin.63_588);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:505:4: missed: statement clobbers memory: __builtin_fwrite ("Failed grep on stdin.\n", 1, 22, stderr.37_378);

Inlined 133 calls, eliminated 29 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:293:2: missed: statement clobbers memory: memset (res_59(D), 0, 176);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:294:10: missed: not vectorized: more than one data ref in stmt: *res_59(D).st = *st_61(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:296:18: missed: statement clobbers memory: _2 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:296:42: missed: statement clobbers memory: _3 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:302:18: missed: statement clobbers memory: b_70 = malloc (24);
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _109 = jstr_reserve (pretmp_17, _16, _15, _14);
/usr/local/include/jstr/io.h:803:123: missed: statement clobbers memory: _113 = jstr_io_readfile_len (pretmp_17, _16, _15, fname_77(D), 0, file_size_63);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:314:6: missed: statement clobbers memory: _22 = jstr_io_isbinary_atleast (_21, file_size_63, 4096);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:341:6: missed: statement clobbers memory: _34 = process_buffer_compute (t_80(D), b_46, find_81(D), find_len_66(D), rplc_82(D), rplc_len_76(D), &changed);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:356:3: missed: statement clobbers memory: io_write_inplace_temp (b_46, fname_77(D), fname_len_84(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:353:7: missed: statement clobbers memory: _40 = io_write_inplace_backup (b_46, fname_77(D), fname_len_84(D), st_61(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:322:20: missed: statement clobbers memory: tmp_95 = malloc (24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: missed: statement clobbers memory: _126 = grep_scan_to_buf.part.0.isra (t_80(D), _21, _146, fname_77(D), fname_len_84(D), find_81(D), find_len_66(D), tmp_95, _29);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:365:3: missed: statement clobbers memory: jstr_free_j (tmp_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:366:3: missed: statement clobbers memory: free (tmp_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:285:1: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:564:6: missed: statement clobbers memory: _1 = ioctl (1, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:566:6: missed: statement clobbers memory: _3 = ioctl (0, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:568:6: missed: statement clobbers memory: _5 = ioctl (2, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:571:15: missed: statement clobbers memory: _8 = getenv ("LINES");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:573:11: missed: statement clobbers memory: l_19 = jstr_atoi (env_lines.73_24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:575:11: note: ***** Analysis failed with vector mode V16HI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:575:11: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V16HI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:356:6: missed: statement clobbers memory: _1 = ioctl (1, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:358:6: missed: statement clobbers memory: _3 = ioctl (0, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:360:6: missed: statement clobbers memory: _5 = ioctl (2, 21523, &w);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:363:14: missed: statement clobbers memory: _8 = getenv ("COLUMNS");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:365:11: missed: statement clobbers memory: c_19 = jstr_atoi (env_cols.76_24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:367:11: note: ***** Analysis failed with vector mode V16HI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:367:11: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V16HI
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c -o /tmp/far-gcc-remarks/spmc.o
BB 238 is always executed in loop 4
BB 219 is always executed in loop 5
BB 70 is always executed in loop 3
BB 27 is always executed in loop 1
BB 12 is always executed in loop 2
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:114:6: note: Considering inline candidate spsc_chan_init/13.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:114:6: missed:   will not early inline: spsc_chan_new/14->spsc_chan_init/13, growth 20 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:184:3: note: Considering inline candidate spsc_backoff/12.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:184:3: missed:   will not early inline: spsc_chan_send/16->spsc_backoff/12, growth 11 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:252:3: note: Considering inline candidate spsc_backoff/12.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:252:3: missed:   will not early inline: spsc_chan_recv/18->spsc_backoff/12, growth 11 exceeds --param early-inlining-insns
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:104:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:106:6: missed: statement clobbers memory: _1 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:329:9: missed:   not inlinable: spsc_chan_is_closed/21 -> __atomic_load_1/30, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:305:2: missed:   not inlinable: spsc_chan_close/20 -> __atomic_store_1/25, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:281:2: missed:   not inlinable: spsc_chan_try_recv/19 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:277:22: missed:   not inlinable: spsc_chan_try_recv/19 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:276:22: missed:   not inlinable: spsc_chan_try_recv/19 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:250:7: missed:   not inlinable: spsc_chan_recv/18 -> __atomic_load_1/30, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:247:4: missed:   not inlinable: spsc_chan_recv/18 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:244:23: missed:   not inlinable: spsc_chan_recv/18 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:242:16: missed:   not inlinable: spsc_chan_recv/18 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:217:2: missed:   not inlinable: spsc_chan_try_send/17 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:213:22: missed:   not inlinable: spsc_chan_try_send/17 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:212:22: missed:   not inlinable: spsc_chan_try_send/17 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:210:6: missed:   not inlinable: spsc_chan_try_send/17 -> __atomic_load_1/30, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:181:4: missed:   not inlinable: spsc_chan_send/16 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:178:23: missed:   not inlinable: spsc_chan_send/16 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:176:7: missed:   not inlinable: spsc_chan_send/16 -> __atomic_load_1/30, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:174:16: missed:   not inlinable: spsc_chan_send/16 -> __atomic_load_8/29, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:148:2: missed:   not inlinable: spsc_chan_free/15 -> free/28, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:147:3: missed:   not inlinable: spsc_chan_free/15 -> free/28, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:120:2: missed:   not inlinable: spsc_chan_new/14 -> free/28, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:119:2: missed:   not inlinable: spsc_chan_new/14 -> free/28, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:114:6: missed:   not inlinable: spsc_chan_new/14 -> spsc_chan_init/13, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:111:17: missed:   not inlinable: spsc_chan_new/14 -> calloc/27, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:108:20: missed:   not inlinable: spsc_chan_new/14 -> malloc/26, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:75:2: missed:   not inlinable: spsc_chan_init/13 -> __atomic_store_1/25, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:74:2: missed:   not inlinable: spsc_chan_init/13 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:73:2: missed:   not inlinable: spsc_chan_init/13 -> __atomic_store_8/24, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:39:3: missed:   not inlinable: spsc_backoff/12 -> sched_yield/23, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:37:3: missed:   not inlinable: spsc_backoff/12 -> nanosleep/22, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:252:3: optimized:  Inlined spsc_backoff/31 into spsc_chan_recv/18 which now has time 364.383074 and size 42, net change of +9.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:184:3: optimized:  Inlined spsc_backoff/32 into spsc_chan_send/16 which now has time 381.485201 and size 44, net change of +9.
Unit growth for small function inlining: 231->249 (7%)

Inlined 2 calls, eliminated 0 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:108:8: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:875:8: missed: statement clobbers memory: _613 = file_filter_pass.constprop.isra (_633, _634);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:840:9: missed: statement clobbers memory: _561 = file_filter_pass.constprop.isra (_631, _632);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1011:14: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1011:14: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:302:41: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:302:41: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:576:20: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:576:20: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:577:21: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:578:8: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: missed: couldn't vectorize loop
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: _204 = strcmp (arg_203, "--");
missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:128:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:130:6: missed: statement clobbers memory: _1 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:39:3: missed: statement clobbers memory: sched_yield ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:37:3: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x2012eb88 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x2012ec28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x2012ec28 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x2012eb88 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x2012ec28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x2012ec28 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 100000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:996:15: missed: statement clobbers memory: _15 = jstr_unescape_p (_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1003:15: missed: statement clobbers memory: _21 = jstr_unescape_p (_20);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:578:8: missed: statement clobbers memory: _204 = strcmp (arg_203, "--");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:580:8: missed: statement clobbers memory: _205 = strcmp (arg_203, "--include");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:580:37: missed: statement clobbers memory: _206 = strcmp (arg_203, "--exclude");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:584:8: missed: statement clobbers memory: _208 = strcmp (arg_203, "-j");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:590:15: missed: statement clobbers memory: _218 = strncmp (arg_203, "-j", 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: missed: statement clobbers memory: _222 = parse_workers_value (_221, _220);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:591:4: missed: statement clobbers memory: pipeline_set_workers (_222);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: missed: statement clobbers memory: _217 = parse_workers_value (pretmp_453, _215);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:589:4: missed: statement clobbers memory: pipeline_set_workers (_217);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:586:5: missed: statement clobbers memory: fprintf (stderr.24_211, "%s: no argument after -j flag.\n", pretmp_429);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:587:5: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1007:6: missed: statement clobbers memory: _26 = pipeline_start ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:704:12: missed: statement clobbers memory: ret_383 = xstat (_284, &st);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:722:3: missed: statement clobbers memory: compile_or_die (&t, _408, _407, _406, _405);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:728:4: missed: statement clobbers memory: memset (&root.st, 0, 144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:733:8: missed: statement clobbers memory: _414 = pipeline_run (&root);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:711:28: missed: statement clobbers memory: fname_len_394 = strlen (_284);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:713:24: missed: statement clobbers memory: fname_396 = jstr_memrchr (_284, 47, fname_len_394);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:716:8: missed: statement clobbers memory: _403 = jstr_re_match_len (&G.exclude_re, fname_400, base_len_402, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:620:53: missed: statement clobbers memory: tmp_435 = realloc (batch$data_891, _433);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:627:30: missed: not vectorized: more than one data ref in stmt: *_442.st = MEM[(const struct stat *)&st];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:492:2: missed: statement clobbers memory: compile_or_die (&t, _369, _366, _368, _367);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:497:2: missed: statement clobbers memory: memset (&root.st, 0, 144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:503:6: missed: statement clobbers memory: _371 = pipeline_run (&root);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:381:7: missed: statement clobbers memory: _244 = strcmp (_243, "include");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:394:7: missed: statement clobbers memory: _268 = strcmp (_243, "exclude");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:411:7: missed: statement clobbers memory: _292 = strcmp (_243, "grep");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:418:7: missed: statement clobbers memory: _297 = strcmp (_243, "quiet");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:422:7: missed: statement clobbers memory: _300 = strcmp (_243, "version");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:414:7: missed: statement clobbers memory: _295 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:414:31: missed: statement clobbers memory: _296 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:399:22: missed: statement clobbers memory: re_ret_279 = jstr_re_comp (&G.exclude_re, _273, _278);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:386:22: missed: statement clobbers memory: re_ret_256 = jstr_re_comp (&G.include_re, _249, _254);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1024:25: missed: statement clobbers memory: _44 = strlen (_43);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: missed: statement clobbers memory: _41 = parse_workers_value (_40, val_104);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1016:5: missed: statement clobbers memory: pipeline_set_workers (_41);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:740:3: missed: statement clobbers memory: fprintf (stderr.43_425, "find-and-replace: %s is not a regular file or directory.\n", _510);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:741:3: missed: statement clobbers memory: exit (_428);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:734:5: missed: statement clobbers memory: fprintf (stderr.42_419, "ftw(directory: %s, callback, func_args, flags: JSTR_IO_FTW_REG | JSTR_IO_FTW_STATREG, matcher: %s, matcher_args) failed.\n", _511, iftmp.41_420);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:735:5: missed: statement clobbers memory: exit (_423);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:622:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 622, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:707:3: missed: statement clobbers memory: fprintf (stderr.40_388, "find-and-replace: stat(%s) failed.\n", _534);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:708:3: missed: statement clobbers memory: exit (_391);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:507:4: missed: statement clobbers memory: __builtin_fwrite ("Failed processing stdin.\n", 1, 25, pretmp_452);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:505:4: missed: statement clobbers memory: __builtin_fwrite ("Failed grep on stdin.\n", 1, 22, pretmp_452);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:508:3: missed: statement clobbers memory: exit (_382);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:489:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 489, &__PRETTY_FUNCTION__, "%s: -r is meaningless with \'-\' (stdin).\n", _372);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:487:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 487, &__PRETTY_FUNCTION__, "%s: -i is meaningless with \'-\' (stdin).\n", _373);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:485:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 485, &__PRETTY_FUNCTION__, "%s: -c does not work with \'-\' (stdin).\n", _359);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:347:4: missed: statement clobbers memory: printf ("find-and-replace %s\n", "0.1.0");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:348:4: missed: statement clobbers memory: exit (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:332:4: missed: statement clobbers memory: __builtin_puts (&"Usage: find-and-replace [FIND] [REPLACE] [OPTIONS]. [FILES].\nOptions:\n  -G (default)\n    Replace first occurrence of FIND with REPLACE.\n  -g\n    Replace all occurrences of FIND with REPLACE, negates -G flag.\n  -i[SUFFIX]\n    Replace files in-place. The default is printing to stdout.\n    If SUFFIX is provided, backup the original file suffixed with SUFFIX.\n  -c\n    Confirm mode. Dry-run scans the files and prints each removed line\n    prefixed with file:line:- in red and each replacement line prefixed\n    with file:line:+ in green. Prompts for confirmation (\'y\') before\n    modifying files in-place. Requires -i and at least one file. When\n    run on a terminal, an interactive editor lets you tweak FIND,\n    REPLACE, flags, the file filter, --include/--exclude regexes and the\n    backup suffix before confirming.\n  -r\n    Recurse on the directories in FILES.\n  --include REGEX\n    Only process files whose basename matches REGEX when -r is used.\n    The pattern is a POSIX regex (BRE by default; -E/-I apply).\n  --exclude REGEX\n    The reverse of --include. Skip files whose basename matches REGEX.\n    This applies to the passed command line files as well.\n  -F (default)\n    Treat FIND as a fixed-string.\n  -R\n    Treat FIND as a regex, negates -F flag.\n  -E\n    Use POSIX Extended Regular Expressions syntax.\n    REG_EXTENDED is passed as the cflag to regexec.\n  -I\n    Ignore case.\n    REG_ICASE is passed as the cflag to regexec.\n  -Z (default)\n    Anchors match newlines.\n    REG_NEWLINE is passed as the cflag to regexec.\n  -z\n    Anchors only match the start or end of the string not newlines, negates -Z flag.\n    You can still use newlines in the FIND string, different from sed.\n    REG_NEWLINE is not passed as the cflag to regexec.\n  -v, --version\n    Print version information and exit.\n  -j N\n    Use N file-processing worker threads (default: nproc).\n  -q, --quiet\n    Suppress status output: the per-file stderr echo from -i and the\n    matching lines in --grep mode (the exit code is still returned).\n  --grep\n    Print the lines that contain FIND (like grep) and exit 0 if any\n    matched, 1 if none, 2 on error. No files are modified. Cannot be\n    combined with -i or -c. Matching lines from named files are\n    prefixed with FILE:, lines from stdin are printed bare.\n    On a terminal, --grep opens a match browser: ESC-j/ESC-k select a\n    match line, Enter prints that FILE:LINE:content to stdout and exits.\n    Up/Down and Ctrl-J/K change the active field.\n\nFIND and REPLACE shall be placed in that exact order.\n\n\\b, \\f, \\n, \\r, \\t, \\v, and \\ooo (octal) in FIND and REPLACE will be unescaped.\nOtherwise, unescaped backslashes will be removed, so use two backslashes for a backslash.\nFor example: \'\\\\(this\\\\)\' and \'\\\\1\' instead of \'\\(this\\)\' and \'\\1\', unlike what\nyou would do with sed.\n\nFilenames shall not start with - as they will be interpreted as a flag.\n\nSingle character flags starting with a single dash can be combined.\nFor example: -EI is equal to -E -I.\n\n-E (Extended Regex) and -I (ignore case) imply -R (Regex), so using -E or -I automatically\nenables -R.\n\nIf no file was passed, read from stdin. A lone - in FILES also reads\nstdin at that point in the argument list."[0]);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:333:4: missed: statement clobbers memory: exit (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:350:4: missed: statement clobbers memory: fprintf (stderr.36_343, "find-and-replace: invalid flag \'-%c\'. See usage below:\n\n%s", _342, "Usage: find-and-replace [FIND] [REPLACE] [OPTIONS]. [FILES].\nOptions:\n  -G (default)\n    Replace first occurrence of FIND with REPLACE.\n  -g\n    Replace all occurrences of FIND with REPLACE, negates -G flag.\n  -i[SUFFIX]\n    Replace files in-place. The default is printing to stdout.\n    If SUFFIX is provided, backup the original file suffixed with SUFFIX.\n  -c\n    Confirm mode. Dry-run scans the files and prints each removed line\n    prefixed with file:line:- in red and each replacement line prefixed\n    with file:line:+ in green. Prompts for confirmation (\'y\') before\n    modifying files in-place. Requires -i and at least one file. When\n    run on a terminal, an interactive editor lets you tweak FIND,\n    REPLACE, flags, the file filter, --include/--exclude regexes and the\n    backup suffix before confirming.\n  -r\n    Recurse on the directories in FILES.\n  --include REGEX\n    Only process files whose basename matches REGEX when -r is used.\n    The pattern is a POSIX regex (BRE by default; -E/-I apply).\n  --exclude REGEX\n    The reverse of --include. Skip files whose basename matches REGEX.\n    This applies to the passed command line files as well.\n  -F (default)\n    Treat FIND as a fixed-string.\n  -R\n    Treat FIND as a regex, negates -F flag.\n  -E\n    Use POSIX Extended Regular Expressions syntax.\n    REG_EXTENDED is passed as the cflag to regexec.\n  -I\n    Ignore case.\n    REG_ICASE is passed as the cflag to regexec.\n  -Z (default)\n    Anchors match newlines.\n    REG_NEWLINE is passed as the cflag to regexec.\n  -z\n    Anchors only match the start or end of the string not newlines, negates -Z flag.\n    You can still use newlines in the FIND string, different from sed.\n    REG_NEWLINE is not passed as the cflag to regexec.\n  -v, --version\n    Print version information and exit.\n  -j N\n    Use N file-processing worker threads (default: nproc).\n  -q, --quiet\n    Suppress status output: the per-file stderr echo from -i and the\n    matching lines in --grep mode (the exit code is still returned).\n  --grep\n    Print the lines that contain FIND (like grep) and exit 0 if any\n    matched, 1 if none, 2 on error. No files are modified. Cannot be\n    combined with -i or -c. Matching lines from named files are\n    prefixed with FILE:, lines from stdin are printed bare.\n    On a terminal, --grep opens a match browser: ESC-j/ESC-k select a\n    match line, Enter prints that FILE:LINE:content to stdout and exits.\n    Up/Down and Ctrl-J/K change the active field.\n\nFIND and REPLACE shall be placed in that exact order.\n\n\\b, \\f, \\n, \\r, \\t, \\v, and \\ooo (octal) in FIND and REPLACE will be unescaped.\nOtherwise, unescaped backslashes will be removed, so use two backslashes for a backslash.\nFor example: \'\\\\(this\\\\)\' and \'\\\\1\' instead of \'\\(this\\)\' and \'\\1\', unlike what\nyou would do with sed.\n\nFilenames shall not start with - as they will be interpreted as a flag.\n\nSingle character flags starting with a single dash can be combined.\nFor example: -EI is equal to -E -I.\n\n-E (Extended Regex) and -I (ignore case) imply -R (Regex), so using -E or -I automatically\nenables -R.\n\nIf no file was passed, read from stdin. A lone - in FILES also reads\nstdin at that point in the argument list.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:351:4: missed: statement clobbers memory: exit (_346);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:423:3: missed: statement clobbers memory: printf ("find-and-replace %s\n", "0.1.0");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:424:3: missed: statement clobbers memory: exit (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:401:4: missed: statement clobbers memory: jstr_re_err (re_ret_535, &G.exclude_re, "--exclude pattern \"%s\" is not a valid regex.\n", _287);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:402:4: missed: statement clobbers memory: exit (_290);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:397:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 397, &__PRETTY_FUNCTION__, "%s: %s", _277, "no argument after --exclude flag.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:388:4: missed: statement clobbers memory: jstr_re_err (re_ret_646, &G.include_re, "--include pattern \"%s\" is not a valid regex.\n", _264);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:389:4: missed: statement clobbers memory: exit (_267);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:384:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 384, &__PRETTY_FUNCTION__, "%s: %s", _253, "no argument after --include flag.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: check_grep_conflicts.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: statement clobbers memory: flush_file_batch.part.0 (&a, &t, &batch);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1052:2: missed: statement clobbers memory: free (batch$data_199);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:928:3: missed: statement clobbers memory: compile_or_die (&t, _653, _649, _652, _651);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:933:2: missed: statement clobbers memory: memset (&root.st, 0, 144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:939:6: missed: statement clobbers memory: _655 = pipeline_run (&root);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:943:4: missed: statement clobbers memory: __builtin_fwrite ("Failed processing stdin.\n", 1, 25, pretmp_461);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:941:4: missed: statement clobbers memory: __builtin_fwrite ("Failed grep on stdin.\n", 1, 22, pretmp_461);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1063:5: missed: statement clobbers memory: exit (_179);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:922:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 922, &__PRETTY_FUNCTION__, "%s: %s", _648, "trying to recursively traverse through directories while reading from stdin.");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:920:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 920, &__PRETTY_FUNCTION__, "%s: %s", _643, "find-and-replace: trying to create a backup file while reading from stdin.");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:784:6: missed: statement clobbers memory: _483 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:784:30: missed: statement clobbers memory: _484 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: missed: statement clobbers memory: _485 = strlen (_1);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _486 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 152B].data, &MEM[(struct jstr_ty *)&G + 152B].size, &MEM[(struct jstr_ty *)&G + 152B].capacity, _1, _485);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: missed: statement clobbers memory: _490 = strlen (_20);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _491 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 176B].data, &MEM[(struct jstr_ty *)&G + 176B].size, &MEM[(struct jstr_ty *)&G + 176B].capacity, _20, _490);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: missed: statement clobbers memory: _495 = strlen (_494);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _496 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 248B].data, &MEM[(struct jstr_ty *)&G + 248B].size, &MEM[(struct jstr_ty *)&G + 248B].capacity, _494, _495);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: missed: statement clobbers memory: _501 = strlen (_500);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _502 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 272B].data, &MEM[(struct jstr_ty *)&G + 272B].size, &MEM[(struct jstr_ty *)&G + 272B].capacity, _500, _501);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _508 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 296B].data, &MEM[(struct jstr_ty *)&G + 296B].size, &MEM[(struct jstr_ty *)&G + 296B].capacity, _506, _507);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _532 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 200B].data, &MEM[(struct jstr_ty *)&G + 200B].size, &MEM[(struct jstr_ty *)&G + 200B].capacity, &init_flags, _531);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:817:3: missed: statement clobbers memory: _536 = confirm_interactive_loop (&t, &G.interactive_find_buf, &G.interactive_rplc_buf, &G.interactive_flags_buf, &G.interactive_files_buf, &G.interactive_include_buf, &G.interactive_exclude_buf, &G.interactive_backup_buf);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:820:17: missed: statement clobbers memory: _541 = jstr_unescape_p (_540);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:823:17: missed: statement clobbers memory: _547 = jstr_unescape_p (_546);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:840:9: missed: statement clobbers memory: _561 = file_filter_pass.constprop.isra (_631, _632);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:843:4: missed: statement clobbers memory: ui_scan_file (&t, _568, _631, _632, _565, _564, _563, _562, &file_matches);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:848:10: missed: statement clobbers memory: fwrite_unlocked (". (some previews omitted)\n", 1, 26, stdout.56_574);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:852:7: missed: statement clobbers memory: _577 = fwrite_unlocked ("Confirm changes? [y/N]: ", 1, 24, stdout.57_576);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:857:7: missed: statement clobbers memory: _583 = fflush (stdout.59_582);
/usr/include/bits/stdio.h:75:10: missed: statement clobbers memory: _594 = __uflow (stdin.63_588);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:870:44: missed: statement clobbers memory: list_602 = malloc (_601);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:875:8: missed: statement clobbers memory: _613 = file_filter_pass.constprop.isra (_633, _634);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:882:4: missed: statement clobbers memory: memset (&root.st, 0, 144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:888:8: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:132:8: statement clobbers memory: _621 = pipeline_run (&root);
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:891:3: missed: considering unrolling loop 1 at BB 4
statement clobbers memory: free (list_602);
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1073:25: missed: statement clobbers memory: _94 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1073:49: missed: statement clobbers memory: _95 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1074:8: missed: statement clobbers memory: _96 = pipeline_ui_finish ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1068:3: missed: statement clobbers memory: fprintf (stderr.23_90, "find-and-replace: %zu file(s) failed during processing.\n", _464);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:889:5: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 889, &__PRETTY_FUNCTION__, "find-and-replace: error processing cached files (find=\"%s\", replace=\"%s\").\n", _627, _626);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:871:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 871, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:863:10: missed: statement clobbers memory: fwrite_unlocked ("Aborted.\n", 1, 9, stderr.61_599);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:865:4: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:858:4: missed: statement clobbers memory: __builtin_fwrite ("find-and-replace: flush error on prompt.\n", 1, 41, stderr.60_587);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:860:4: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:853:4: missed: statement clobbers memory: __builtin_fwrite ("find-and-replace: write error on prompt.\n", 1, 41, stderr.58_581);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:252:2: missed: statement clobbers memory: pipeline_shutdown ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:855:4: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:817:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 817, &__PRETTY_FUNCTION__, "%s", "Interactive loop failed.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:815:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 815, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:792:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 792, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:790:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 790, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:788:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 788, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:786:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 786, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:785:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 785, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:774:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 774, &__PRETTY_FUNCTION__, "%s: -c does not work with stdin.\n", _454);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:772:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 772, &__PRETTY_FUNCTION__, "%s: -c requires -i.\n", _448);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1054:3: missed: statement clobbers memory: __builtin_fwrite ("find-and-replace error: --grep cannot be combined with -i or -c.\n", 1, 65, stderr.22_78);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1055:3: missed: statement clobbers memory: exit (_176);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1008:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c", 1008, &__PRETTY_FUNCTION__, "%s", "Can\'t start the pipeline threads.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:979:8: missed: statement clobbers memory: _11 = strcmp (_1, "-h");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:983:8: missed: statement clobbers memory: _12 = strcmp (_1, "--version");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:983:41: missed: statement clobbers memory: _13 = strcmp (_1, "-v");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:987:3: missed: statement clobbers memory: __builtin_fwrite ("Usage: find-and-replace [FIND] [REPLACE] [OPTIONS]. [FILES].\nOptions:\n  -G (default)\n    Replace first occurrence of FIND with REPLACE.\n  -g\n    Replace all occurrences of FIND with REPLACE, negates -G flag.\n  -i[SUFFIX]\n    Replace files in-place. The default is printing to stdout.\n    If SUFFIX is provided, backup the original file suffixed with SUFFIX.\n  -c\n    Confirm mode. Dry-run scans the files and prints each removed line\n    prefixed with file:line:- in red and each replacement line prefixed\n    with file:line:+ in green. Prompts for confirmation (\'y\') before\n    modifying files in-place. Requires -i and at least one file. When\n    run on a terminal, an interactive editor lets you tweak FIND,\n    REPLACE, flags, the file filter, --include/--exclude regexes and the\n    backup suffix before confirming.\n  -r\n    Recurse on the directories in FILES.\n  --include REGEX\n    Only process files whose basename matches REGEX when -r is used.\n    The pattern is a POSIX regex (BRE by default; -E/-I apply).\n  --exclude REGEX\n    The reverse of --include. Skip files whose basename matches REGEX.\n    This applies to the passed command line files as well.\n  -F (default)\n    Treat FIND as a fixed-string.\n  -R\n    Treat FIND as a regex, negates -F flag.\n  -E\n    Use POSIX Extended Regular Expressions syntax.\n    REG_EXTENDED is passed as the cflag to regexec.\n  -I\n    Ignore case.\n    REG_ICASE is passed as the cflag to regexec.\n  -Z (default)\n    Anchors match newlines.\n    REG_NEWLINE is passed as the cflag to regexec.\n  -z\n    Anchors only match the start or end of the string not newlines, negates -Z flag.\n    You can still use newlines in the FIND string, different from sed.\n    REG_NEWLINE is not passed as the cflag to regexec.\n  -v, --version\n    Print version information and exit.\n  -j N\n    Use N file-processing worker threads (default: nproc).\n  -q, --quiet\n    Suppress status output: the per-file stderr echo from -i and the\n    matching lines in --grep mode (the exit code is still returned).\n  --grep\n    Print the lines that contain FIND (like grep) and exit 0 if any\n    matched, 1 if none, 2 on error. No files are modified. Cannot be\n    combined with -i or -c. Matching lines from named files are\n    prefixed with FILE:, lines from stdin are printed bare.\n    On a terminal, --grep opens a match browser: ESC-j/ESC-k select a\n    match line, Enter prints that FILE:LINE:content to stdout and exits.\n    Up/Down and Ctrl-J/K change the active field.\n\nFIND and REPLACE shall be placed in that exact order.\n\n\\b, \\f, \\n, \\r, \\t, \\v, and \\ooo (octal) in FIND and REPLACE will be unescaped.\nOtherwise, unescaped backslashes will be removed, so use two backslashes for a backslash.\nFor example: \'\\\\(this\\\\)\' and \'\\\\1\' instead of \'\\(this\\)\' and \'\\1\', unlike what\nyou would do with sed.\n\nFilenames shall not start with - as they will be interpreted as a flag.\n\nSingle character flags starting with a single dash can be combined.\nFor example: -EI is equal to -E -I.\n\n-E (Extended Regex) and -I (ignore case) imply -R (Regex), so using -E or -I automatically\nenables -R.\n\nIf no file was passed, read from stdin. A lone - in FILES also reads\nstdin at that point in the argument list.\n", 1, 3213, fp_102);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:984:4: missed: statement clobbers memory: printf ("find-and-replace %s\n", "0.1.0");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:973:3: missed: statement clobbers memory: __builtin_fwrite ("Usage: find-and-replace [FIND] [REPLACE] [OPTIONS]. [FILES].\nOptions:\n  -G (default)\n    Replace first occurrence of FIND with REPLACE.\n  -g\n    Replace all occurrences of FIND with REPLACE, negates -G flag.\n  -i[SUFFIX]\n    Replace files in-place. The default is printing to stdout.\n    If SUFFIX is provided, backup the original file suffixed with SUFFIX.\n  -c\n    Confirm mode. Dry-run scans the files and prints each removed line\n    prefixed with file:line:- in red and each replacement line prefixed\n    with file:line:+ in green. Prompts for confirmation (\'y\') before\n    modifying files in-place. Requires -i and at least one file. When\n    run on a terminal, an interactive editor lets you tweak FIND,\n    REPLACE, flags, the file filter, --include/--exclude regexes and the\n    backup suffix before confirming.\n  -r\n    Recurse on the directories in FILES.\n  --include REGEX\n    Only process files whose basename matches REGEX when -r is used.\n    The pattern is a POSIX regex (BRE by default; -E/-I apply).\n  --exclude REGEX\n    The reverse of --include. Skip files whose basename matches REGEX.\n    This applies to the passed command line files as well.\n  -F (default)\n    Treat FIND as a fixed-string.\n  -R\n    Treat FIND as a regex, negates -F flag.\n  -E\n    Use POSIX Extended Regular Expressions syntax.\n    REG_EXTENDED is passed as the cflag to regexec.\n  -I\n    Ignore case.\n    REG_ICASE is passed as the cflag to regexec.\n  -Z (default)\n    Anchors match newlines.\n    REG_NEWLINE is passed as the cflag to regexec.\n  -z\n    Anchors only match the start or end of the string not newlines, negates -Z flag.\n    You can still use newlines in the FIND string, different from sed.\n    REG_NEWLINE is not passed as the cflag to regexec.\n  -v, --version\n    Print version information and exit.\n  -j N\n    Use N file-processing worker threads (default: nproc).\n  -q, --quiet\n    Suppress status output: the per-file stderr echo from -i and the\n    matching lines in --grep mode (the exit code is still returned).\n  --grep\n    Print the lines that contain FIND (like grep) and exit 0 if any\n    matched, 1 if none, 2 on error. No files are modified. Cannot be\n    combined with -i or -c. Matching lines from named files are\n    prefixed with FILE:, lines from stdin are printed bare.\n    On a terminal, --grep opens a match browser: ESC-j/ESC-k select a\n    match line, Enter prints that FILE:LINE:content to stdout and exits.\n    Up/Down and Ctrl-J/K change the active field.\n\nFIND and REPLACE shall be placed in that exact order.\n\n\\b, \\f, \\n, \\r, \\t, \\v, and \\ooo (octal) in FIND and REPLACE will be unescaped.\nOtherwise, unescaped backslashes will be removed, so use two backslashes for a backslash.\nFor example: \'\\\\(this\\\\)\' and \'\\\\1\' instead of \'\\(this\\)\' and \'\\1\', unlike what\nyou would do with sed.\n\nFilenames shall not start with - as they will be interpreted as a flag.\n\nSingle character flags starting with a single dash can be combined.\nFor example: -EI is equal to -E -I.\n\n-E (Extended Regex) and -I (ignore case) imply -R (Regex), so using -E or -I automatically\nenables -R.\n\nIf no file was passed, read from stdin. A lone - in FILES also reads\nstdin at that point in the argument list.\n", 1, 3213, stderr.1_6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:292:3: note: Considering inline candidate grep_msg_release/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:292:3: optimized:  Inlining grep_msg_release/363 into batch_flush/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:283:31: note: Considering inline candidate grep_msg_alloc/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:283:31: missed:   will not early inline: batch_flush/364->grep_msg_alloc/362, call is cold and code would grow at least by 13
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:350:3: note: Considering inline candidate batch_flush/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:350:3: optimized:  Inlining batch_flush/364 into send_one_match/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:412:5: note: Considering inline candidate batch_flush/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:412:5: optimized:  Inlining batch_flush/364 into scan_content/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:408:4: note: Considering inline candidate send_one_match/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:408:4: missed:   will not early inline: scan_content/366->send_one_match/365, call is cold and code would grow at least by 35
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:375:19: note: Considering inline candidate cfg_accept/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:375:19: missed:   will not early inline: scan_content/366->cfg_accept/360, call is cold and code would grow at least by 42
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:197:9: missed:   not inlinable: spmc_chan_is_closed/6 -> __atomic_load_1/9, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:173:2: missed:   not inlinable: spmc_chan_close/5 -> __atomic_store_1/8, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: missed:   not inlinable: spmc_chan_try_recv/4 -> __atomic_store_8/7, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:140:22: missed:   not inlinable: spmc_chan_try_recv/4 -> __atomic_load_8/10, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: missed:   not inlinable: spmc_chan_try_recv/4 -> __atomic_load_8/10, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:113:3: missed:   not inlinable: spmc_chan_recv/3 -> spsc_backoff/11, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:111:7: missed:   not inlinable: spmc_chan_recv/3 -> __atomic_load_1/9, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: missed:   not inlinable: spmc_chan_recv/3 -> __atomic_store_8/7, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:105:22: missed:   not inlinable: spmc_chan_recv/3 -> __atomic_load_8/10, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:102:21: missed:   not inlinable: spmc_chan_recv/3 -> __atomic_fetch_add_8/12, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:77:3: missed:   not inlinable: spmc_chan_send/2 -> spsc_backoff/11, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:73:4: missed:   not inlinable: spmc_chan_send/2 -> __atomic_store_8/7, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:70:22: missed:   not inlinable: spmc_chan_send/2 -> __atomic_load_8/10, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:67:7: missed:   not inlinable: spmc_chan_send/2 -> __atomic_load_1/9, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:39:2: missed:   not inlinable: spmc_chan_init/1 -> __atomic_store_1/8, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:38:2: missed:   not inlinable: spmc_chan_init/1 -> __atomic_store_8/7, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:37:3: missed:   not inlinable: spmc_chan_init/1 -> __atomic_store_8/7, function body not available
Unit growth for small function inlining: 147->147 (0%)

Inlined 0 calls, eliminated 0 functions

BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:175:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:73:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_16, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:74:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_18, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:75:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_20, 0, 0);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:177:6: missed: statement clobbers memory: _1 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:445:3: note: Considering inline candidate grep_msg_release/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:445:3: optimized:  Inlining grep_msg_release/363 into send_kind/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:441:31: note: Considering inline candidate grep_msg_alloc/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:441:31: missed:   will not early inline: send_kind/367->grep_msg_alloc/362, call is cold and code would grow at least by 13
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:440:2: note: Considering inline candidate batch_flush/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:440:2: optimized:  Inlining batch_flush/364 into send_kind/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:65:1: note: ***** Analysis failed with vector mode V4QI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:483:7: optimized:   Inlining jstr_io_readfile_len_j/284 into rescan_all/368 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:482:7: optimized:   Inlining jstr_reserve_j/34 into rescan_all/368 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:491:2: note: Considering inline candidate send_kind/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:491:2: missed:   will not early inline: rescan_all/368->send_kind/367, call is cold and code would grow at least by 14
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:487:3: note: Considering inline candidate scan_content/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:487:3: missed:   will not early inline: rescan_all/368->scan_content/366, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:4: note: Considering inline candidate scan_content/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:4: missed:   will not early inline: rescan_all/368->scan_content/366, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:469:2: note: Considering inline candidate batch_discard/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:469:2: missed:   will not early inline: rescan_all/368->batch_discard/361, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: node 0x287e9f18 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: op template: G.eflags = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	stmt 0 G.eflags = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	stmt 1 G.cflags = 4;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	children 0x287e9fb8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: node (constant) 0x287e9fb8 (max_nunits=1, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	{ 0, 4 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: node 0x287eaa58 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	children 0x287eaaf8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: node (external) 0x287eaaf8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: Cost model analysis for part in loop 1:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: node 0x287eac38 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	children 0x287eacd8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: node (external) 0x287eacd8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: Cost model analysis for part in loop 1:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea058 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:714:43: 	stmt 1 missed: MEM <size_t> [(void *)&batch + 16B] = batch$cap_263;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea0f8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: statement clobbers memory: send_ret_97 = pipeline_grep_work_send (worker_65, res_77);
node 0x287ea0f8 (max_nunits=2, refcnt=7) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_108 = PHI <batch$size_261(274), 0(271)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	[l] stmt 0 batch$size_108 = PHI <batch$size_261(274), 0(271)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	[l] stmt 1 batch$cap_263 = PHI <batch$cap_606(274), 0(271)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea198 0x287ea9b8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea198 (max_nunits=2, refcnt=2) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_261 = PHI <batch$size_301(34), batch$size_301(86), batch$size_301(56), batch$size_301(64), batch$size_108(90), batch$size_650(110), batch$size_262(146), batch$size_108(123), batch$size_301(57), batch$size_301(48), batch$size_301(38), batch$size_301(65), batch$size_301(67), batch$size_301(60), batch$size_301(61), batch$size_301(62)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_261 = PHI <batch$size_301(34), batch$size_301(86), batch$size_301(56), batch$size_301(64), batch$size_108(90), batch$size_650(110), batch$size_262(146), batch$size_108(123), batch$size_301(57), batch$size_301(48), batch$size_301(38), batch$size_301(65), batch$size_301(67), batch$size_301(60), batch$size_301(61), batch$size_301(62)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_606 = PHI <batch$cap_623(34), batch$cap_623(86), batch$cap_623(56), batch$cap_623(64), batch$cap_263(90), batch$cap_234(110), batch$cap_896(146), batch$cap_263(123), batch$cap_623(57), batch$cap_623(48), batch$cap_623(38), batch$cap_623(65), batch$cap_623(67), batch$cap_623(60), batch$cap_623(61), batch$cap_623(62)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea238 0x287ea238 0x287ea238 0x287ea238 0x287ea0f8 0x287ea418 0x287ea5f8 0x287ea0f8 0x287ea238 0x287ea238 0x287ea238 0x287ea238 0x287ea238 0x287ea238 0x287ea238 0x287ea238
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea238 (max_nunits=2, refcnt=12) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_301 = PHI <0(28), batch$size_593(29)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_301 = PHI <0(28), batch$size_593(29)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_623 = PHI <batch$cap_263(28), batch$cap_584(29)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea2d8 0x287ea378
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node (external) 0x287ea2d8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	{ 0, batch$cap_263 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea378 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_593 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_593 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_584 = MEM <size_t> [(void *)&batch + 16B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea418 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_650 = PHI <0(93), batch$size_580(94)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_650 = PHI <0(93), batch$size_580(94)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_234 = PHI <batch$cap_263(93), batch$cap_537(94)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea4b8 0x287ea558
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node (external) 0x287ea4b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	{ 0, batch$cap_263 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea558 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_580 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_580 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_537 = MEM <size_t> [(void *)&batch + 16B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea5f8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_262 = PHI <_443(129), batch$size_286(140), batch$size_286(133)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_262 = PHI <_443(129), batch$size_286(140), batch$size_286(133)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_896 = PHI <batch$cap_440(129), batch$cap_242(140), batch$cap_242(133)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea738 0x287ea7d8 0x287ea7d8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node (external) 0x287ea738 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	{ _443, batch$cap_440 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea7d8 (max_nunits=2, refcnt=2) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_286 = PHI <0(131), batch$size_499(132)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_286 = PHI <0(131), batch$size_499(132)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_242 = PHI <batch$cap_263(131), batch$cap_492(132)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea878 0x287ea918
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node (external) 0x287ea878 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	{ 0, batch$cap_263 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ea918 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_499 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 batch$size_499 = MEM <size_t> [(void *)&batch + 8B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_492 = MEM <size_t> [(void *)&batch + 16B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node (constant) 0x287ea9b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eab98 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 MEM <size_t> [(void *)&batch + 16B] = batch$cap_263;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea0f8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287ead78 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_108;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 MEM <size_t> [(void *)&batch + 16B] = batch$cap_263;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea0f8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eae18 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_385;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_385;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 MEM <size_t> [(void *)&batch + 16B] = batch$cap_603;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287eaeb8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eaeb8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_385 = PHI <batch$size_108(130)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	[l] stmt 0 batch$size_385 = PHI <batch$size_108(130)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_603 = PHI <batch$cap_263(130)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea0f8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eaf58 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_386;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_386;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 MEM <size_t> [(void *)&batch + 16B] = batch$cap_607;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287eaff8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eaff8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:179:8: op template: note: batch$size_386 = PHI <batch$size_108(111)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: considering unrolling loop 1 at BB 4
	[l] stmt 0 batch$size_386 = PHI <batch$size_108(111)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 considering unrolling loop with constant number of iterations
batch$cap_607 = PHI <batch$cap_263(111)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: considering unrolling loop with runtime-computable number of iterations
note: 	children 0x287ea0f8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eb098 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: MEM <size_t> [(void *)&batch + 8B] = batch$size_608;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 0 MEM <size_t> [(void *)&batch + 8B] = batch$size_608;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 MEM <size_t> [(void *)&batch + 16B] = batch$cap_503;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287eb138
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: node 0x287eb138 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: op template: batch$size_608 = PHI <batch$size_261(147)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	[l] stmt 0 batch$size_608 = PHI <batch$size_261(147)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	stmt 1 batch$cap_503 = PHI <batch$cap_606(147)>
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: 	children 0x287ea198
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: Cost model analysis for part in loop 0:
  Vector cost: 60
  Scalar cost: 96
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: note: Cost model analysis for part in loop 1:
  Vector cost: 220
  Scalar cost: 156
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:969:1: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: node 0x287eb1d8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	children 0x287eb278
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: node (external) 0x287eb278 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: Cost model analysis for part in loop 0:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: node 0x287eb318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	children 0x287eb3b8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: node (external) 0x287eb3b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: Cost model analysis for part in loop 0:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: optimized: basic block part vectorized using 8 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: node 0x287e9f18 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: op template: G.eflags = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	stmt 0 G.eflags = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	stmt 1 G.cflags = 4;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	children 0x287e9fb8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: node (constant) 0x287e9fb8 (max_nunits=1, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: 	{ 0, 4 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: ------>vectorizing SLP node starting from: G.eflags = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: create vector_type-pointer variable to type: vector(2) int  vectorizing a pointer ref: G.eflags
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: created &G.eflags
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: add new stmt: MEM <vector(2) int> [(int *)&G + 8B] = { 0, 4 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:188:11: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: node 0x287eaa58 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	children 0x287eaaf8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: node (external) 0x287eaaf8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: ------>vectorizing SLP node starting from: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: created &root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&root + 192B] = _37;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:731:11: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: node 0x287eac38 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	children 0x287eacd8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: node (external) 0x287eacd8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: ------>vectorizing SLP node starting from: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: created &root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&root + 192B] = _378;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:500:9: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: node 0x287eb1d8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	children 0x287eb278
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: node (external) 0x287eb278 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: ------>vectorizing SLP node starting from: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: created &root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&root + 192B] = _528;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:936:9: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: node 0x287eb318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: op template: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	stmt 0 root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	stmt 1 root.t = &t;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	children 0x287eb3b8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: node (external) 0x287eb3b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: 	{ &a, &t }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: ------>vectorizing SLP node starting from: root.a = &a;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: created &root.a
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&root + 192B] = _662;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:885:11: note: ***** The result for vector mode V32QI would be the same
BB 233 is always executed in loop 4
BB 213 is always executed in loop 5
BB 68 is always executed in loop 3
BB 26 is always executed in loop 1
BB 12 is always executed in loop 2
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:590:2: note: Considering inline candidate scan_content/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:590:2: missed:   will not early inline: handle_result/370->scan_content/366, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:587:31: note: Considering inline candidate cache_add/369.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:587:31: missed:   will not early inline: handle_result/370->cache_add/369, call is cold and code would grow at least by 56
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:579:3: note: Considering inline candidate send_kind/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:579:3: missed:   will not early inline: handle_result/370->send_kind/367, call is cold and code would grow at least by 14
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:571:4: note: Considering inline candidate send_kind/367BB 13 is always executed in loop 2
.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:571:4: missed: BB 4 is always executed in loop 1
  will not early inline: handle_result/370loop 1's coldest_outermost_loop is 1, ->send_kind/367hotter_than_inner_loop is NULL
, call is cold and code would grow at least by 14
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:127:2: note: Considering inline candidate cfg_clear/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:127:2: missed:   will not early inline: cfg_compile/359->cfg_clear/358, call is cold and code would grow at least by 30
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:126:2: note: Considering inline candidate batch_discard/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:126:2: missed:   will not early inline: cfg_compile/359->BB 5 is always executed in loop 1
batch_discard/361, call is cold and code would grow at least by 9
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:37:3: missed: /usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_24, i_31, 0);
failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:199:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:36:23: missed: /usr/include/bits/stdio.h:103:10: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:37:3: missed: statement clobbers memory: statement clobbers memory: _22 = __overflow (__stream_13, _21);
__atomic_store_8 (__atomic_store_ptr_24, i_31, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:37:3: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_24, i_31, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:201:6: missed: statement clobbers memory: _1 = ui_ok ();
BB 4 is always executed in loop 1
/usr/include/bits/stdio.h:103:10: missed: loop 1's coldest_outermost_loop is 1, statement clobbers memory: _22 = __overflow (__stream_13, _21);
hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:37:3: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_24, i_31, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:38:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_20, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:39:2: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:736:2: statement clobbers memory: note: __atomic_store_1 (__atomic_store_ptr_22, 0, 0);
Considering inline candidate cfg_clear/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:736:2: missed:   will not early inline: grep_worker_thread/373->cfg_clear/358, call is cold and code would grow at least by 30
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:730:2: note: Considering inline candidate batch_discard/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:730:2: missed:   will not early inline: grep_worker_thread/373->batch_discard/361, call is cold and code would grow at least by 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:728:4: note: Considering inline candidate retire_free_all/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:728:4: missed:   will not early inline: grep_worker_thread/373->retire_free_all/371, call is cold and code would grow at least by 10
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:724:3: note: Considering inline candidate retire_free_all/371.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:724:3: missed:   will not early inline: grep_worker_thread/373->retire_free_all/371, call is cold and code would grow at least by 10
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:707:4: note: Considering inline candidate send_kind/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:707:4: missed:   will not early inline: grep_worker_thread/373->send_kind/367, call is cold and code would grow at least by 14
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:702:5: note: Considering inline candidate handle_result/370.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:702:5: missed:   will not early inline: grep_worker_thread/373->handle_result/370, growth 48 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:697:7: note: Considering inline candidate retire_step/372.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:697:7: missed:   will not early inline: grep_worker_thread/373->retire_step/372, call is cold and code would grow at least by 36
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:694:4: note: Considering inline candidate rescan_all/368.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:694:4: missed:   will not early inline: grep_worker_thread/373->rescan_all/368, call is cold and code would grow at least by 60
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:692:4: note: BB 4 is always executed in loop 1
Considering inline candidate cfg_compile/359.
loop 1's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:692:4: hotter_than_inner_loop is NULL
missed:   will not early inline: grep_worker_thread/373->cfg_compile/359, call is cold and code would grow at least by 56
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:28:1: note: ***** Analysis failed with vector mode V4QI
BB 5 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: optimized: sinking common stores with same value to spin
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:101:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:101:11: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:98:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:108:20: missed: statement clobbers memory: c_10 = malloc (192);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:111:17: missed: statement clobbers memory: slots_12 = calloc (n_3, 8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:114:6: missed: statement clobbers memory: _2 = spsc_chan_init (c_10, slots_12, n_3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:119:2: missed: statement clobbers memory: free (slots_12);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:120:2: missed: statement clobbers memory: free (c_10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:120:2: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:120:2: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:715:7: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:715:7: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:203:8: not vectorized: Infinite loop detected.
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:715:7: considering unrolling loop 1 at BB 4
missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:715:7: missed: not vectorized: Infinite loop detected.
considering unrolling loop with constant number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: note: considering unrolling loop with runtime-computable number of iterations
vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:661:28: missed: statement clobbers memory: job_75 = pipeline_work_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:642:29: missed: statement clobbers memory: root_69 = pipeline_root_get ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:650:31: missed: statement clobbers memory: epoch_71 = pipeline_root_epoch ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:651:7: missed: statement clobbers memory: _2 = pipeline_root_get ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:661:28: missed: statement clobbers memory: job_75 = pipeline_work_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:665:9: missed: statement clobbers memory: _3 = __atomic_load_1 (__atomic_load_ptr_104, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:669:5: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:677:31: missed: statement clobbers memory: res_77 = result_alloc (worker_65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:682:8: missed: statement clobbers memory: _9 = __atomic_load_1 (__atomic_load_ptr_82, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:483:2: missed: statement clobbers memory: memset (_34, 0, 176);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:490:19: missed: statement clobbers memory: b_190 = malloc (24);
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _203 = jstr_reserve (_202, _201, _200, _199);
/usr/local/include/jstr/io.h:803:123: missed: statement clobbers memory: _209 = jstr_io_readfile_len (_202, _201, _200, _208, 0, _207);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:502:6: missed: statement clobbers memory: _214 = process_buffer_compute (_45, b_213, _43, _42, _40, _37, &changed);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:513:3: missed: statement clobbers memory: io_write_inplace_temp (b_213, pretmp_170, pretmp_169);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:510:7: missed: statement clobbers memory: _227 = io_write_inplace_backup (b_213, pretmp_170, pretmp_169, _224);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:403:2: missed: statement clobbers memory: memset (_26, 0, 176);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:408:18: missed: statement clobbers memory: b_136 = malloc (24);
/usr/local/include/jstr/io.h:1107:56: missed: statement clobbers memory: _148 = jstr_io_readstdin (_147, _146, _145);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:436:7: missed: statement clobbers memory: _176 = process_buffer_compute (_33, b_140, _32, _31, _30, _29, &changed);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:421:20: missed: statement clobbers memory: tmp_162 = malloc (24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: missed: statement clobbers memory: _167 = grep_scan_to_buf.part.0.isra (_33, _182, _183, 0B, 0, _32, _31, tmp_162, _166);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:446:3: missed: statement clobbers memory: jstr_free_j (tmp_162);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:447:3: missed: statement clobbers memory: free (tmp_162);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:687:6: missed: statement clobbers memory: process_job (_25, &buf, _24, _23, _22, _21, _20, _19, _18, _17, _14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:707:23: missed: statement clobbers memory: _47 = malloc (24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:713:4: missed: statement clobbers memory: free (job_75);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:714:82: missed: statement clobbers memory: send_ret_95 = pipeline_done_send (worker_65, res_77);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:714:43: missed: statement clobbers memory: send_ret_97 = pipeline_grep_work_send (worker_65, res_77);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:717:4: missed: statement clobbers memory: __atomic_fetch_add_8 (_52, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:573:7: missed: statement clobbers memory: _238 = __atomic_load_1 (__atomic_load_ptr_237, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: missed: statement clobbers memory: maybe_send_eos.part.0 (root_69, worker_65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:613:2: missed: statement clobbers memory: __atomic_fetch_add_8 (_125, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:573:7: missed: statement clobbers memory: _127 = __atomic_load_1 (__atomic_load_ptr_109, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: missed: statement clobbers memory: maybe_send_eos.part.0 (root_69, worker_65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:673:5: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_101, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:613:2: missed: statement clobbers memory: __atomic_fetch_add_8 (_129, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:573:7: missed: statement clobbers memory: _131 = __atomic_load_1 (__atomic_store_ptr_101, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:636:1: missed: statement clobbers memory: maybe_send_eos.part.0 (root_69, worker_65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:655:4: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:644:8: missed: statement clobbers memory: _1 = pipeline_stopping ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:647:4: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:709:7: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 709, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:716:5: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c", 716, &__PRETTY_FUNCTION__, "%s", "Can\'t publish processing result.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:722:3: missed: statement clobbers memory: jstr_free_j (buf.9_53);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:723:2: missed: statement clobbers memory: free (buf.9_53);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:36:23: note: considering unrolling loop 1 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: node 0x243ba948 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	children 0x243ba9e8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: node (constant) 0x243ba9e8 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: node 0x243baa88 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	children 0x243bab28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: node (constant) 0x243bab28 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: node 0x243ba948 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	children 0x243ba9e8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: node (constant) 0x243ba9e8 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 1000000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:654:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: node 0x243baa88 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	children 0x243bab28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: node (constant) 0x243bab28 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 1000000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:646:20: note: ***** The result for vector mode V32QI would be the same
BB 13 is always executed in loop 2
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:102:6: note: considering unrolling loop 1 at BB 6
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:477:7: missed:   not inlinable: rescan_all.isra/425 -> xstat/385, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: rescan_all.isra/425 -> jstr_reserve/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:482:7: missed:   not inlinable: rescan_all.isra/425 -> __builtin_expect/386, function body not available
/usr/local/include/jstr/io.h:803:123: missed:   not inlinable: rescan_all.isra/425 -> jstr_io_readfile_len/388, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:483:7: missed:   not inlinable: rescan_all.isra/425 -> __builtin_expect/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:484:4: missed:   not inlinable: rescan_all.isra/425 -> jstr_free_j/382, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:488:3: missed:   not inlinable: rescan_all.isra/425 -> jstr_free_j/382, function body not available
missed:   not inlinable: scan_content.part.0.isra/424 -> batch_flush.part.0/418, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:398:36: missed:   not inlinable: scan_content.part.0.isra/424 -> jstr_memmem_exec/391, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:392:15: missed:   not inlinable: scan_content.part.0.isra/424 -> jstr_re_search_len/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:382:34: missed:   not inlinable: scan_content.part.0.isra/424 -> memchr/389, function body not available
/usr/local/include/jstr/macros.h:897:12: missed:   not inlinable: jstr_internal_verr.constprop/423 -> __errno_location/404, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/423 -> strerror/405, function body not available
/usr/local/include/jstr/macros.h:899:8: missed:   not inlinable: jstr_internal_verr.constprop/423 -> fprintf/407, function body not available
/usr/local/include/jstr/macros.h:902:8: missed:   not inlinable: jstr_internal_verr.constprop/423 -> vfprintf/408, function body not available
/usr/local/include/jstr/macros.h:934:2: missed:   not inlinable: jstr_internal_errdie.constprop/422 -> __builtin_va_start/401, function body not available
/usr/local/include/jstr/macros.h:935:2: missed:   not inlinable: jstr_internal_errdie.constprop/422 -> jstr_internal_verr.constprop/423, function not inlinable
/usr/local/include/jstr/macros.h:936:2: missed:   not inlinable: jstr_internal_errdie.constprop/422 -> __builtin_va_end/402, function body not available
/usr/local/include/jstr/macros.h:937:2: missed:   not inlinable: jstr_internal_errdie.constprop/422 -> exit/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:286:2: missed:   not inlinable: batch_flush.part.0/418 -> memcpy/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:289:6: missed:   not inlinable: batch_flush.part.0/418 -> pipeline_grep_msg_send/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:291:4: missed:   not inlinable: batch_flush.part.0/418 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:258:6: missed:   not inlinable: grep_msg_release.part.0/416 -> pipeline_grep_msg_return_try_send/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:259:3: missed:   not inlinable: grep_msg_release.part.0/416 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:236:3: missed:   not inlinable: grep_msg_alloc.part.0/415 -> jstr_internal_errdie.constprop/422, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:736:2: missed:   not inlinable: grep_worker_thread/373 -> cfg_clear/358, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:735:2: missed:   not inlinable: grep_worker_thread/373 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:733:3: missed:   not inlinable: grep_worker_thread/373 -> jstr_free_j/382, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:3: missed:   not inlinable: grep_worker_thread/373 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:727:21: missed:   not inlinable: grep_worker_thread/373 -> pipeline_grep_retire_try_recv/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:17: missed:   not inlinable: grep_worker_thread/373 -> pipeline_grep_msg_return_try_recv/380, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:721:4: missed:   not inlinable: grep_worker_thread/373 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:715:4: missed:   not inlinable: grep_worker_thread/373 -> spsc_backoff/379, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:699:26: missed:   not inlinable: grep_worker_thread/373 -> pipeline_worker_count/378, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:701:18: missed:   not inlinable: grep_worker_thread/373 -> pipeline_grep_work_try_recv/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:687:17: missed:   not inlinable: grep_worker_thread/373 -> pipeline_grep_cfg_try_recv/376, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:693:4: missed:   not inlinable: grep_worker_thread/373 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:682:14: missed:   not inlinable: grep_worker_thread/373 -> procfs_mem_available/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:655:4: missed:   not inlinable: retire_step/372 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:654:7: missed:   not inlinable: retire_step/372 -> pipeline_retire_node_return_try_send/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:653:3: missed:   not inlinable: retire_step/372 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed:   not inlinable: retire_step/372 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:641:16: missed:   not inlinable: retire_step/372 -> pipeline_grep_retire_try_recv/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:617:2: missed:   not inlinable: retire_free_all/371 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:616:2: missed:   not inlinable: retire_free_all/371 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed:   not inlinable: retire_free_all/371 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:591:2: missed:   not inlinable: handle_result/370 -> ui_result_free/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:584:3: missed:   not inlinable: handle_result/370 -> ui_result_free/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:580:3: missed:   not inlinable: handle_result/370 -> ui_result_free/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:569:3: missed:   not inlinable: handle_result/370 -> ui_result_free/411, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:531:2: missed:   not inlinable: cache_add/369 -> memcpy/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:530:3: missed:   not inlinable: cache_add/369 -> jstr_internal_errdie.constprop/422, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:529:6: missed:   not inlinable: cache_add/369 -> __builtin_expect/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:528:24: missed:   not inlinable: cache_add/369 -> malloc/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:527:2: missed:   not inlinable: cache_add/369 -> memset/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:523:4: missed:   not inlinable: cache_add/369 -> jstr_internal_errdie.constprop/422, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:522:7: missed:   not inlinable: cache_add/369 -> __builtin_expect/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:521:49: missed:   not inlinable: cache_add/369 -> realloc/412, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:444:6: missed:   not inlinable: send_kind/367 -> pipeline_grep_msg_send/397, function body not available
missed:   not inlinable: send_kind/367 -> batch_flush.part.0/418, --param max-inline-insns-auto limit reached
missed:   not inlinable: send_one_match/365 -> batch_flush.part.0/418, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:335:2: missed:   not inlinable: send_one_match/365 -> memcpy/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:333:2: missed:   not inlinable: send_one_match/365 -> memcpy/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:331:6: missed:   not inlinable: send_one_match/365 -> __builtin_expect/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:330:30: missed:   not inlinable: send_one_match/365 -> malloc/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:237:2: missed:   not inlinable: grep_msg_alloc/362 -> memset/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:235:6: missed:   not inlinable: grep_msg_alloc/362 -> __builtin_expect/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:234:28: missed:   not inlinable: grep_msg_alloc/362 -> calloc/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:232:25: missed:   not inlinable: grep_msg_alloc/362 -> pipeline_grep_msg_return_try_recv/380, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed:   not inlinable: batch_discard/361 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:187:20: missed:   not inlinable: cfg_accept/360 -> jstr_re_match_len/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:185:20: missed:   not inlinable: cfg_accept/360 -> jstr_re_match_len/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:182:21: missed:   not inlinable: cfg_accept/360 -> jstr_memrchr/393, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:180:25: missed:   not inlinable: cfg_accept/360 -> jstr_strstr_len/392, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:154:27: missed:   not inlinable: cfg_compile/359 -> jstr_re_comp/383, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:152:27: missed:   not inlinable: cfg_compile/359 -> jstr_re_comp/383, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:150:3: missed:   not inlinable: cfg_compile/359 -> jstr_memmem_comp/384, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:147:25: missed:   not inlinable: cfg_compile/359 -> jstr_re_comp/383, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:127:2: missed:   not inlinable: cfg_compile/359 -> cfg_clear/358, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:103:2: missed:   not inlinable: cfg_clear/358 -> memset/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:102:3: missed:   not inlinable: cfg_clear/358 -> jstr_re_free/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:100:3: missed:   not inlinable: cfg_clear/358 -> jstr_re_free/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:98:3: missed:   not inlinable: cfg_clear/358 -> jstr_re_free/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:96:2: missed:   not inlinable: cfg_clear/358 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:95:2: missed:   not inlinable: cfg_clear/358 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:94:2: missed:   not inlinable: cfg_clear/358 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:93:2: missed:   not inlinable: cfg_clear/358 -> free/375, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:702:5: optimized:  Inlined handle_result/370 into grep_worker_thread/373 which now has time 5928.409462 and size 136, net change of -9.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:587:31: optimized:  Inlined cache_add/369 into handle_result/370 which now has time 8546.258575 and size 57, net change of -11.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:491:2: missed:   not inlinable: rescan_all.isra/425 -> send_kind/367, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:707:4: missed:   not inlinable: grep_worker_thread/373 -> send_kind/367, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:579:3: missed:   not inlinable: handle_result/370 -> send_kind/367, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:571:4: missed:   not inlinable: handle_result/370 -> send_kind/367, --param max-inline-insns-auto limit reached
optimized:  Inlined grep_msg_release.part.0/426 into send_kind/367 which now has time 43.705900 and size 24, net change of +5.
optimized:  Inlined grep_msg_release.part.0/416 into batch_flush.part.0/418 which now has time 129.087728 and size 39, net change of -5.
missed:   not inlinable: scan_content/366 -> scan_content.part.0.isra/424, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:408:4: optimized:  Inlined send_one_match/365 into scan_content.part.0.isra/424 which now has time 1121.305962 and size 123, net change of -12.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:692:4: optimized:  Inlined cfg_compile/359 into grep_worker_thread/373 which now has time 9594.145905 and size 261, net change of -13.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:694:4: optimized:  Inlined rescan_all.isra/425 into grep_worker_thread/373 which now has time 16971.903259 and size 321, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:4: BB 4 is always executed in loop 1
missed:   not inlinable: loop 1's coldest_outermost_loop is 1, rescan_all.isra/425 -> hotter_than_inner_loop is NULL
scan_content/366, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:487:3: missed:   not inlinable: rescan_all.isra/425 -> scan_content/366, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:590:2: missed:   not inlinable: handle_result/370 -> scan_content/366, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:375:19: optimized:  Inlined cfg_accept/360 into scan_content/366 which now has time 44.812373 and size 59, net change of -7.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:697:7: optimized:  Inlined retire_step/372 into grep_worker_thread/373 which now has time 17137.089691 and size 357, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:728:4: optimized:  Inlined retire_free_all/427 into grep_worker_thread/373 which now has time 18428.693054 and size 368, net change of +11.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:441:31: optimized:  Inlined grep_msg_alloc/428 into send_kind/367 which now has time 63.205900 and size 37, net change of +13.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:126:2: optimized:  Inlined batch_discard/429 into cfg_compile/359 which now has time 20706.065033 and size 78, net change of +9.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:469:2: optimized:  Inlined batch_discard/430 into rescan_all.isra/425 which now has time 22983.437012 and size 65, net change of +9.
missed:   not inlinable: grep_msg_alloc/362 -> grep_msg_alloc.part.0/415, call is unlikely and code size would grow
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:283:31: optimized:  Inlined grep_msg_alloc/362 into batch_flush.part.0/418 which now has time 148.587728 and size 52, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:724:3: optimized:  Inlined retire_free_all/371 into grep_worker_thread/373 which now has time 23068.794586 and size 398, net change of -6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:730:2: optimized:  Inlined batch_discard/361 into grep_worker_thread/373 which now has time 23201.340027 and size 407, net change of -4.
Unit growth for small function inlining: 747->712 (-5%)

Inlined 24 calls, eliminated 16 functions

/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:223:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:225:6: missed: statement clobbers memory: _1 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _22 = __overflow (__stream_13, _21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:67:7: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:71:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:71:6: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:63:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:67:7: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:67:7: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:70:22: missed: statement clobbers memory: _8 = __atomic_load_8 (__atomic_load_ptr_22, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:77:3: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:73:4: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_33, _10, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: node 0x402071c8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: op template: _4 = c_18(D)->tail;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: 	stmt 0 _5 = c_18(D)->mask;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: 	stmt 1 _4 = c_18(D)->tail;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Cost model analysis for part in loop 1:
  Vector cost: 28
  Scalar cost: 28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: Root stmt: _6 = _4 & _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: node 0x402071c8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: op template: _4 = c_18(D)->tail;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: 	stmt 0 _5 = c_18(D)->mask;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: 	stmt 1 _4 = c_18(D)->tail;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: ------>vectorizing SLP node starting from: _4 = c_18(D)->tail;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: transform load.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: c_18(D)->tail
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: created vectp.25_35
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: add new stmt: vectp.25_36 = vectp.25_35 + 18446744073709551608;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: add new stmt: vect__4.26_37 = MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.25_36];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:69:48: note: ***** The result for vector mode V32QI would be the same
BB 3 is always executed in loop 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:147:3: loop 1's coldest_outermost_loop is 1, missed: hotter_than_inner_loop is NULL
statement clobbers memory: free (_2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:148:2: missed: statement clobbers memory: free (c_5(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:148:2: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:148:2: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:227:8: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:77:3: note: considering unrolling loop 1 at BB 3
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:93:2: missed: statement clobbers memory: free (_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:94:2: missed: statement clobbers memory: free (_2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:95:2: missed: statement clobbers memory: free (_3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:96:2: missed: statement clobbers memory: free (_4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:98:3: missed: statement clobbers memory: jstr_re_free (&C.regex);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:100:3: missed: statement clobbers memory: jstr_re_free (&C.inc_re);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:102:3: missed: statement clobbers memory: jstr_re_free (&C.exc_re);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:103:2: missed: statement clobbers memory: memset (&C, 0, 4424);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:104:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:104:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:176:7: missed: statement clobbers memory: _2 = __atomic_load_1 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:179:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:179:6: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:171:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:176:7: missed: statement clobbers memory: _2 = __atomic_load_1 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:174:16: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_19, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:176:7: missed: statement clobbers memory: _2 = __atomic_load_1 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:178:23: missed: statement clobbers memory: _4 = __atomic_load_8 (__atomic_load_ptr_23, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:39:3: missed: statement clobbers memory: sched_yield ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:37:3: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:181:4: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_19, _12, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x2014eba8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x2014ec48
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x2014ec48 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x2014eba8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x2014ec48
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x2014ec48 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 100000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** The result for vector mode V32QI would be the same
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.126_21, 58);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.123_15, 58);
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:41:2: note: considering unrolling loop 1 at BB 3
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:105:22: missed: statement clobbers memory: _6 = __atomic_load_8 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:111:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:111:6: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:99:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:105:22: missed: statement clobbers memory: _6 = __atomic_load_8 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:102:21: missed: statement clobbers memory: pos_19 = __atomic_fetch_add_8 (_1, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:105:22: missed: statement clobbers memory: _6 = __atomic_load_8 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:111:7: missed: statement clobbers memory: _10 = __atomic_load_1 (__atomic_load_ptr_23, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:113:3: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_21, _9, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:108:4: note: ***** Analysis failed with vector mode V4QI
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
BB 22 is always executed in loop 5
BB 17 is always executed in loop 4
BB 9 is always executed in loop 3
BB 4 is always executed in loop 1
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: _3 = strerror (err_2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: ret_7 = fprintf (stderr.23_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c", line_5(D), func_6(D), err_2, _3);
/usr/local/include/jstr/macros.h:902:8: missed: statement clobbers memory: ret_10 = vfprintf (stderr.24_8, "%s", args_9(D));
/usr/local/include/jstr/macros.h:903:5: note: ***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/macros.h:903:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _124 = __overflow (__stream_72, _123);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _116 = __overflow (__stream_68, _115);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _102 = __overflow (__stream_65, _101);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _86 = __overflow (__stream_57, _85);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1181:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1181:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1179:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1179:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:113:3: note: considering unrolling loop 1 at BB 3
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1177:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1177:8: considering unrolling loop with constant number of iterations
missed: not vectorized: unsupported control flow in loop.
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1175:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1175:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1169:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _86 = __overflow (__stream_57, _85);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _102 = __overflow (__stream_65, _101);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _116 = __overflow (__stream_68, _115);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _124 = __overflow (__stream_72, _123);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _86 = __overflow (__stream_57, _85);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1176:8: missed: statement clobbers memory: fwrite_unlocked (_12, 1, _7, stdout.121_11);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _102 = __overflow (__stream_65, _101);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.123_15, 58);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _116 = __overflow (__stream_68, _115);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1180:2: missed: statement clobbers memory: ui_print_size_t (_18);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _124 = __overflow (__stream_72, _123);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.126_21, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1183:8: missed: statement clobbers memory: fwrite_unlocked (_27, 1, _22, stdout.128_26);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.129_28, 10);
/usr/include/bits/stdio.h:93:10: note: ***** Analysis failed with vector mode V4DI
/usr/include/bits/stdio.h:93:10: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 22 is always executed in loop 5
BB 17 is always executed in loop 4
BB 9 is always executed in loop 3
BB 4 is always executed in loop 1
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:210:6: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_16, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:212:22: missed: statement clobbers memory: _3 = __atomic_load_8 (__atomic_load_ptr_19, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:213:22: missed: statement clobbers memory: _4 = __atomic_load_8 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:217:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_19, _12, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:216:16: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:661:28: note: considering unrolling loop 2 at BB 14
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:642:29: note: considering unrolling loop 1 at BB 5
/usr/local/include/jstr/macros.h:934:2: missed: statement clobbers memory: __builtin_va_start (&args, 0);
/usr/local/include/jstr/macros.h:935:2: missed: statement clobbers memory: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c", line_1(D), func_2(D), "%s", &args);
/usr/local/include/jstr/macros.h:936:2: missed: statement clobbers memory: __builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: statement clobbers memory: exit (1);
/usr/local/include/jstr/macros.h:937:2: note: ***** Analysis failed with vector mode VOID
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_15, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:144:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_15, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:135:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_15, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_15, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:140:22: missed: statement clobbers memory: _6 = __atomic_load_8 (__atomic_load_ptr_18, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:144:7: missed: statement clobbers memory: _23 = .ATOMIC_COMPARE_EXCHANGE (__atomic_load_ptr_15, _1, _7, 264, 4, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_25, _9, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:147:4: note: ***** Analysis failed with vector mode V4QI
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:236:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c", 236, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:236:3: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:138:23: note: considering unrolling loop 1 at BB 3
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:244:23: missed: statement clobbers memory: _2 = __atomic_load_8 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:250:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:250:6: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:239:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:244:23: missed: statement clobbers memory: _2 = __atomic_load_8 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:242:16: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_17, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:244:23: missed: statement clobbers memory: _2 = __atomic_load_8 (__atomic_load_ptr_19, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:250:7: missed: statement clobbers memory: _9 = __atomic_load_1 (__atomic_load_ptr_21, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:39:3: missed: statement clobbers memory: sched_yield ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:37:3: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:247:4: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_17, _8, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x201dbbc8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x201dbc68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x201dbc68 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node 0x201dbbc8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	stmt 1 ts.tv_nsec = 100000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	children 0x201dbc68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: node (constant) 0x201dbc68 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: 	{ 0, 100000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 100000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:35:13: note: ***** The result for vector mode V32QI would be the same
BB 3 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:173:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_2, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:174:1: note: ***** Analysis failed with vector mode VOID
BB 7 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1181:8: note: considering unrolling loop 5 at BB 22
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1179:8: note: considering unrolling loop 4 at BB 17
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1177:8: note: considering unrolling loop 3 at BB 9
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1175:8: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:291:4: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:41:2: missed: note: considering unrolling loop 1 at BB 3
statement clobbers memory: free (_9);
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:290:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:291:4: missed: statement clobbers memory: free (_9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:279:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:291:4: missed: statement clobbers memory: free (_9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:232:25: missed: statement clobbers memory: msg_26 = pipeline_grep_msg_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:234:28: missed: statement clobbers memory: msg_27 = calloc (1, 4128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:237:2: missed: statement clobbers memory: memset (msg_31, 0, 4128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:286:2: missed: statement clobbers memory: memcpy (_5, &batch, _4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:289:6: missed: statement clobbers memory: _7 = pipeline_grep_msg_send (msg_31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:291:4: missed: statement clobbers memory: free (_9);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:258:6: missed: statement clobbers memory: _32 = pipeline_grep_msg_return_try_send (msg_31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:259:3: missed: statement clobbers memory: free (msg_31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:279:1: missed: statement clobbers memory: grep_msg_alloc.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:197:9: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_4, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spmc.c:197:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: node 0x410cd318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: op template: msg_31->count = batch_n.19_3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	stmt 0 msg_31->count = batch_n.19_3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	stmt 1 msg_31->files_matched = batch_files.21_6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	children 0x410cd458
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: node (external) 0x410cd458 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	{ batch_n.19_3, batch_files.21_6 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: Cost model analysis for part in loop 0:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: node 0x410cd318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: op template: msg_31->count = batch_n.19_3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	stmt 0 msg_31->count = batch_n.19_3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	stmt 1 msg_31->files_matched = batch_files.21_6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	children 0x410cd458
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: node (external) 0x410cd458 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: 	{ batch_n.19_3, batch_files.21_6 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: ------>vectorizing SLP node starting from: msg_31->count = batch_n.19_3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: msg_31->count
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: created vectp.86_11
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.86_11] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:287:13: note: ***** The result for vector mode V32QI would be the same
BB 7 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:290:24: note: considering unrolling loop 1 at BB 8
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:276:22: missed: statement clobbers memory: _1 = __atomic_load_8 (__atomic_load_ptr_12, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:277:22: missed: statement clobbers memory: _2 = __atomic_load_8 (__atomic_load_ptr_15, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:281:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_load_ptr_12, _8, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:280:26: note: ***** Analysis failed with vector mode V4QI
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c -o /tmp/far-gcc-remarks/pipeline.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:305:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_2, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:306:1: note: ***** Analysis failed with vector mode VOID
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_36, 59);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:329:9: missed: statement clobbers memory: _1 = __atomic_load_1 (__atomic_load_ptr_4, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/spsc.c:329:9: note: ***** Analysis failed with vector mode VOID
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _27 = __overflow (__stream_14, _26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:277:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:277:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:273:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _27 = __overflow (__stream_14, _26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:275:6: missed: statement clobbers memory: _1 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _27 = __overflow (__stream_14, _26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:278:2: missed: statement clobbers memory: ui_print_size_t (line_17(D));
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_36, 59);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:280:2: missed: statement clobbers memory: ui_print_size_t (col_19(D));
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_29, 72);
/usr/include/bits/stdio.h:110:10: note: ***** Analysis failed with vector mode V4DI
/usr/include/bits/stdio.h:110:10: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:277:8: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 17 is always executed in loop 2
BB 15 is always executed in loop 2
BB 13 is always executed in loop 2
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
cc -Iinclude -I/usr/local/include -O2 -march=native -Wpedantic -pedantic -Wall -Wextra -Wuninitialized -Wshadow -Warray-bounds -Wnull-dereference -Wformat -Wunused -Wwrite-strings -pthread -fopt-info-all -MMD -MP -c /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c -o /tmp/far-gcc-remarks/ui.o
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:414:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:414:6: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:373:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:382:34: missed: statement clobbers memory: nl_32 = memchr (p_29, 10, _31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:180:25: missed: statement clobbers memory: _13 = jstr_strstr_len (fname_5(D), fname_len_6(D), _12, _11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:182:21: missed: statement clobbers memory: base_14 = jstr_memrchr (fname_5(D), 47, fname_len_6(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:185:20: missed: statement clobbers memory: _22 = jstr_re_match_len (&C.inc_re, base_18, base_len_20, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:187:20: missed: statement clobbers memory: _24 = jstr_re_match_len (&C.exc_re, base_18, base_len_20, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:382:34: missed: statement clobbers memory: nl_32 = memchr (p_29, 10, _31);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:398:36: missed: statement clobbers memory: hit_47 = jstr_memmem_exec (&C.twoway, p_29, line_len_35, _46, _36);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:392:15: missed: statement clobbers memory: _40 = jstr_re_search_len (&C.regex, line_data_39, line_len_35, &rm, _38);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:330:30: missed: statement clobbers memory: block_70 = malloc (_69);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:333:2: missed: statement clobbers memory: memcpy (block_70, fname_5(D), fname_len_6(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:335:2: missed: statement clobbers memory: memcpy (_76, line_data_39, line_len_35);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:373:1: missed: statement clobbers memory: batch_flush.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:373:1: missed: statement clobbers memory: batch_flush.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: node 0x4111d4a8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: op template: MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].content_len = line_len_35;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	stmt 0 MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].content_len = line_len_35;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	stmt 1 MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].match_off = moff_65;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	children 0x4111d5e8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: node (external) 0x4111d5e8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	{ line_len_35, moff_65 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Cost model analysis for part in loop 2:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: ***** Analysis succeeded with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: node 0x4111d688 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: op template: MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].content_len = line_len_35;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	stmt 0 MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].content_len = line_len_35;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	stmt 1 MEM <struct grep_line_ty[64]> [(struct grep_line_ty *)&batch][batch_n.13_79].match_off = moff_65;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	children 0x4111d408
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: node (external) 0x4111d408 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: 	{ line_len_35, moff_65 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: Cost model analysis for part in loop 2:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:342:18: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:328:5: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:328:5: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:328:5: note: ***** Analysis failed with vector mode V4QI
BB 17 is always executed in loop 2
BB 15 is always executed in loop 2
BB 13 is always executed in loop 2
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:755:18: missed: statement clobbers memory: nread_30 = read (0, &c, 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:785:3: missed: statement clobbers memory: tcgetattr (0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:788:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:792:12: missed: statement clobbers memory: _2 = read (0, &seq[0], 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:809:9: missed: statement clobbers memory: _10 = read (0, &seq[1], 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:814:9: missed: statement clobbers memory: _12 = read (0, &seq[2], 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:818:3: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:804:4: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:798:4: missed: statement clobbers memory: tcsetattr (0, 0, &raw);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: ***** Analysis succeeded with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: node 0x389a04c8 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: op template: raw.c_cc[5] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	stmt 0 raw.c_cc[5] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	stmt 1 raw.c_cc[6] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	children 0x389a0568
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: node (constant) 0x389a0568 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	{ 1, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0608 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a06a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a06a8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0748 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a07e8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a07e8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0888 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0928
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0928 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a09c8 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0a68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0a68 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0b08 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0ba8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0ba8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: node 0x389a0c48 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	children 0x389a0ce8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: node (constant) 0x389a0ce8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: node 0x389a0d88 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	children 0x389a0e28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: node (constant) 0x389a0e28 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: node 0x389a04c8 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: op template: raw.c_cc[5] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	stmt 0 raw.c_cc[5] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	stmt 1 raw.c_cc[6] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	children 0x389a0568
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: node (constant) 0x389a0568 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: 	{ 1, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 1, 0 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:787:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0608 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a06a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a06a8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0748 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a07e8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a07e8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0888 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0928
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0928 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a09c8 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0a68
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0a68 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node 0x389a0b08 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	children 0x389a0ba8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: node (constant) 0x389a0ba8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: 	{ 0, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:381:25: note: considering unrolling loop 2 at BB 13
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:817:19: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: node 0x389a0c48 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	children 0x389a0ce8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: node (constant) 0x389a0ce8 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:803:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: node 0x389a0d88 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	children 0x389a0e28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: node (constant) 0x389a0e28 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: ------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: create vector_type-pointer variable to type: vector(2) unsigned char  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:797:20: note: ***** The result for vector mode V32QI would be the same
BB 20 is always executed in loop 1
BB 17 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:778:13: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:778:34: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:777:33: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:777:33: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:757:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:778:13: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:778:34: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:763:5: missed: statement clobbers memory: jstr_re_free (&G.regex);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:791:4: missed: statement clobbers memory: jstr_memmem_comp (t_51(D), find_52(D), find_len_53(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:768:21: missed: statement clobbers memory: ret_56 = jstr_re_comp (&G.regex, find_52(D), _13);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:787:6: missed: statement clobbers memory: snprintf (err_buf_57(D), err_size_58(D), "Replace backreference \\%zu exceeds find capture groups (%zu)", max_backref_75, _26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:771:7: missed: statement clobbers memory: regerror (ret_56, &G.regex.reg, err_buf_57(D), err_size_58(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: node 0x244b7ef8 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: op template: G.compiled_regex = want_regex_47;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	stmt 0 G.compiled_regex = want_regex_47;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	stmt 1 G.compiled_cflags = _33;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	children 0x244b8038
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: node (external) 0x244b8038 (max_nunits=1, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	{ want_regex_47, _33 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: optimized: basic block part vectorized using 8 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: node 0x244b7ef8 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: op template: G.compiled_regex = want_regex_47;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	stmt 0 G.compiled_regex = want_regex_47;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	stmt 1 G.compiled_cflags = _33;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	children 0x244b8038
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: node (external) 0x244b8038 (max_nunits=1, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: 	{ want_regex_47, _33 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: ------>vectorizing SLP node starting from: G.compiled_regex = want_regex_47;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: create vector_type-pointer variable to type: vector(2) int  vectorizing a pointer ref: G.compiled_regex
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: created &G.compiled_regex
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: add new stmt: MEM <vector(2) int> [(int *)&G + 72B] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:793:20: note: ***** The result for vector mode V32QI would be the same
BB 21 is always executed in loop 1
BB 18 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:873:17: note: considering unrolling loop 4 at BB 224
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:838:33: note: considering unrolling loop 5 at BB 204
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:303:3: note: considering unrolling loop 3 at BB 77
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:1012:6: note: considering unrolling loop 1 at BB 35
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/main.c:577:31: note: considering unrolling loop 2 at BB 14
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/process.c:777:33: note: considering unrolling loop 1 at BB 21
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:438:1: missed: statement clobbers memory: batch_flush.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:232:25: missed: statement clobbers memory: msg_15 = pipeline_grep_msg_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:234:28: missed: statement clobbers memory: msg_16 = calloc (1, 4128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:237:2: missed: statement clobbers memory: memset (msg_20, 0, 4128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:444:6: missed: statement clobbers memory: _2 = pipeline_grep_msg_send (msg_20);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:258:6: missed: statement clobbers memory: _21 = pipeline_grep_msg_return_try_send (msg_20);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:259:3: missed: statement clobbers memory: free (msg_20);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:438:1: missed: statement clobbers memory: grep_msg_alloc.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:438:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:438:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:60:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:60:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:80:1: missed: statement clobbers memory: restore_terminal.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:84:2: missed: statement clobbers memory: _exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:84:2: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:84:2: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: _3 = strerror (err_2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: ret_7 = fprintf (stderr.130_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", line_5(D), func_6(D), err_2, _3);
/usr/local/include/jstr/macros.h:902:8: missed: statement clobbers memory: ret_10 = vfprintf (stderr.131_8, "%s", args_9(D));
/usr/local/include/jstr/macros.h:903:5: note: ***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/macros.h:903:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/usr/local/include/jstr/macros.h:934:2: missed: statement clobbers memory: __builtin_va_start (&args, 0);
/usr/local/include/jstr/macros.h:935:2: missed: statement clobbers memory: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", line_1(D), func_2(D), "%s", &args);
/usr/local/include/jstr/macros.h:936:2: missed: statement clobbers memory: __builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: statement clobbers memory: exit (1);
/usr/local/include/jstr/macros.h:937:2: note: ***** Analysis failed with vector mode VOID
/usr/local/include/jstr/builder.h:1001:103: missed: statement clobbers memory: _26 = jstr_assign_len (_25, _24, _23, _2, _1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:696:15: missed: statement clobbers memory: _7 = jstr_unescape_p (_6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 695, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:695:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:715:4: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1379:26: missed: statement clobbers memory: p_14 = malloc (_4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1382:2: missed: statement clobbers memory: memcpy (p_14, _2, _1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1381:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 1381, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1381:3: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1381:3: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 86 is always executed in loop 7
BB 84 is always executed in loop 14
BB 78 is always executed in loop 13
BB 81 is always executed in loop 6
BB 76 is always executed in loop 12
BB 73 is always executed in loop 5
BB 63 is always executed in loop 4
BB 65 is always executed in loop 3
BB 36 is always executed in loop 11
BB 22 is always executed in loop 8
BB 20 is always executed in loop 10
BB 7 is always executed in loop 9
BB 32 is always executed in loop 2
BB 32 is always executed in loop 1
BB 4 is always executed in loop 1
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is NULL
loop 14's coldest_outermost_loop is 14, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
loop 13's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
loop 12's coldest_outermost_loop is 12, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 11's coldest_outermost_loop is 11, hotter_than_inner_loop is 1
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 10's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 9's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:679:1: optimized: sinking common stores with same value to tmp
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:679:1: optimized: sinking common stores with same value to st
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:60:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:60:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:16: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:3: missed: statement clobbers memory: free (_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_206);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_201);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_193);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:17: missed: statement clobbers memory: msg_54 = pipeline_grep_msg_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: statement clobbers memory: free (_137);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:472:11: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:21: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:477:7: missed: statement clobbers memory: _78 = xstat (pretmp_355, &st);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_123);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_119);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:731:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:3: missed: statement clobbers memory: free (_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_206);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:727:54: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:727:54: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:614:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_201);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:614:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_193);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:54: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:54: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:529:5: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:529:5: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:699:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:699:24: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:701:50: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:701:50: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:647:31: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: statement clobbers memory: free (_137);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:687:47: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:687:47: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:470:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:470:23: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_123);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_119);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:679:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:701:18: missed: statement clobbers memory: res_46 = pipeline_grep_work_try_recv (w_23);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:17: missed: statement clobbers memory: msg_54 = pipeline_grep_msg_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:16: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:3: missed: statement clobbers memory: free (_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:472:11: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:21: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:477:7: missed: statement clobbers memory: _78 = xstat (pretmp_355, &st);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_119);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_123);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: statement clobbers memory: free (_137);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_193);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_201);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_206);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:682:14: missed: statement clobbers memory: _1 = procfs_mem_available ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:687:17: missed: statement clobbers memory: cfg_37 = pipeline_grep_cfg_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_119);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:127:2: missed: statement clobbers memory: cfg_clear ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:150:3: missed: statement clobbers memory: jstr_memmem_comp (&C.twoway, _97, _98);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:147:25: missed: statement clobbers memory: _109 = jstr_re_comp (&C.regex, _97, _107);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:152:27: missed: statement clobbers memory: _113 = jstr_re_comp (&C.inc_re, _112, _111);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:154:27: missed: statement clobbers memory: _117 = jstr_re_comp (&C.exc_re, _116, _115);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:693:4: missed: statement clobbers memory: free (cfg_37);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_123);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:477:7: missed: statement clobbers memory: _78 = xstat (pretmp_355, &st);
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _82 = jstr_reserve (&tmp.data, &tmp.size, &tmp.capacity, _80);
/usr/local/include/jstr/io.h:803:123: missed: statement clobbers memory: _88 = jstr_io_readfile_len (&tmp.data, &tmp.size, &tmp.capacity, _87, 0, _86);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:487:3: missed: statement clobbers memory: scan_content (_93, _92, &tmp);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:488:3: missed: statement clobbers memory: jstr_free_j (&tmp);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:484:4: missed: statement clobbers memory: jstr_free_j (&tmp);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:473:4: missed: statement clobbers memory: scan_content (pretmp_355, _75, _74);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:491:2: missed: statement clobbers memory: send_kind (2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:641:16: missed: statement clobbers memory: _127 = pipeline_grep_retire_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:648:3: missed: statement clobbers memory: free (_137);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:653:3: missed: statement clobbers memory: free (_140);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:654:7: missed: statement clobbers memory: _141 = pipeline_retire_node_return_try_send (prephitmp_344);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:655:4: missed: statement clobbers memory: free (prephitmp_344);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:699:26: missed: statement clobbers memory: _6 = pipeline_worker_count ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:701:18: missed: statement clobbers memory: res_46 = pipeline_grep_work_try_recv (w_23);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:521:49: missed: statement clobbers memory: tmp_169 = realloc (pretmp_356, prephitmp_348);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:527:2: missed: statement clobbers memory: memset (_177, 0, 56);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:528:24: missed: statement clobbers memory: _179 = malloc (_178);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:531:2: missed: statement clobbers memory: memcpy (_179, _155, _154);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:538:17: missed: not vectorized: more than one data ref in stmt: *file_176.content = *_150;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:590:2: missed: statement clobbers memory: scan_content (_161, _154, iftmp.35_162);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:591:2: missed: statement clobbers memory: ui_result_free (res_46);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:584:3: missed: statement clobbers memory: ui_result_free (res_46);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:579:3: missed: statement clobbers memory: send_kind (3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:580:3: missed: statement clobbers memory: ui_result_free (res_46);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:569:3: missed: statement clobbers memory: ui_result_free (res_46);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:571:4: missed: statement clobbers memory: send_kind (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:715:4: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:707:4: missed: statement clobbers memory: send_kind (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:530:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c", 530, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:523:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c", 523, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:17: missed: statement clobbers memory: msg_54 = pipeline_grep_msg_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:721:4: missed: statement clobbers memory: free (msg_54);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_193);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:616:2: missed: statement clobbers memory: free (_196);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:617:2: missed: statement clobbers memory: free (retire_cur.3_10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:727:21: missed: statement clobbers memory: pending_57 = pipeline_grep_retire_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:615:3: missed: statement clobbers memory: free (_201);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:616:2: missed: statement clobbers memory: free (_204);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:617:2: missed: statement clobbers memory: free (pending_57);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:212:3: missed: statement clobbers memory: free (_206);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:732:3: missed: statement clobbers memory: free (_14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:733:3: missed: statement clobbers memory: jstr_free_j (_15);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:735:2: missed: statement clobbers memory: free (cache.8_17);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:736:2: missed: statement clobbers memory: cfg_clear ();
BB 16 is always executed in loop 2
BB 7 is always executed in loop 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: node 0x40fd31c8 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: op template: C.use_regex = _106;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	stmt 0 C.use_regex = _106;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	stmt 1 C.cflags = _107;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	children 0x40fd3268
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: node 0x40fd3268 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: op template: _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	[l] stmt 0 _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	[l] stmt 1 _107 = *cfg_37.cflags;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: Cost model analysis for part in loop 2:
  Vector cost: 40
  Scalar cost: 56
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: node 0x40fd3308 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: op template: C.exclude_len = _104;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 0 C.exclude_len = _104;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 1 C.limit = _105;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	children 0x40fd33a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: node 0x40fd33a8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: op template: _104 = *cfg_37.exclude_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 0 _104 = *cfg_37.exclude_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 1 _105 = *cfg_37.limit;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: Cost model analysis for part in loop 2:
  Vector cost: 32
  Scalar cost: 56
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: node 0x40fd3448 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: op template: *file_176.fname_len = _154;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	stmt 0 *file_176.fname_len = _154;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	stmt 1 *file_176.size = _153;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	children 0x40fd3588
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: node (external) 0x40fd3588 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	{ _154, _153 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: Cost model analysis for part in loop 4:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: optimized: basic block part vectorized using 8 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: node 0x40fd31c8 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: op template: C.use_regex = _106;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	stmt 0 C.use_regex = _106;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	stmt 1 C.cflags = _107;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	children 0x40fd3268
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: node 0x40fd3268 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: op template: _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	[l] stmt 0 _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: 	[l] stmt 1 _107 = *cfg_37.cflags;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: ------>vectorizing SLP node starting from: _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: transform load.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: create vector_type-pointer variable to type: vector(2) int  vectorizing a pointer ref: *cfg_37.use_regex
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: created vectp.121_225
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: add new stmt: vect__106.122_321 = MEM <vector(2) int> [(int *)vectp.121_225];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: add new stmt: vectp.121_357 = vectp.121_225 + 4;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: extracting lane for live stmt _106 = *cfg_37.use_regex;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: extracting lane for live stmt _107 = *cfg_37.cflags;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: ------>vectorizing SLP node starting from: C.use_regex = _106;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: vect_is_simple_use: operand *cfg_37.use_regex, type of def: internal
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: create vector_type-pointer variable to type: vector(2) int  vectorizing a pointer ref: C.use_regex
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: created &C.use_regex
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: add new stmt: MEM <vector(2) int> [(int *)&C + 80B] = vect__106.122_321;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:138:14: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: node 0x40fd3308 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: op template: C.exclude_len = _104;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 0 C.exclude_len = _104;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 1 C.limit = _105;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	children 0x40fd33a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: node 0x40fd33a8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: op template: _104 = *cfg_37.exclude_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 0 _104 = *cfg_37.exclude_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: 	stmt 1 _105 = *cfg_37.limit;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: ------>vectorizing SLP node starting from: _104 = *cfg_37.exclude_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: transform load.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: *cfg_37.exclude_len
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: created vectp.126_219
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: add new stmt: vect__104.127_217 = MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.126_219];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: ------>vectorizing SLP node starting from: C.exclude_len = _104;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: vect_is_simple_use: operand *cfg_37.exclude_len, type of def: internal
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: C.exclude_len
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: created &C.exclude_len
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)&C + 64B] = vect__104.127_217;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:136:16: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: node 0x40fd3448 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: op template: *file_176.fname_len = _154;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:301:1: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: optimized: 	stmt 0 *file_176.fname_len = _154;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: sinking common stores with same value to note: raw	stmt 1 *file_176.size = _153;

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	children 0x40fd3588
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: node (external) 0x40fd3588 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: 	{ _154, _153 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: ------>vectorizing SLP node starting from: *file_176.fname_len = _154;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: *file_176.fname_len
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: created vectp.131_208
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.131_208] = _212;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:533:18: note: ***** The result for vector mode V32QI would be the same
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _93 = __overflow (pretmp_79, _92);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _66 = __overflow (__stream_49, _65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:251:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:251:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:319:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:319:6: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:301:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _66 = __overflow (__stream_49, _65);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _93 = __overflow (pretmp_79, _92);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed: statement clobbers memory: _1 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:303:6: missed: statement clobbers memory: _5 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:305:6: missed: statement clobbers memory: _9 = tcgetattr (0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:307:17: missed: not vectorized: more than one data ref in stmt: raw = orig_termios;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:315:6: missed: statement clobbers memory: _17 = tcsetattr (0, 2, &raw);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _66 = __overflow (__stream_49, _65);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed: statement clobbers memory: term_home ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:249:6: missed: statement clobbers memory: _78 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _93 = __overflow (pretmp_79, _92);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:325:6: missed: statement clobbers memory: _28 = fflush (stdout.61_27);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:329:2: missed: statement clobbers memory: atexit (restore_terminal);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:330:2: missed: statement clobbers memory: signal (2, handle_signal);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:331:2: missed: statement clobbers memory: signal (15, handle_signal);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:332:2: missed: statement clobbers memory: signal (3, handle_signal);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: node 0x38bcb068 (max_nunits=2, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: op template: raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: 	stmt 0 raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: 	stmt 1 raw.c_cc[6] = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: 	children 0x38bcb108
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: node (constant) 0x38bcb108 (max_nunits=1, refcnt=1) vector(2) unsigned char
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: 	{ 0, 1 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: optimized: basic block part vectorized using 2 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: BB 88 is always executed in loop 7
note: Vectorizing SLP tree:
BB 86 is always executed in loop 14
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: BB 80 is always executed in loop 13
node 0x38bcb068 (max_nunits=2, refcnt=1)BB 83 is always executed in loop 6
 BB 78 is always executed in loop 12
vector(2) unsigned charBB 75 is always executed in loop 5

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: BB 65 is always executed in loop 4
note: BB 67 is always executed in loop 3
op template: raw.c_cc[5] = 0;
BB 37 is always executed in loop 11
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: BB 23 is always executed in loop 8
	stmt 0 BB 21 is always executed in loop 10
raw.c_cc[5] = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: BB 7 is always executed in loop 9
note: BB 32 is always executed in loop 2
	stmt 1 raw.c_cc[6] = 1;
BB 32 is always executed in loop 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: BB 4 is always executed in loop 1
	children 0x38bcb108loop 7's coldest_outermost_loop is 7, 
hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: loop 14's coldest_outermost_loop is 14, node (constant) 0x38bcb108 (max_nunits=1, refcnt=1)hotter_than_inner_loop is NULL
 loop 6's coldest_outermost_loop is 6, vector(2) unsigned charhotter_than_inner_loop is NULL

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: loop 13's coldest_outermost_loop is 6, note: hotter_than_inner_loop is NULL
	{ loop 12's coldest_outermost_loop is 12, 0hotter_than_inner_loop is NULL
, loop 5's coldest_outermost_loop is 5, 1hotter_than_inner_loop is NULL
 }
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: hotter_than_inner_loop is NULL
note: loop 4's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
------>vectorizing SLP node starting from: raw.c_cc[5] = 0;
loop 11's coldest_outermost_loop is 11, hotter_than_inner_loop is 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: loop 2's coldest_outermost_loop is 1, transform store.
hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: hotter_than_inner_loop is NULL
note: loop 10's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
create vector_type-pointer variable to type: loop 9's coldest_outermost_loop is 1, vector(2) unsigned charhotter_than_inner_loop is NULL
  vectorizing a pointer ref: raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: created &raw.c_cc[5]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: add new stmt: MEM <vector(2) unsigned char> [(unsigned char *)&raw + 22B] = { 0, 1 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:314:18: note: ***** The result for vector mode V32QI would be the same
BB 16 is always executed in loop 2
BB 7 is always executed in loop 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:139:21: note: Considering inline candidate parse_env_workers/349.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:139:21: missed:   will not early inline: default_workers/350->parse_env_workers/349, growth 17 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:251:8: note: considering unrolling loop 2 at BB 13
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:319:6: note: considering unrolling loop 1 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: note: Considering inline candidate default_workers/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: missed:   will not early inline: pipeline_worker_count/352->default_workers/350, call is cold and code would grow at least by 8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:952:18: note: Considering inline candidate pipeline_result_return_try_recv/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:952:18: missed:   will not early inline: free_state/384->pipeline_result_return_try_recv/363, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:946:18: note: Considering inline candidate pipeline_retire_node_return_try_recv/359.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:946:18: optimized:  Inlining pipeline_retire_node_return_try_recv/359 into free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:941:17: note: Considering inline candidate pipeline_grep_msg_return_try_recv/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:941:17: optimized:  Inlining pipeline_grep_msg_return_try_recv/361 into free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:917:9: note: Considering inline candidate pipeline_ui_ack_recv/382.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:917:9: missed:   will not early inline: pipeline_ui_finish/383->pipeline_ui_ack_recv/382, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1103:3: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1103:3: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1102:3: note: Considering inline candidate stop_ui_and_grep/385.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1102:3: missed:   will not early inline: pipeline_start/386->stop_ui_and_grep/385, call is cold and code would grow at least by 16
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1098:3: note: Considering inline candidate pipeline_root_set/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1098:3: missed:   will not early inline: pipeline_start/386->pipeline_root_set/354, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1092:3: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1092:3: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1091:3: note: Considering inline candidate stop_ui_and_grep/385.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1091:3: missed:   will not early inline: pipeline_start/386->stop_ui_and_grep/385, call is cold and code would grow at least by 16
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1087:3: note: Considering inline candidate pipeline_root_set/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1087:3: missed:   will not early inline: pipeline_start/386->pipeline_root_set/354, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1076:3: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1076:3: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1067:3: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1067:3: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1062:4: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1062:4: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1054:3: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1054:3: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1040:4: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1040:4: missed:   will not early inline: pipeline_start/386->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1021:25: note: Considering inline candidate default_workers/350.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1021:25: missed:   will not early inline: pipeline_start/386->default_workers/350, call is cold and code would grow at least by 8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1138:2: note: Considering inline candidate free_state/384.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1138:2: missed:   will not early inline: pipeline_shutdown/387->free_state/384, call is cold and code would grow at least by 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1137:2: note: Considering inline candidate stop_ui_and_grep/385.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1137:2: missed:   will not early inline: pipeline_shutdown/387->stop_ui_and_grep/385, call is cold and code would grow at least by 16
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1249:18: note: Considering inline candidate pipeline_done_try_recv/368.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1249:18: missed:   will not early inline: pipeline_run/389->pipeline_done_try_recv/368, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1257:5: note: Considering inline candidate process_result/388.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1257:5: missed:   will not early inline: pipeline_run/389->process_result/388, growth 34 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1230:22: note: Considering inline candidate pipeline_ui_ack_recv/382.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1230:22: missed:   will not early inline: pipeline_run/389->pipeline_ui_ack_recv/382, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:95: note: Considering inline candidate pipeline_start/386.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:95: missed:   will not early inline: pipeline_run/389->pipeline_start/386, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:731:23: note: considering unrolling loop 7 at BB 97
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: note: considering unrolling loop 14 at BB 94
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:614:23: note: considering unrolling loop 13 at BB 87
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:727:54: note: considering unrolling loop 6 at BB 90
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:614:23: note: considering unrolling loop 12 at BB 85
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:720:54: note: considering unrolling loop 5 at BB 81
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:703:9: note: considering unrolling loop 4 at BB 71
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:699:51: note: considering unrolling loop 3 at BB 73
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:647:31: note: considering unrolling loop 11 at BB 41
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:470:23: note: considering unrolling loop 8 at BB 26
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: note: considering unrolling loop 10 at BB 23
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:211:23: note: considering unrolling loop 9 at BB 8
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:695:8: note: considering unrolling loop 2 at BB 35
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/grep_worker.c:685:7: note: considering unrolling loop 1 at BB 4
/usr/local/include/jstr/builder.h:119:42: optimized:   Inlining jstr_empty/31 into jstr_empty_j/32 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:108:6: optimized:   Inlining jstr_append_len_j/43 into ui_append/344 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:168:9: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:168:9: missed:   will not early inline: ui_append_line_number/346->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1019:2: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1027:2: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1028:2: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1035:30: missed:   not inlinable: pipeline_start.part.0/427 -> calloc/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1036:40: missed:   not inlinable: pipeline_start.part.0/427 -> calloc/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1037:34: missed:   not inlinable: pipeline_start.part.0/427 -> calloc/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1039:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1039:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1039:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1040:4: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1041:4: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spmc_chan_init/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:135:6:  -> optimized: __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   Inlining   not inlinable: jstr_pushback_j/61pipeline_start.part.0/427 into  -> ui_append_char/345spsc_chan_init/408 (always_inline).
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1054:3: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1055:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_init/408, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1062:4: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1066:6: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_create/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1066:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1067:3: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1068:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1071:6: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_create/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1071:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1074:9: missed:   not inlinable: pipeline_start.part.0/427 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1075:3: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1076:3: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1077:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_create/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1086:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1088:3: missed:   not inlinable: pipeline_start.part.0/427 -> spmc_chan_close/415, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1091:3: missed:   not inlinable: pipeline_start.part.0/427 -> stop_ui_and_grep/385, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1092:3: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1093:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1096:6: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_create/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1096:6: missed:   not inlinable: pipeline_start.part.0/427 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1097:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1099:3: missed:   not inlinable: pipeline_start.part.0/427 -> spmc_chan_close/415, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed:   not inlinable: pipeline_start.part.0/427 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1102:3: missed:   not inlinable: pipeline_start.part.0/427 -> stop_ui_and_grep/385, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1103:3: missed:   not inlinable: pipeline_start.part.0/427 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1104:3: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1107:2: missed:   not inlinable: pipeline_start.part.0/427 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:142:11: missed:   not inlinable: default_workers.part.0/424 -> sysconf/392, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1267:8: missed:   not inlinable: pipeline_run/389 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:24: missed:   not inlinable: pipeline_run/389 -> __atomic_load_8/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1265:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1245:35: missed:   not inlinable: pipeline_run/389 -> __atomic_load_8/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1263:4: missed:   not inlinable: pipeline_run/389 -> spsc_backoff/422, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1252:6: missed:   not inlinable: pipeline_run/389 -> ui_result_free/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1237:6: missed:   not inlinable: pipeline_run/389 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1237:6: missed:   not inlinable: pipeline_run/389 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1235:10: missed:   not inlinable: pipeline_run/389 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1228:7: missed:   not inlinable: pipeline_run/389 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1228:7: missed:   not inlinable: pipeline_run/389 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1226:7: missed:   not inlinable: pipeline_run/389 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1226:7: missed:   not inlinable: pipeline_run/389 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1222:70: missed:   not inlinable: pipeline_run/389 -> isatty/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1222:46: missed:   not inlinable: pipeline_run/389 -> isatty/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1220:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1219:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1218:44: missed:   not inlinable: pipeline_run/389 -> isatty/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1218:20: missed:   not inlinable: pipeline_run/389 -> isatty/420, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1216:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1215:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_1/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1214:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_1/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1213:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1212:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1211:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1210:2: missed:   not inlinable: pipeline_run/389 -> __atomic_store_1/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:6: missed:   not inlinable: pipeline_run/389 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:6: missed:   not inlinable: pipeline_run/389 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1184:2: missed:   not inlinable: process_result/388 -> ui_result_free/421, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1178:5: missed:   not inlinable: process_result/388 -> __atomic_store_1/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1174:14: missed:   not inlinable: process_result/388 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1174:14: missed:   not inlinable: process_result/388 -> ui_result/423, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1170:5: missed:   not inlinable: process_result/388 -> __atomic_store_1/418, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1139:2: missed:   not inlinable: pipeline_shutdown/387 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1138:2: missed:   not inlinable: pipeline_shutdown/387 -> free_state/384, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1137:2: missed:   not inlinable: pipeline_shutdown/387 -> stop_ui_and_grep/385, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed:   not inlinable: pipeline_shutdown/387 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1134:2: missed:   not inlinable: pipeline_shutdown/387 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1133:8: missed:   not inlinable: pipeline_shutdown/387 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1132:2: missed:   not inlinable: pipeline_shutdown/387 -> __atomic_store_4/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1130:6: missed:   not inlinable: pipeline_shutdown/387 -> __atomic_load_4/390, function body not available
missed:   not inlinable: pipeline_start/386 -> pipeline_start.part.0/427, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1017:6: missed:   not inlinable: pipeline_start/386 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:994:2: missed:   not inlinable: stop_ui_and_grep/385 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:993:8: missed:   not inlinable: stop_ui_and_grep/385 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:990:2: missed:   not inlinable: stop_ui_and_grep/385 -> thrd_join/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:989:8: missed:   not inlinable: stop_ui_and_grep/385 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:959:3: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:958:3: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:957:3: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:953:5: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed:   not inlinable: free_state/384 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:947:4: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed:   not inlinable: free_state/384 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:942:4: missed:   not inlinable: free_state/384 -> free/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:915:6: missed:   not inlinable: pipeline_ui_finish/383 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:915:6: missed:   not inlinable: pipeline_ui_finish/383 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:888:18: missed:   not inlinable: pipeline_ui_ack_recv/382 -> spsc_chan_recv/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:865:9: missed:   not inlinable: pipeline_ui_ack_send/381 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:841:26: missed:   not inlinable: pipeline_ui_cmd_try_recv/380 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:818:26: missed:   not inlinable: pipeline_ui_cmd_recv/379 -> spsc_chan_recv/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:795:26: missed:   not inlinable: pipeline_grep_retire_try_recv/378 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:772:9: missed:   not inlinable: pipeline_grep_retire_try_send/377 -> spsc_chan_try_send/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:748:24: missed:   not inlinable: pipeline_grep_cfg_try_recv/376 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:725:24: missed:   not inlinable: pipeline_grep_cfg_recv/375 -> spsc_chan_recv/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:702:9: missed:   not inlinable: pipeline_grep_cfg_send/374 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:678:28: missed:   not inlinable: pipeline_grep_msg_try_recv/373 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:655:28: missed:   not inlinable: pipeline_grep_msg_recv/372 -> spsc_chan_recv/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:632:9: missed:   not inlinable: pipeline_grep_msg_send/371 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:608:26: missed:   not inlinable: pipeline_grep_work_try_recv/370 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:606:6: missed:   not inlinable: pipeline_grep_work_try_recv/370 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:582:9: missed:   not inlinable: pipeline_grep_work_send/369 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:580:6: missed:   not inlinable: pipeline_grep_work_send/369 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: missed:   not inlinable: pipeline_done_try_recv/368 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:553:6: missed:   not inlinable: pipeline_done_try_recv/368 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:529:9: missed:   not inlinable: pipeline_done_send/367 -> spsc_chan_send/404, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:527:6: missed:   not inlinable: pipeline_done_send/367 -> __builtin_expect/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:502:23: missed:   not inlinable: pipeline_work_try_recv/366 -> spmc_chan_try_recv/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:479:9: missed:   not inlinable: pipeline_work_send/365 -> spmc_chan_send/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:455:24: missed:   not inlinable: pipeline_cmd_recv/364 -> spsc_chan_recv/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed:   not inlinable: pipeline_result_return_try_recv/363 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:411:9: missed:   not inlinable: pipeline_result_return_try_send/362 -> spsc_chan_try_send/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed:   not inlinable: pipeline_grep_msg_return_try_recv/361 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:371:9: missed:   not inlinable: pipeline_grep_msg_return_try_send/360 -> spsc_chan_try_send/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed:   not inlinable: pipeline_retire_node_return_try_recv/359 -> spsc_chan_try_recv/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:335:9: missed:   not inlinable: pipeline_retire_node_return_try_send/358 -> spsc_chan_try_send/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:317:9: missed:   not inlinable: pipeline_stopping/357 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:294:9: missed:   not inlinable: pipeline_root_epoch/356 -> __atomic_load_8/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:271:9: missed:   not inlinable: pipeline_root_get/355 -> __atomic_load_8/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:248:2: missed:   not inlinable: pipeline_root_set/354 -> __atomic_fetch_add_8/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:247:2: missed:   not inlinable: pipeline_root_set/354 -> __atomic_store_8/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:168:6: missed:   not inlinable: pipeline_set_workers/351 -> __atomic_load_4/390, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:139:39: missed:   not inlinable: default_workers/350 -> getenv/391, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:113:26: missed:   not inlinable: parse_env_workers/349 -> strtoul/394, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:112:2: missed:   not inlinable: parse_env_workers/349 -> __errno_location/393, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1257:5: optimized:  Inlined process_result/388 into pipeline_run/389 which now has time 34885.132935 and size 203, net change of -15.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1249:18: optimized:  Inlined pipeline_done_try_recv/428 into pipeline_run/389 which now has time 39000.306213 and size 209, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1021:25: missed:   not inlinable: pipeline_start.part.0/427 -> default_workers/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: missed:   not inlinable: pipeline_worker_count/352 -> default_workers/350, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:139:21: optimized:  Inlined parse_env_workers/349 into default_workers/350 which now has time 38.092449 and size 30, net change of -6.
optimized:  Inlined default_workers.part.0/424 into default_workers/350 which now has time 39.070049 and size 32, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:952:18: optimized:  Inlined pipeline_result_return_try_recv/429 into free_state/384 which now has time 1752.220354 and size 53, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:917:9: optimized:  Inlined pipeline_ui_ack_recv/430 into pipeline_ui_finish/383 which now has time 30.495950 and size 15, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:95: optimized:  Inlined pipeline_start/431 into pipeline_run/389 which now has time 39001.243896 and size 215, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1230:22: optimized:  Inlined pipeline_ui_ack_recv/432 into pipeline_run/389 which now has time 39001.321716 and size 219, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1098:3: optimized:  Inlined pipeline_root_set/433 into pipeline_start.part.0/427 which now has time 250.466305 and size 280, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1087:3: optimized:  Inlined pipeline_root_set/434 into pipeline_start.part.0/427 which now has time 250.474235 and size 286, net change of +6.
Unit growth for small function inlining: 927->939 (1%)

Inlined 12 calls, eliminated 3 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: note: Considering inline candidate get_free_ram_size/353.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: missed:   not inlinable: get_file_cache_max/354 -> get_free_ram_size/353, --param large-stack-frame-growth limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1157:4: note: Considering inline candidate match_pushback/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1157:4: missed:   will not early inline: confirm_scan_regex_matches/366->match_pushback/352, call is cold and code would grow at least by 12
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1216:3: note: Considering inline candidate match_pushback/352.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1216:3: missed:   will not early inline: confirm_scan_fixed_matches/367->match_pushback/352, call is cold and code would grow at least by 12
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:989:8: missed: statement clobbers memory: spsc_chan_send (&P.ui_cmd, &stop);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:990:2: missed: statement clobbers memory: thrd_join (_1, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:993:8: missed: statement clobbers memory: spsc_chan_send (&P.grep_cfg, &gstop);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:994:2: missed: statement clobbers memory: thrd_join (_2, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:995:1: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:995:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:725:9: note: Considering inline candidate line_get_end/357.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:725:9: missed:   will not early inline: match_line_end/360->line_get_end/357, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:6: optimized:   Inlining putc_unlocked/8 into ui_replaced_buf/342 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:79:7: optimized:   Inlining putchar_unlocked/9 into ui_report_changed/343 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:77:7: optimized:   Inlining putc_unlocked/8 into ui_report_changed/343 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:73:7: optimized:   Inlining fputc_unlocked/7 into ui_report_changed/343 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:71:7: optimized:   Inlining putc_unlocked/8 into ui_report_changed/343 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:139:39: missed: statement clobbers memory: _1 = getenv ("FAR_THREADS");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:113:26: missed: statement clobbers memory: v_12 = strtoul (_1, &end, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:142:11: missed: statement clobbers memory: n_17 = sysconf (84);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:145:9: note: ***** Analysis failed with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:145:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:219:6: note: Considering inline candidate ui_append_char/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:219:6: missed:   will not early inline: ui_format_grep_line/347->ui_append_char/345, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:218:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:218:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:217:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:217:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:216:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:216:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:215:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:215:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:214:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:214:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:213:6: note: Considering inline candidate ui_append_char/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:213:6: missed:   will not early inline: ui_format_grep_line/347->ui_append_char/345, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:212:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:212:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:211:6: note: Considering inline candidate ui_append_line_number/346.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:211:6: missed:   will not early inline: ui_format_grep_line/347->ui_append_line_number/346, call is cold and code would grow at least by 11
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:210:6: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:210:6: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:207:7: note: Considering inline candidate ui_append_char/345.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:207:7: missed:   will not early inline: ui_format_grep_line/347->ui_append_char/345, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:206:7: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:206:7: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:205:7: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:205:7: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:204:7: note: Considering inline candidate ui_append/344.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:204:7: missed:   will not early inline: ui_format_grep_line/347->ui_append/344, growth 4 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:557:6: note: Considering inline candidate get_file_cache_max/354.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:557:6: missed:   will not early inline: ui_file_pushback/355->get_file_cache_max/354, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: optimized:   Inlining putc_unlocked/8 into ui_print_size_t/362 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:780:6: note: Considering inline candidate ui_ok/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:780:6: optimized:  Inlining ui_ok/351 into ui_print_size_t/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:361:8: optimized:   Inlining fputc_unlocked/7 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:360:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:359:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:358:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:357:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:356:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:355:8: optimized:   Inlining fputc_unlocked/7 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:354:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:352:8: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:350:9: optimized:   Inlining fputc_unlocked/7 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:349:9: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:348:9: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:347:9: optimized:   Inlining putc_unlocked/8 into ui_grep_line/350 (always_inline).
BB 10 is always executed in loop 4
BB 12 is always executed in loop 3
BB 6 is always executed in loop 2
BB 4 is always executed in loop 1
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1681:12: missed: statement clobbers memory: fwrite_unlocked (_77, 1, _67, stdout.15_76);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_514, 10);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_498, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1661:11: missed: statement clobbers memory: fwrite_unlocked ("-- [INSERT] --", 1, 14, stdout.8_59);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1113:57: missed: statement clobbers memory: _936 = ui_size_t_width (_935);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.87_846, 58);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.84_808, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:353:2: note: Considering inline candidate ui_print_size_t/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:353:2: missed:   will not early inline: ui_grep_line/350->ui_print_size_t/362, call is cold and code would grow at least by 46
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed: statement clobbers memory: _37 = spsc_chan_try_recv (_36);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed: statement clobbers memory: _29 = spsc_chan_try_recv (&P.retire_node_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed: statement clobbers memory: _28 = spsc_chan_try_recv (&P.grep_msg_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:950:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:950:24: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:952:54: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed: statement clobbers memory: _37 = spsc_chan_try_recv (_36);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:946:58: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:946:58: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:941:54: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:941:54: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:937:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed: statement clobbers memory: _28 = spsc_chan_try_recv (&P.grep_msg_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed: statement clobbers memory: _29 = spsc_chan_try_recv (&P.retire_node_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed: statement clobbers memory: _37 = spsc_chan_try_recv (_36);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed: statement clobbers memory: _28 = spsc_chan_try_recv (&P.grep_msg_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:942:4: missed: statement clobbers memory: free (_28);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed: statement clobbers memory: _29 = spsc_chan_try_recv (&P.retire_node_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:947:4: missed: statement clobbers memory: free (_29);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed: statement clobbers memory: _37 = spsc_chan_try_recv (_36);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:953:5: missed: statement clobbers memory: free (_37);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:957:3: missed: statement clobbers memory: free (_4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:958:3: missed: statement clobbers memory: free (_5);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:959:3: missed: statement clobbers memory: free (_6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: node 0xed36bb8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: op template: P.workers = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	stmt 0 P.workers = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	stmt 1 P.process_threads = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	children 0xed36c58
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: node (constant) 0xed36c58 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	{ 0B, 0B }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: node 0xed36bb8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: op template: P.workers = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	stmt 0 P.workers = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	stmt 1 P.process_threads = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	children 0xed36c58
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: node (constant) 0xed36c58 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: 	{ 0B, 0B }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: ------>vectorizing SLP node starting from: P.workers = 0B;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: P.workers
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: created &P.workers
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&P + 3392B] = { 0, 0 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:961:12: note: ***** The result for vector mode V32QI would be the same
BB 10 is always executed in loop 4
BB 13 is always executed in loop 3
BB 6 is always executed in loop 2
BB 4 is always executed in loop 1
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:55: note: considering unrolling loop 4 at BB 11
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:950:24: note: considering unrolling loop 3 at BB 15
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:946:58: note: considering unrolling loop 2 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:941:54: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:838:8: optimized:   Inlining putchar_unlocked/9 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:837:8: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:834:8: optimized:   Inlining putchar_unlocked/9 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:833:8: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:832:9: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:830:8: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:829:9: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: optimized:   Inlining putc_unlocked/8 into print_line_prefix/363 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:836:2: note: Considering inline candidate ui_print_size_t/362.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:836:2: missed:   will not early inline: print_line_prefix/363->ui_print_size_t/362, call is cold and code would grow at least by 46
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:825:6: note: Considering inline candidate ui_ok/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:825:6: optimized:  Inlining ui_ok/351 into print_line_prefix/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:882:11: optimized:   Inlining putchar_unlocked/9 into ui_print_diff_line_chars/364 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:877:12: optimized:   Inlining putchar_unlocked/9 into ui_print_diff_line_chars/364 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:867:6: note: Considering inline candidate ui_ok/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:867:6: optimized:  Inlining ui_ok/351 into ui_print_diff_line_chars/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1088:10: optimized:   Inlining putchar_unlocked/9 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1087:11: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1073:10: optimized:   Inlining putchar_unlocked/9 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1072:11: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1070:11: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1064:12: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1056:13: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1010:9: optimized:   Inlining putchar_unlocked/9 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1009:10: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1007:10: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1001:11: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:993:12: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: optimized:   Inlining putc_unlocked/8 into print_diff_lines/365 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1085:4: note: Considering inline candidate print_line_prefix/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1085:4: missed:   will not early inline: print_diff_lines/365->print_line_prefix/363, call is cold and code would grow at least by 61
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1062:6: note: Considering inline candidate ui_print_diff_line_chars/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1062:6: missed:   will not early inline: print_diff_lines/365->ui_print_diff_line_chars/364, call is cold and code would grow at least by 41
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1028:40: note: Considering inline candidate ui_size_t_width/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1028:40: optimized:  Inlining ui_size_t_width/361 into print_diff_lines/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1024:4: note: Considering inline candidate print_line_prefix/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1024:4: missed:   will not early inline: print_diff_lines/365->print_line_prefix/363, call is cold and code would grow at least by 61
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:999:5: note: Considering inline candidate ui_print_diff_line_chars/364.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:999:5: missed:   will not early inline: print_diff_lines/365->ui_print_diff_line_chars/364, call is cold and code would grow at least by 41
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:965:39: note: Considering inline candidate ui_size_t_width/361.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:965:39: optimized:  Inlining ui_size_t_width/361 into print_diff_lines/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:961:3: note: Considering inline candidate print_line_prefix/363.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:961:3: missed:   will not early inline: print_diff_lines/365->print_line_prefix/363, call is cold and code would grow at least by 61
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:933:6: note: Considering inline candidate ui_ok/351.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:933:6: optimized:  Inlining ui_ok/351 into print_diff_lines/365.
BB 33 is always executed in loop 1
BB 37 is always executed in loop 2
BB 29 is always executed in loop 3
BB 19 is always executed in loop 4
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: statement clobbers memory: thrd_join (_108, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: statement clobbers memory: thrd_join (_118, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed: statement clobbers memory: _97 = thrd_create (_96, process_thread, started.26_93);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _61 = spsc_chan_init (_60, _59, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1089:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: statement clobbers memory: thrd_join (_108, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1100:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: statement clobbers memory: thrd_join (_118, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1081:17: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed: statement clobbers memory: _97 = thrd_create (_96, process_thread, started.26_93);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1058:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _61 = spsc_chan_init (_60, _59, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1015:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: statement clobbers memory: thrd_join (_108, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: statement clobbers memory: thrd_join (_118, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed: statement clobbers memory: _97 = thrd_create (_96, process_thread, started.26_93);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _61 = spsc_chan_init (_60, _59, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1019:2: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1021:25: missed: statement clobbers memory: _2 = default_workers ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1027:2: missed: statement clobbers memory: __atomic_store_8 (&current_root, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1028:2: missed: statement clobbers memory: __atomic_store_8 (&root_epoch, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1035:30: missed: statement clobbers memory: _6 = calloc (_5, 3136);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1036:40: missed: statement clobbers memory: _7 = calloc (_5, 8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1037:34: missed: statement clobbers memory: _8 = calloc (256, 64);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _18 = spsc_chan_init (&P.cmd, &P.cmd_slots, 16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _23 = spmc_chan_init (&P.work, _22, 256);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _27 = spsc_chan_init (&P.ui_cmd, &P.ui_cmd_slots, 16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _31 = spsc_chan_init (&P.ui_ack, &P.ui_ack_slots, 16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _35 = spsc_chan_init (&P.grep_msg, &P.grep_msg_slots, 64);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _39 = spsc_chan_init (&P.grep_msg_return, &P.grep_msg_return_slots, 64);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _43 = spsc_chan_init (&P.grep_cfg, &P.grep_cfg_slots, 16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _47 = spsc_chan_init (&P.grep_retire, &P.grep_retire_slots, 8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1045:6: missed: statement clobbers memory: _51 = spsc_chan_init (&P.retire_node_return, &P.retire_node_return_slots, 8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _61 = spsc_chan_init (_60, _59, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _69 = spsc_chan_init (_68, _67, 64);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: missed: statement clobbers memory: _77 = spsc_chan_init (_76, _75, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1066:6: missed: statement clobbers memory: _83 = thrd_create (&P.grep_scan_thread, grep_worker_thread, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1071:6: missed: statement clobbers memory: _87 = thrd_create (&P.ui_thread, terminal_ui_thread, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: missed: statement clobbers memory: _97 = thrd_create (_96, process_thread, started.26_93);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1096:6: missed: statement clobbers memory: _110 = thrd_create (&P.traversal_thread, traverse_thread, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1107:2: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 2, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1097:3: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 3, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:247:2: missed: statement clobbers memory: __atomic_store_8 (&current_root, 0, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:248:2: missed: statement clobbers memory: __atomic_fetch_add_8 (&root_epoch, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1099:3: missed: statement clobbers memory: spmc_chan_close (&P.work);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1101:4: missed: statement clobbers memory: thrd_join (_118, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1086:3: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 3, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:247:2: missed: statement clobbers memory: __atomic_store_8 (&current_root, 0, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:248:2: missed: statement clobbers memory: __atomic_fetch_add_8 (&root_epoch, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1088:3: missed: statement clobbers memory: spmc_chan_close (&P.work);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1090:4: missed: statement clobbers memory: thrd_join (_108, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1091:3: missed: statement clobbers memory: stop_ui_and_grep ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1092:3: missed: statement clobbers memory: free_state ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1093:3: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 0, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1074:9: missed: statement clobbers memory: spsc_chan_send (&P.grep_cfg, &stop);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1075:3: missed: statement clobbers memory: thrd_join (_91, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1076:3: missed: statement clobbers memory: free_state ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1077:3: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 0, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1062:4: missed: statement clobbers memory: free_state ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1040:4: missed: statement clobbers memory: free_state ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1041:4: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 0, 3);
BB 216 is always executed in loop 7
BB 212 is always executed in loop 7
BB 204 is always executed in loop 6
BB 181 is always executed in loop 14
BB 172 is always executed in loop 16
BB 167 is always executed in loop 18
BB 159 is always executed in loop 20
BB 154 is always executed in loop 21
BB 146 is always executed in loop 22
BB 141 is always executed in loop 23
BB 135 is always executed in loop 25
BB 129 is always executed in loop 26
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: BB 190 is always executed in loop 5
note: BB 100 is always executed in loop 13
***** Analysis succeeded with vector mode V4DI
BB 36 is always executed in loop 4
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: BB 43 is always executed in loop 12
SLPing BB part
BB 23 is always executed in loop 3
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: BB 20 is always executed in loop 2
Costing subgraph: 
BB 6 is always executed in loop 11
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: BB 5 is always executed in loop 1
node 0xeb1e808 (max_nunits=2, refcnt=1)loop 1's coldest_outermost_loop is 1,  vector(2) long unsigned inthotter_than_inner_loop is NULL

loop 7's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: hotter_than_inner_loop is NULL
note: loop 6's coldest_outermost_loop is 1, op template: hotter_than_inner_loop is NULL
P.workers = &static_workers;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: loop 5's coldest_outermost_loop is 1, note: hotter_than_inner_loop is NULL
	stmt 0 loop 14's coldest_outermost_loop is 1, P.workers = &static_workers;
hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: loop 16's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
	stmt 1 P.process_threads = &static_process_threads;
loop 18's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: hotter_than_inner_loop is NULL
note: 	childrenloop 20's coldest_outermost_loop is 1,  0xeb1e8a8hotter_than_inner_loop is NULL

loop 21's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: hotter_than_inner_loop is NULL
note: loop 22's coldest_outermost_loop is 1, node (external) 0xeb1e8a8 (max_nunits=1, refcnt=1)hotter_than_inner_loop is NULL
 loop 23's coldest_outermost_loop is 1, vector(2) long unsigned inthotter_than_inner_loop is NULL

loop 25's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: hotter_than_inner_loop is NULL
note: 	{ loop 26's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
&static_workers, loop 13's coldest_outermost_loop is 13, &static_process_threadshotter_than_inner_loop is 1
 }
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: loop 4's coldest_outermost_loop is 1, note: hotter_than_inner_loop is NULL
Cost model analysis: 
loop 12's coldest_outermost_loop is 1, hotter_than_inner_loop is 3
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: loop 2's coldest_outermost_loop is 1, note: hotter_than_inner_loop is NULL
Cost model analysis for part in loop 0:
loop 11's coldest_outermost_loop is 1,   Vector cost: 20
hotter_than_inner_loop is NULL
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: node 0xeb1e808 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: op template: P.workers = &static_workers;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: 	stmt 0 P.workers = &static_workers;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: 	stmt 1 P.process_threads = &static_process_threads;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: 	children 0xeb1e8a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: node (external) 0xeb1e8a8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: 	{ &static_workers, &static_process_threads }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: ------>vectorizing SLP node starting from: P.workers = &static_workers;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: conflicting alias set types.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: P.workers
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: created &P.workers
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: add new stmt: MEM <vector(2) long unsigned int> [(void *)&P + 3392B] = _36;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1030:13: note: ***** The result for vector mode V32QI would be the same
BB 31 is always executed in loop 1
BB 35 is always executed in loop 2
BB 27 is always executed in loop 3
BB 18 is always executed in loop 4
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1365:5: optimized:   Inlining jstr_append_len_j/43 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1358:6: optimized:   Inlining jstr_append_len_j/43 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1356:6: optimized:   Inlining jstr_append_len_j/43 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1352:6: optimized:   Inlining jstr_reserve_j/34 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1351:6: optimized:   Inlining jstr_empty_j/32 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1345:6: optimized:   Inlining jstr_append_len_j/43 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1332:4: optimized:   Inlining jstr_empty_j/32 into ui_scan_file/369 (always_inline).
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1089:24: note: considering unrolling loop 1 at BB 35
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1100:24: note: considering unrolling loop 2 at BB 40
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1082:7: note: considering unrolling loop 3 at BB 30
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1059:7: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1391:4: considering unrolling loop 4 at BB 20
note: Considering inline candidate considering unrolling loop with constant number of iterations
print_diff_lines/365considering unrolling loop with runtime-computable number of iterations
.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1391:4: missed:   will not early inline: ui_scan_file/369->print_diff_lines/365, call is cold and code would grow at least by 430
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1390:4: note: Considering inline candidate print_diff_lines/365.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1390:4: missed:   will not early inline: ui_scan_file/369->print_diff_lines/365, call is cold and code would grow at least by 430
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1337:4: note: Considering inline candidate ranges_reserve/368.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1337:4: missed:   will not early inline: ui_scan_file/369->ranges_reserve/368, call is cold and code would grow at least by 7
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1336:4: note: Considering inline candidate ranges_reserve/368.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1336:4: missed:   will not early inline: ui_scan_file/369->ranges_reserve/368, call is cold and code would grow at least by 7
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1329:24: note: Considering inline candidate line_counter_get/359.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1329:24: missed:   will not early inline: ui_scan_file/369->line_counter_get/359, call is cold and code would grow at least by 8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1328:29: note: Considering inline candidate match_line_end/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1328:29: missed:   will not early inline: ui_scan_file/369->match_line_end/360, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1327:31: note: Considering inline candidate line_get_start/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1327:31: missed:   will not early inline: ui_scan_file/369->line_get_start/356, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:106: note: Considering inline candidate match_line_end/360.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:106: missed:   will not early inline: ui_scan_file/369->match_line_end/360, growth 6 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:37: note: Considering inline candidate line_get_start/356.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:37: missed:   will not early inline: ui_scan_file/369->line_get_start/356, growth 5 exceeds --param early-inlining-insns divided by number of calls
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1319:3: note: Considering inline candidate line_counter_init/358.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1319:3: optimized:  Inlining line_counter_init/358 into ui_scan_file/369.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1313:3: note: Considering inline candidate confirm_scan_fixed_matches/367.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1313:3: missed:   will not early inline: ui_scan_file/369->confirm_scan_fixed_matches/367, growth 24 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1311:3: note: Considering inline candidate confirm_scan_regex_matches/366.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1311:3: missed:   will not early inline: ui_scan_file/369->confirm_scan_regex_matches/366, growth 65 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1465:1: optimized: sinking common stores with same value to c
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1267:14: optimized: sinking common stores with same value to MEM[(struct grep_lines_ty *)&G + 376B].cap
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1266:15: optimized: sinking common stores with same value to MEM[(struct grep_lines_ty *)&G + 376B].size
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:284:7: note: Considering inline candidate ui_report_changed/343.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:284:7: missed:   will not early inline: ui_result/348->ui_report_changed/343, call is cold and code would grow at least by 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:279:8: note: Considering inline candidate ui_replaced_buf/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:279:8: missed:   will not early inline: ui_result/348->ui_replaced_buf/342, growth 34 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:272:6: note: Considering inline candidate ui_file_pushback/355.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:272:6: missed:   will not early inline: ui_result/348->ui_file_pushback/355, call is cold and code would grow at least by 36
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:267:9: note: Considering inline candidate ui_scan_file/369.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:267:9: missed:   will not early inline: ui_result/348->ui_scan_file/369, call is cold and code would grow at least by 337
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:264:5: note: Considering inline candidate ui_file_pushback/355.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:264:5: missed:   will not early inline: ui_result/348->ui_file_pushback/355, call is cold and code would grow at least by 36
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:256:9: note: Considering inline candidate ui_replaced_buf/342.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:256:9: missed:   will not early inline: ui_result/348->ui_replaced_buf/342, growth 34 exceeds --param early-inlining-insns
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: note: Considering inline candidate ui_file_pushback/355.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: missed:   will not early inline: ui_result/348->ui_file_pushback/355, call is cold and code would grow at least by 36
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: missed: statement clobbers memory: fwrite_unlocked (_89, 1, _78, pretmp_802);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _511 = __overflow (__stream_384, _510);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _980 = __overflow (pretmp_813, _979);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _923 = __overflow (__stream_912, _922);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _884 = __overflow (__stream_873, _883);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _842 = __overflow (__stream_831, _841);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _826 = __overflow (__stream_815, _825);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _804 = __overflow (__stream_793, _803);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _789 = __overflow (pretmp_1188, _788);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _754 = __overflow (pretmp_960, _753);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _739 = __overflow (__stream_728, _738);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: statement clobbers memory: free (_687);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1556:6: missed: statement clobbers memory: free (_16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1234:30: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1235:15: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1236:7: missed: statement clobbers memory: _622 = pipeline_grep_retire_try_send (_621);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1687:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1687:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1673:10: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1673:10: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1642:45: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1642:45: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1119:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1119:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1109:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1109:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1107:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1107:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1104:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1104:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1102:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1102:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1100:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1100:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1099:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1099:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1096:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1096:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1094:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1094:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1272:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: statement clobbers memory: free (_687);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1573:7: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1573:7: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1555:26: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1556:6: missed: statement clobbers memory: free (_16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1313:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1313:13: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:46: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:46: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1232:29: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1236:7: missed: statement clobbers memory: _622 = pipeline_grep_retire_try_send (_621);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1465:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:18: missed: statement clobbers memory: ucmd_320 = pipeline_ui_cmd_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1556:6: missed: statement clobbers memory: free (_16);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _511 = __overflow (__stream_384, _510);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: missed: statement clobbers memory: fwrite_unlocked (_89, 1, _78, pretmp_802);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1234:30: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1235:15: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1236:7: missed: statement clobbers memory: _622 = pipeline_grep_retire_try_send (_621);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: statement clobbers memory: free (_687);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _980 = __overflow (pretmp_813, _979);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _923 = __overflow (__stream_912, _922);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _884 = __overflow (__stream_873, _883);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _842 = __overflow (__stream_831, _841);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _826 = __overflow (__stream_815, _825);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _804 = __overflow (__stream_793, _803);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _789 = __overflow (pretmp_1188, _788);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _754 = __overflow (pretmp_960, _753);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _739 = __overflow (__stream_728, _738);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1472:2: missed: statement clobbers memory: setup_terminal ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1476:2: missed: statement clobbers memory: vim_set_insert_mode (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1236:7: missed: statement clobbers memory: _622 = pipeline_grep_retire_try_send (_621);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:18: missed: statement clobbers memory: ucmd_320 = pipeline_ui_cmd_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1524:6: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_487, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:923:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1531:10: missed: statement clobbers memory: msg_324 = pipeline_grep_msg_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1344:6: missed: statement clobbers memory: _657 = pipeline_grep_msg_return_try_send (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1345:3: missed: statement clobbers memory: free (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:923:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1315:44: missed: statement clobbers memory: tmp_647 = realloc (pretmp_961, _645);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1352:2: missed: statement clobbers memory: memcpy (_637, _19, _633);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1344:6: missed: statement clobbers memory: _632 = pipeline_grep_msg_return_try_send (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1345:3: missed: statement clobbers memory: free (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1556:6: missed: statement clobbers memory: free (_16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1344:6: missed: statement clobbers memory: _631 = pipeline_grep_msg_return_try_send (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1345:3: missed: statement clobbers memory: free (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1551:5: missed: statement clobbers memory: free (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1543:5: missed: statement clobbers memory: pipeline_ui_ack_send (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1545:5: missed: statement clobbers memory: free (msg_324);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1600:8: missed: statement clobbers memory: _36 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1607:5: missed: statement clobbers memory: term_home ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed: statement clobbers memory: term_home ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1203:53: missed: statement clobbers memory: node_694 = pipeline_retire_node_return_try_recv ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1207:3: missed: statement clobbers memory: memset (node_694, 0, 40);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1205:33: missed: statement clobbers memory: node_695 = malloc (40);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1276:15: missed: not vectorized: more than one data ref in stmt: *node_838.lines = MEM[(struct grep_lines_ty *)&G + 376B];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1278:7: missed: statement clobbers memory: _692 = pipeline_grep_retire_try_send (_691);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1273:4: missed: statement clobbers memory: free (_687);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1274:3: missed: statement clobbers memory: free (_690);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1147:30: missed: statement clobbers memory: rows_561 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1415:42: missed: statement clobbers memory: cfg_697 = calloc (1, 104);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1424:14: missed: statement clobbers memory: _707 = grep_dup (find_buf_310(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1426:15: missed: statement clobbers memory: _710 = grep_dup (files_buf_312(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1428:17: missed: statement clobbers memory: _713 = grep_dup (include_buf_314(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1430:17: missed: statement clobbers memory: _716 = grep_dup (exclude_buf_316(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1432:6: missed: statement clobbers memory: _719 = pipeline_grep_cfg_send (cfg_697);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1433:3: missed: statement clobbers memory: free (_720);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1434:3: missed: statement clobbers memory: free (_721);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1435:3: missed: statement clobbers memory: free (_722);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1436:3: missed: statement clobbers memory: free (_723);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1437:3: missed: statement clobbers memory: free (cfg_697);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1627:32: missed: statement clobbers memory: rows_362 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1639:12: missed: statement clobbers memory: cols_366 = get_terminal_cols ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1092:6: missed: statement clobbers memory: _724 = ui_ok ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _739 = __overflow (__stream_728, _738);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1097:8: missed: statement clobbers memory: fwrite_unlocked (_249, 1, _246, pretmp_960);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _754 = __overflow (pretmp_960, _753);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1097:8: missed: statement clobbers memory: fwrite_unlocked (_777, 1, _758, stdout.81_776);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _789 = __overflow (pretmp_1188, _788);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _804 = __overflow (__stream_793, _803);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.84_808, 58);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _826 = __overflow (__stream_815, _825);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1103:2: missed: statement clobbers memory: ui_print_size_t (_830);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _842 = __overflow (__stream_831, _841);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.87_846, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1106:8: missed: statement clobbers memory: fwrite_unlocked (_872, 1, _853, stdout.89_871);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _884 = __overflow (__stream_873, _883);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1108:8: missed: statement clobbers memory: fwrite_unlocked (_911, 1, _888, stdout.92_908);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _923 = __overflow (__stream_912, _922);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1116:9: missed: statement clobbers memory: fwrite_unlocked (_967, 1, after_len_931, stdout.96_965);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1113:57: missed: statement clobbers memory: _936 = ui_size_t_width (_935);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1114:3: missed: statement clobbers memory: ui_print_diff_line_chars (_946, after_len_931, cols_243, &col);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _980 = __overflow (pretmp_813, _979);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_984, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1649:11: missed: statement clobbers memory: fwrite_unlocked (". (more matches below)", 1, 22, stdout.7_55);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1650:5: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_426, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1654:4: missed: statement clobbers memory: term_clear_down ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1658:4: missed: statement clobbers memory: term_move_cursor (start_control_line_247, 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1660:8: missed: statement clobbers memory: _58 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1663:11: missed: statement clobbers memory: fwrite_unlocked ("-- [NORMAL] --", 1, 14, pretmp_801);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1661:11: missed: statement clobbers memory: fwrite_unlocked ("-- [INSERT] --", 1, 14, pretmp_801);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1665:4: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_498, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1668:10: missed: statement clobbers memory: fwrite_unlocked ("  Stats:    ", 1, 12, stdout.10_61);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1669:4: missed: statement clobbers memory: ui_print_size_t (_62);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1670:10: missed: statement clobbers memory: fwrite_unlocked (" matches, ", 1, 10, stdout.11_63);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1672:4: missed: statement clobbers memory: ui_print_size_t (files_matched_223);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _511 = __overflow (__stream_384, _510);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1674:4: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_514, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1683:12: missed: statement clobbers memory: fwrite_unlocked (_89, 1, _78, pretmp_802);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1681:12: missed: statement clobbers memory: fwrite_unlocked (_77, 1, _67, pretmp_802);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1685:12: missed: statement clobbers memory: fwrite_unlocked (_91, 1, _90, stdout.19_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1686:5: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_545, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1691:4: missed: statement clobbers memory: term_clear_down ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1697:4: missed: statement clobbers memory: term_move_cursor (active_line_390, active_col_391);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1698:4: missed: statement clobbers memory: term_show_cursor ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1700:10: missed: statement clobbers memory: fflush (stdout.23_101);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:871:18: missed: statement clobbers memory: ret_992 = poll (&pfd, 1, 20);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:874:9: missed: statement clobbers memory: _995 = confirm_read_key (&c);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1787:4: missed: statement clobbers memory: vim_set_insert_mode (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1777:5: missed: statement clobbers memory: memmove (_134, _133, _130);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1802:5: missed: statement clobbers memory: memmove (_151, _149, _147);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1755:4: missed: statement clobbers memory: vim_cancel_pending ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1738:4: missed: statement clobbers memory: vim_cancel_pending ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1827:5: missed: statement clobbers memory: vim_set_insert_mode (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1829:8: missed: statement clobbers memory: _161 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1842:5: missed: statement clobbers memory: vim_handle_key (c.55_187, _565, &cursors, &active_field, &needs_redraw, &needs_rescan, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1844:10: missed: statement clobbers memory: _189 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1844:10: missed: statement clobbers memory: vim_is_insert_mode ();
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _559 = jstr_reserve (_558, _557, _556, _163);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1832:6: missed: statement clobbers memory: memmove (_174, _172, _170);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:898:2: missed: statement clobbers memory: clock_gettime (1, &ts);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1317:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 1317, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1465:1: missed: statement clobbers memory: restore_terminal.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1796:10: missed: statement clobbers memory: fwrite_unlocked ("Aborted.\n", 1, 9, stderr.38_144);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1797:4: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1831:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 1831, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1417:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 1417, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1594:4: missed: statement clobbers memory: pipeline_ui_ack_send (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1586:4: missed: statement clobbers memory: grep_emit_selected ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1587:4: missed: statement clobbers memory: pipeline_ui_ack_send (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:168:6: missed: statement clobbers memory: _1 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:172:22: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:172:22: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: missed: statement clobbers memory: _7 = default_workers ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:199:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: node 0x38aead48 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	children 0x38aeade8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: node (constant) 0x38aeade8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: Cost model analysis for part in loop 0:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: node 0x38aeae88 (max_nunits=4, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: op template: cursors[0] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 0 cursors[0] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 1 cursors[1] = _6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 2 cursors[2] = _7;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 3 cursors[3] = _8;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	children 0x38aeafc8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: node (external) 0x38aeafc8 (max_nunits=1, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	{ _5, _6, _7, _8 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: Cost model analysis for part in loop 0:
  Vector cost: 28
  Scalar cost: 64
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: node 0x38aeb108 (max_nunits=4, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	stmt 2 G.total_lines = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	stmt 3 MEM[(struct grep_lines_ty *)&G + 376B].cap = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	children 0x38aeb1a8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: node (constant) 0x38aeb1a8 (max_nunits=1, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: 	{ 0, 0, 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 64
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: node 0x38aeb2e8 (max_nunits=2, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: op template: *cfg_697.use_regex = _704;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: 	stmt 0 *cfg_697.use_regex = _704;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: 	stmt 1 *cfg_697.cflags = _705;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: 	children 0x38aeb428
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: node (external) 0x38aeb428 (max_nunits=1, refcnt=1) vector(2) int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: 	{ _704, _705 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: node 0x38aeb4c8 (max_nunits=2, refcnt=1) vector(2) short int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: op template: pfd.events = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: 	stmt 0 pfd.events = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: 	stmt 1 pfd.revents = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: 	children 0x38aeb568
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: node (constant) 0x38aeb568 (max_nunits=1, refcnt=1) vector(2) short int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: 	{ 1, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: node 0x38aebc48 (max_nunits=2, refcnt=1) const vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: op template: _927 = MEM[(const struct grep_line_ty *)_53].match_off;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: 	stmt 0 _927 = MEM[(const struct grep_line_ty *)_53].match_off;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: 	stmt 1 _928 = MEM[(const struct grep_line_ty *)_53].match_len;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: Cost model analysis for part in loop 5:
  Vector cost: 28
  Scalar cost: 28
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: node 0x38aead48 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	children 0x38aeade8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: node (constant) 0x38aeade8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: ------>vectorizing SLP node starting from: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: created &G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)&G + 352B] = { 0, 0 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1478:18: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: optimized: basic block part vectorized using 32 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: node 0x38aeae88 (max_nunits=4, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: op template: cursors[0] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 0 cursors[0] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 1 cursors[1] = _6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 2 cursors[2] = _7;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	stmt 3 cursors[3] = _8;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	children 0x38aeafc8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: node (external) 0x38aeafc8 (max_nunits=1, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: 	{ _5, _6, _7, _8 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1250:42: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: note: ------>vectorizing SLP node starting from: cursors[0] = _5;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: ranges_reserve.isra/478note:  -> transform store.
realloc/384/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: , function body not available
note: create vector_type-pointer variable to type: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1251:7: vector(4) long unsigned intmissed:   vectorizing a pointer ref:   not inlinable: cursors[0]ranges_reserve.isra/478
 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: /usr/local/include/jstr/macros.h:897:12: note: missed: created   not inlinable: &cursors[0]jstr_internal_verr.constprop/477
 -> __errno_location/391, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: /usr/local/include/jstr/macros.h:899:8: note: missed:   not inlinable: add new stmt: jstr_internal_verr.constprop/477MEM <vector(4) long unsigned int> [(long unsigned int *)&cursors] = _397;
 -> strerror/392/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1498:27: , function body not available
note: /usr/local/include/jstr/macros.h:899:8: vectorizing stmts using SLP.
missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: jstr_internal_verr.constprop/477optimized:  -> fprintf/393basic block part vectorized using 32 byte vectors
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: /usr/local/include/jstr/macros.h:902:8: note: missed: Vectorizing SLP tree:
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: jstr_internal_verr.constprop/477note:  -> vfprintf/394, function body not available
node 0x38aeb108 (max_nunits=4, refcnt=1)/usr/local/include/jstr/macros.h:934:2:  missed: vector(4) long unsigned int
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: jstr_internal_errdie.constprop/476note:  -> __builtin_va_start/388op template: , function body not available
G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: /usr/local/include/jstr/macros.h:935:2: note: missed: 	stmt 0   not inlinable: G.scroll_offset = 0;
jstr_internal_errdie.constprop/476/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21:  -> note: jstr_internal_verr.constprop/477, function not inlinable
	stmt 1 G.selected_line = 0;
/usr/local/include/jstr/macros.h:936:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: missed: note:   not inlinable: 	stmt 2 jstr_internal_errdie.constprop/476G.total_lines = 0;
 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: __builtin_va_end/389note: , function body not available
/usr/local/include/jstr/macros.h:937:2: missed: 	stmt 3 MEM[(struct grep_lines_ty *)&G + 376B].cap = 0;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: jstr_internal_errdie.constprop/476note:  -> 	childrenexit/390 0x38aeb1a8, function body not available

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: missed: note:   not inlinable: node (constant) 0x38aeb1a8 (max_nunits=1, refcnt=1)print_line_prefix.constprop/475 ->  ferror/383vector(4) long unsigned int, function body not available

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:825:6: note: missed: 	{   not inlinable: 0print_line_prefix.constprop/475,  -> __builtin_expect/3730, function body not available
, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: 0missed: ,   not inlinable: 0print_line_prefix.constprop/475  -> }
__builtin_constant_p/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note: /usr/include/bits/stdio.h:103:10: ------>vectorizing SLP node starting from: missed: G.scroll_offset = 0;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: print_line_prefix.constprop/475note:  -> transform store.
__builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: /usr/include/bits/stdio.h:103:10: note: missed: create vector_type-pointer variable to type:   not inlinable: vector(4) long unsigned intprint_line_prefix.constprop/475  vectorizing a pointer ref:  -> __overflow/374G.scroll_offset, function body not available

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: note:   not inlinable: print_line_prefix.constprop/475created  -> &G.scroll_offset__builtin_unreachable/474
, unreachable
/usr/include/bits/stdio.h:103:10: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: missed: note:   not inlinable: print_line_prefix.constprop/475 -> add new stmt: __builtin_expect/373MEM <vector(4) long unsigned int> [(long unsigned int *)&G + 352B] = { 0, 0, 0, 0 };
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1618:21: /usr/include/bits/stdio.h:103:10: note: missed: vectorizing stmts using SLP.
  not inlinable: print_line_prefix.constprop/475 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: __overflow/374optimized: , function body not available
basic block part vectorized using 8 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:830:8: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: missed: note: Vectorizing SLP tree:
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: print_line_prefix.constprop/475note:  -> __builtin_constant_p/370node 0x38aeb2e8 (max_nunits=2, refcnt=1), function body not available
 /usr/include/bits/stdio.h:103:10: vector(2) intmissed: 
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: print_line_prefix.constprop/475note:  -> __builtin_expect/373, function body not available
op template: /usr/include/bits/stdio.h:103:10: *cfg_697.use_regex = _704;
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note:   not inlinable: print_line_prefix.constprop/475	stmt 0  -> *cfg_697.use_regex = _704;
__overflow/374/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: , function body not available
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:830:8: missed: 	stmt 1 *cfg_697.cflags = _705;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: print_line_prefix.constprop/475note:  -> 	childrenfwrite_unlocked/372, function body not available
 0x38aeb428/usr/include/bits/stdio.h:103:10: 
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note:   not inlinable: print_line_prefix.constprop/475node (external) 0x38aeb428 (max_nunits=1, refcnt=1) -> __builtin_expect/373 , function body not available
vector(2) int/usr/include/bits/stdio.h:103:10: 
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: note:   not inlinable: 	{ print_line_prefix.constprop/475 -> _704__overflow/374, , function body not available
_705/usr/include/bits/stdio.h:103:10:  missed: }
  not inlinable: print_line_prefix.constprop/475/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17:  -> note: __builtin_expect/373, function body not available
------>vectorizing SLP node starting from: /usr/include/bits/stdio.h:103:10: *cfg_697.use_regex = _704;
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17:   not inlinable: note: print_line_prefix.constprop/475transform store.
 -> __overflow/374/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: , function body not available
note: /usr/include/bits/stdio.h:110:10: missed: create vector_type-pointer variable to type:   not inlinable: vector(2) intprint_line_prefix.constprop/475  vectorizing a pointer ref:  -> __builtin_expect/373*cfg_697.use_regex, function body not available

/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_line_prefix.constprop/475 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17:   not inlinable: note: print_line_prefix.constprop/475 -> __builtin_constant_p/370created , function body not available
vectp.459_409
/usr/include/bits/stdio.h:103:10: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17:   not inlinable: note: print_line_prefix.constprop/475 -> __builtin_expect/373add new stmt: , function body not available
MEM <vector(2) int> [(int *)vectp.459_409] = _282;
/usr/include/bits/stdio.h:103:10: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1421:17: missed: note: vectorizing stmts using SLP.
  not inlinable: print_line_prefix.constprop/475 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: __overflow/374optimized: , function body not available
basic block part vectorized using 4 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: missed: note: Vectorizing SLP tree:
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: print_line_prefix.constprop/475note:  -> __builtin_unreachable/474node 0x38aeb4c8 (max_nunits=2, refcnt=1), unreachable
 vector(2) short int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:836:2: missed: op template: pfd.events = 1;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: print_line_prefix.constprop/475note:  -> ui_print_size_t/362	stmt 0 , --param max-inline-insns-auto limit reached
pfd.events = 1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: /usr/include/bits/stdio.h:103:10: note: missed: 	stmt 1   not inlinable: pfd.revents = 0;
print_line_prefix.constprop/475/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13:  -> note: __builtin_expect/373	children, function body not available
 0x38aeb568/usr/include/bits/stdio.h:103:10: 
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note:   not inlinable: print_line_prefix.constprop/475node (constant) 0x38aeb568 (max_nunits=1, refcnt=1) -> __overflow/374 , function body not available
vector(2) short int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: 	{ 1, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: note: /usr/include/bits/stdio.h:110:10: ------>vectorizing SLP node starting from: missed: pfd.events = 1;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: print_line_prefix.constprop/475note:  -> __builtin_expect/373transform store.
, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: /usr/include/bits/stdio.h:110:10: note: missed: create vector_type-pointer variable to type:   not inlinable: vector(2) short intprint_line_prefix.constprop/475  vectorizing a pointer ref:  -> __overflow/374pfd.events, function body not available

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13:   not inlinable: note: print_diff_lines.constprop/473 -> ferror/383created , function body not available
&pfd.events
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:933:6: missed:   not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13: print_diff_lines.constprop/473note:  -> __builtin_expect/373, function body not available
add new stmt: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:941:25: MEM <vector(2) short int> [(short int *)&pfd + 4B] = { 1, 0 };
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:869:13:   not inlinable: note: print_diff_lines.constprop/473vectorizing stmts using SLP.
 -> terminal_active/417/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: , function body not available
optimized: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:942:6: missed: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15:   not inlinable: note: print_diff_lines.constprop/473Vectorizing SLP tree:
 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: terminal_active/417note: , function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:943:10: missed: Root stmt: after_off_929 = _927 + _928;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: print_diff_lines.constprop/473note:  -> terminal_cols/418node 0x38aebc48 (max_nunits=2, refcnt=1), function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:948:17:  missed: const vector(2) long unsigned int  not inlinable: 
print_diff_lines.constprop/473/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15:  -> note: terminal_active/417, function body not available
op template: _927 = MEM[(const struct grep_line_ty *)_53].match_off;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: 	stmt 0 _927 = MEM[(const struct grep_line_ty *)_53].match_off;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:961:3: missed: 	stmt 1 _928 = MEM[(const struct grep_line_ty *)_53].match_len;
  not inlinable: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: print_diff_lines.constprop/473note:  -> print_line_prefix.constprop/475------>vectorizing SLP node starting from: , --param max-inline-insns-auto limit reached
_927 = MEM[(const struct grep_line_ty *)_53].match_off;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:964:7: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note:   not inlinable: transform load.
print_diff_lines.constprop/473 -> terminal_active/417/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: , function body not available
note: create vector_type-pointer variable to type: const vector(2) long unsigned int  vectorizing a pointer ref: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: missed: MEM[(const struct grep_line_ty *)_53].match_off
  not inlinable: print_diff_lines.constprop/473 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15:   not inlinable: note: print_diff_lines.constprop/473 -> created __builtin_expect/373vectp.463_597, function body not available

/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: , function body not available
note: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: missed: add new stmt:   not inlinable: vect__927.464_845 = MEM <const vector(2) long unsigned int> [(long unsigned int *)vectp.463_597];
print_diff_lines.constprop/473 -> __builtin_unreachable/474/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: , unreachable
note: /usr/include/bits/stdio.h:103:10: missed: add new stmt: vectp.463_526 = vectp.463_597 + 8;
  not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: note:   not inlinable: print_diff_lines.constprop/473vectorizing stmts using SLP.
 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1110:15: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:998:8: note: missed: ***** The result for vector mode V32QI would be the same
  not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:999:5: missed:   not inlinable: print_diff_lines.constprop/473 -> ui_print_diff_line_chars/364, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1001:11: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1001:11: missed:   not inlinable: print_diff_lines.constprop/473 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1008:7: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1011:7: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:947:29: missed:   not inlinable: print_diff_lines.constprop/473 -> memchr/415, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1017:17: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1024:4: missed:   not inlinable: print_diff_lines.constprop/473 -> print_line_prefix.constprop/475, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1027:8: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_unreachable/474, unreachable
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1061:9: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1062:6: missed:   not inlinable: print_diff_lines.constprop/473 -> ui_print_diff_line_chars/364, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1064:12: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1064:12: missed:   not inlinable: print_diff_lines.constprop/473 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1071:8: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1074:8: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1078:17: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1085:4: missed:   not inlinable: print_diff_lines.constprop/473 -> print_line_prefix.constprop/475, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1086:8: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: print_diff_lines.constprop/473 -> __overflow/374, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1089:8: missed:   not inlinable: print_diff_lines.constprop/473 -> terminal_active/417, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:416:45: missed:   not inlinable: match_pushback.constprop/472 -> realloc/384, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:417:3: missed:   not inlinable: match_pushback.constprop/472 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:417:3: missed:   not inlinable: match_pushback.constprop/472 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:423:3: missed:   not inlinable: match_pushback.constprop/472 -> memcpy/412, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:425:3: missed:   not inlinable: match_pushback.constprop/472 -> memset/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1391:4: missed:   not inlinable: ui_scan_file/369 -> print_diff_lines.constprop/473, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1390:4: missed:   not inlinable: ui_scan_file/369 -> print_diff_lines.constprop/473, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1380:23: missed:   not inlinable: ui_scan_file/369 -> jstr_countchr_len/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1379:29: missed:   not inlinable: ui_scan_file/369 -> jstr_countchr_len/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1365:5: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1365:5: missed:   not inlinable: ui_scan_file/369 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:224:9: __builtin_expect/373note: , function body not available
***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/builder.h:642:103: missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:224:9: note:   not inlinable: ui_scan_file/369 -> ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
jstr_append_len/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1358:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1358:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: ui_scan_file/369 -> jstr_append_len/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1356:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1356:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: ui_scan_file/369 -> jstr_append_len/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1355:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_re_rplcbackrefcpy/406, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1353:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1353:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1352:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1352:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/usr/local/include/jstr/builder.h:304:67: missed:   not inlinable: ui_scan_file/369 -> jstr_reserve/416, function body not available
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1350:32: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_re_rplcbackrefstrlen/405, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1345:6: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1345:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: ui_scan_file/369 -> jstr_append_len/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1337:4: missed:   not inlinable: ui_scan_file/369 -> ranges_reserve.isra/478, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1336:4: missed:   not inlinable: ui_scan_file/369 -> ranges_reserve.isra/478, --param max-inline-insns-auto limit reached
/usr/local/include/jstr/builder.h:98:6: missed:   not inlinable: ui_scan_file/369 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1303:45: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_re_rplcbackreflast/403, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1300:42: missed:   not inlinable: ui_scan_file/369 -> jstr_internal_re_rplcbackreffirst/402, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1212:7: missed:   not inlinable: confirm_scan_fixed_matches/367 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1207:39: missed:   not inlinable: confirm_scan_fixed_matches/367 -> jstr_memmem_exec/413, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1157:4: missed:   not inlinable: confirm_scan_regex_matches/366 -> match_pushback.constprop/472, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1153:8: missed:   not inlinable: confirm_scan_regex_matches/366 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1148:19: missed:   not inlinable: confirm_scan_regex_matches/366 -> jstr_re_exec_len/410, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1147:3: missed:   not inlinable: confirm_scan_regex_matches/366 -> memset/409, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1145:38: missed:   not inlinable: confirm_scan_regex_matches/366 -> jstr_internal_re_notbol/408, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_print_diff_line_chars/364 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_print_diff_line_chars/364 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_print_diff_line_chars/364 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_print_diff_line_chars/364 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:867:6: missed:   not inlinable: ui_print_diff_line_chars/364 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed:   not inlinable: ui_print_diff_line_chars/364 -> ferror/383, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: missed:   not inlinable: ui_print_size_t/362 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_print_size_t/362 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_print_size_t/362 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: missed:   not inlinable: ui_print_size_t/362 -> __builtin_constant_p/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:780:6: missed:   not inlinable: ui_print_size_t/362 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed:   not inlinable: ui_print_size_t/362 -> ferror/383, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:689:14: missed:   not inlinable: line_counter_get/359 -> jstr_countchr_len/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:686:15: missed:   not inlinable: line_counter_get/359 -> jstr_countchr_len/407, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:685:6: missed:   not inlinable: line_counter_get/359 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:623:33: missed:   not inlinable: line_get_end/357 -> memchr/415, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:594:21: missed:   not inlinable: line_get_start/356 -> jstr_memrchr/414, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:557:6: missed:   not inlinable: ui_file_pushback/355 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:551:2: missed:   not inlinable: ui_file_pushback/355 -> jstr_strcpy_len/387, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:550:2: missed:   not inlinable: ui_file_pushback/355 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:550:2: missed:   not inlinable: ui_file_pushback/355 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:549:24: missed:   not inlinable: ui_file_pushback/355 -> malloc/386, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:545:3: missed:   not inlinable: ui_file_pushback/355 -> jstr_internal_errdie.constprop/476, function not inlinable
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:545:3: missed:   not inlinable: ui_file_pushback/355 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:544:35: missed:   not inlinable: ui_file_pushback/355 -> realloc/384, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: missed:   not inlinable: get_file_cache_max/354 -> get_free_ram_size/353, --param large-stack-frame-growth limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed:   not inlinable: get_free_ram_size/353 -> procfs_iter_next/401, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:473:15: missed:   not inlinable: get_free_ram_size/353 -> strtoul/400, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:472:43: missed:   not inlinable: get_free_ram_size/353 -> memcmp/399, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:463:2: missed:   not inlinable: get_free_ram_size/353 -> procfs_iter_init/398, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:457:6: missed:   not inlinable: get_free_ram_size/353 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:456:2: missed:   not inlinable: get_free_ram_size/353 -> close/397, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:455:26: missed:   not inlinable: get_free_ram_size/353 -> read/396, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:451:6: missed:   not inlinable: get_free_ram_size/353 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:450:17: missed:   not inlinable: get_free_ram_size/353 -> open/395, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed:   not inlinable: ui_ok/351 -> ferror/383, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:360:8: missed:   not inlinable: ui_grep_line/350 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:360:8: missed:   not inlinable: ui_grep_line/350 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:358:8: missed:   not inlinable: ui_grep_line/350 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:358:8: missed:   not inlinable: ui_grep_line/350 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:356:8: missed:   not inlinable: ui_grep_line/350 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:356:8: missed:   not inlinable: ui_grep_line/350 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:353:2: missed:   not inlinable: ui_grep_line/350 -> ui_print_size_t/362, --param max-inline-insns-auto limit reached
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:348:9: missed:   not inlinable: ui_grep_line/350 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:348:9: missed:   not inlinable: ui_grep_line/350 -> __builtin_constant_p/370, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:346:6: missed:   not inlinable: ui_grep_line/350 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:315:3: missed:   not inlinable: ui_result_free/349 -> free/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:314:6: missed:   not inlinable: ui_result_free/349 -> pipeline_result_return_try_send/382, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:313:2: missed:   not inlinable: ui_result_free/349 -> free/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:311:3: missed:   not inlinable: ui_result_free/349 -> free/381, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:310:3: missed:   not inlinable: ui_result_free/349 -> jstr_free_j/380, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:284:7: missed:   not inlinable: ui_result/348 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:284:7: missed:   not inlinable: ui_result/348 -> ui_report_changed/343, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:279:8: missed:   not inlinable: ui_result/348 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:279:8: missed:   not inlinable: ui_result/348 -> ui_replaced_buf/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:272:6: missed:   not inlinable: ui_result/348 -> ui_file_pushback/355, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:267:9: missed:   not inlinable: ui_result/348 -> ui_scan_file/369, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:264:5: missed:   not inlinable: ui_result/348 -> ui_file_pushback/355, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:263:32: missed:   not inlinable: ui_result/348 -> isatty/379, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:263:8: missed:   not inlinable: ui_result/348 -> isatty/379, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:256:9: missed:   not inlinable: ui_result/348 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:256:9: missed:   not inlinable: ui_result/348 -> ui_replaced_buf/342, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: missed:   not inlinable: ui_result/348 -> ui_file_pushback/355, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:219:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:218:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:217:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:216:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:215:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:214:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:213:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:212:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:211:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:210:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:207:7: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:206:7: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:205:7: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:204:7: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:203:6: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:247:2: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:201:6: missed: missed:   not inlinable: ui_format_grep_line/347 -> __builtin_expect/373, function body not available
statement clobbers memory: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:201:6: __atomic_store_8 (&current_root, __atomic_store_tmp.2_1, 3);
missed: /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:248:2:   not inlinable: missed: ui_format_grep_line/347 -> __builtin_expect/373statement clobbers memory: , function body not available
__atomic_fetch_add_8 (&root_epoch, 1, 4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:135:6: missed:   not inlinable: ui_append_char/345 -> /home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:249:1: __builtin_expect/373note: , function body not available
/usr/local/include/jstr/builder.h:1069:60: ***** Analysis failed with vector mode VOID
missed:   not inlinable: ui_append_char/345 -> jstr_pushback/378, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:108:6: missed:   not inlinable: ui_append/344 -> __builtin_expect/373, function body not available
/usr/local/include/jstr/builder.h:642:103: missed:   not inlinable: ui_append/344 -> jstr_append_len/377, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:79:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_report_changed/343 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:110:10: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:77:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:77:7: missed:   not inlinable: ui_report_changed/343 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_report_changed/343 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:77:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_constant_p/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:73:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_report_changed/343 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:93:10: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:71:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:71:7: missed:   not inlinable: ui_report_changed/343 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_report_changed/343 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_report_changed/343 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:71:7: missed:   not inlinable: ui_report_changed/343 -> __builtin_constant_p/370, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:6: missed:   not inlinable: ui_replaced_buf/342 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:6: missed:   not inlinable: ui_replaced_buf/342 -> fwrite_unlocked/372, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_replaced_buf/342 -> __overflow/374, function body not available
/usr/include/bits/stdio.h:103:10: missed:   not inlinable: ui_replaced_buf/342 -> __builtin_expect/373, function body not available
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:6: missed:   not inlinable: ui_replaced_buf/342 -> __builtin_constant_p/370, function body not available
optimized:  Inlined ui_size_t_width.part.0/479 into ui_size_t_width/361 which now has time 26.680000 and size 9, net change of +1.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:37: optimized:  Inlined line_get_start/480 into ui_scan_file/369 which now has time 5069.183479 and size 369, net change of +5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:106: optimized:  Inlined match_line_end/481 into ui_scan_file/369 which now has time 5141.804436 and size 375, net change of +6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:725:9: optimized:  Inlined line_get_end/482 into match_line_end/481 which now has time 5292.156906 and size 15, net change of +5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:725:9: optimized:  Inlined line_get_end/357 into match_line_end/360 which now has time 23.239305 and size 20, net change of -8.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1327:31: optimized:  Inlined line_get_start/356 into ui_scan_file/369 which now has time 5309.956909 and size 385, net change of -8.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:557:6: optimized:  Inlined get_file_cache_max/354 into ui_file_pushback/355 which now has time 80.095000 and size 75, net change of -5.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1329:24: optimized:  Inlined line_counter_get/359 into ui_scan_file/369 which now has time 5329.779640 and size 397, net change of -14.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1328:29: optimized:  Inlined match_line_end/360 into ui_scan_file/369 which now has time 5355.020462 and size 408, net change of -9.
optimized:  Inlined ui_size_t_width.part.0/483 into print_diff_lines.constprop/473 which now has time 2747.158630 and size 569, net change of +1.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:211:6: optimized:  Inlined ui_append_line_number/346 into ui_format_grep_line/347 which now has time 144.196553 and size 119, net change of -7.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:207:7: optimized:  Inlined ui_append_char/484 into ui_format_grep_line/347 which now has time 146.322317 and size 123, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:213:6: optimized:  Inlined ui_append_char/485 into ui_format_grep_line/347 which now has time 147.953227 and size 127, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:219:6: optimized:  Inlined ui_append_char/345 into ui_format_grep_line/347 which now has time 148.819959 and size 131, net change of -7.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1216:3: missed:   not inlinable: confirm_scan_fixed_matches/367 -> match_pushback.constprop/472, --param max-inline-insns-auto limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1313:3: optimized:  Inlined confirm_scan_fixed_matches/367 into ui_scan_file/369 which now has time 5428.477753 and size 432, net change of -10.
optimized:  Inlined ui_size_t_width.part.0/425 into print_diff_lines.constprop/473 which now has time 2747.796326 and size 570, net change of -6.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1311:3: optimized:  Inlined confirm_scan_regex_matches/366 into ui_scan_file/369 which now has time 5583.033043 and size 497, net change of -8.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:204:7: optimized:  Inlined ui_append/486 into ui_format_grep_line/347 which now has time 151.735959 and size 135, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:205:7: optimized:  Inlined ui_append/487 into ui_format_grep_line/347 which now has time 154.360359 and size 139, net change of +4.
BB 214 is always executed in loop 7
BB 210 is always executed in loop 7
BB 202 is always executed in loop 6
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:206:7: BB 179 is always executed in loop 14
optimized: BB 170 is always executed in loop 16
BB 165 is always executed in loop 18
 Inlined BB 157 is always executed in loop 20
ui_append/488 into BB 152 is always executed in loop 21
ui_format_grep_line/347 which now has time 156.722320 and size 143, net change of +4.
BB 144 is always executed in loop 22
BB 139 is always executed in loop 23
BB 134 is always executed in loop 25
BB 129 is always executed in loop 26
BB 188 is always executed in loop 5
BB 99 is always executed in loop 13
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:210:6: BB 36 is always executed in loop 4
optimized: BB 42 is always executed in loop 12
BB 23 is always executed in loop 3
 Inlined BB 20 is always executed in loop 2
ui_append/489 into BB 6 is always executed in loop 11
ui_format_grep_line/347 which now has time 158.959507 and size 147, net change of +4.
BB 5 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 1, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:168:9: hotter_than_inner_loop is NULL
optimized: loop 6's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
 Inlined loop 5's coldest_outermost_loop is 1, ui_append/490hotter_than_inner_loop is NULL
 into ui_append_line_number/346loop 14's coldest_outermost_loop is 1,  which now has time 160.972976 and size 18, net change of +4.
hotter_than_inner_loop is NULL
loop 16's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 18's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 20's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:212:6: optimized: loop 21's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 22's coldest_outermost_loop is 1,  Inlined hotter_than_inner_loop is NULL
ui_append/491 into loop 23's coldest_outermost_loop is 1, ui_format_grep_line/347hotter_than_inner_loop is NULL
 which now has time 162.785098 and size 155, net change of +4.
loop 25's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 26's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 13's coldest_outermost_loop is 13, /home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:214:6: hotter_than_inner_loop is 1
optimized: loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
 Inlined loop 4's coldest_outermost_loop is 1, ui_append/492hotter_than_inner_loop is NULL
 into ui_format_grep_line/347loop 12's coldest_outermost_loop is 1,  which now has time 164.252917 and size 159, net change of +4.
hotter_than_inner_loop is 3
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 11's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:215:6: optimized:  Inlined ui_append/493 into ui_format_grep_line/347 which now has time 165.573954 and size 163, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:216:6: optimized:  Inlined ui_append/494 into ui_format_grep_line/347 which now has time 166.762887 and size 167, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:217:6: optimized:  Inlined ui_append/495 into ui_format_grep_line/347 which now has time 167.832927 and size 171, net change of +4.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:218:6: optimized:  Inlined ui_append/344 into ui_format_grep_line/347 which now has time 168.795963 and size 175, net change of -8.
Unit growth for small function inlining: 2385->2361 (-2%)
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: missed:   not inlinable: get_file_cache_max/354 -> get_free_ram_size/353, --param large-stack-frame-growth limit reached
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: missed:   not inlinable: get_file_cache_max/354 -> get_free_ram_size/353, --param large-stack-frame-growth limit reached

Inlined 89 calls, eliminated 17 functions

/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:271:9: missed: statement clobbers memory: _1 = __atomic_load_8 (&current_root, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:271:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:294:9: missed: statement clobbers memory: _1 = __atomic_load_8 (&root_epoch, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:294:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:317:9: missed: statement clobbers memory: _1 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:317:64: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:335:9: missed: statement clobbers memory: _6 = spsc_chan_try_send (&P.retire_node_return, node_3(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:335:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.retire_node_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:350:9: note: ***** Analysis failed with vector mode VOID
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed: statement clobbers memory: _13 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:447:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed: statement clobbers memory: _13 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:450:17: missed: statement clobbers memory: fd_21 = open ("/proc/meminfo", 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:455:26: missed: statement clobbers memory: read_sz_23 = read (fd_21, &buf, 4096);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:456:2: missed: statement clobbers memory: close (fd_21);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:463:2: missed: statement clobbers memory: procfs_iter_init (&iter, &buf, _7);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: missed: statement clobbers memory: _13 = procfs_iter_next (&iter, &key, &key_len, &val, &val_len, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:472:43: missed: statement clobbers memory: _10 = memcmp (key.37_9, "MemAvailable", 12);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:473:15: missed: statement clobbers memory: _12 = strtoul (val.38_11, 0B, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:478:29: note: ***** Analysis failed with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:478:29: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V32QI
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:371:9: missed: statement clobbers memory: _6 = spsc_chan_try_send (&P.grep_msg_return, msg_3(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:371:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:28: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.grep_msg_return);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:388:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:471:9: note: considering unrolling loop 1 at BB 11
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:411:9: missed: statement clobbers memory: _12 = spsc_chan_try_send (_5, res_10(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:407:1: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: missed: statement clobbers memory: _11 = spsc_chan_try_recv (_5);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:432:26: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:455:24: missed: statement clobbers memory: _3 = spsc_chan_recv (&P.cmd);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:455:9: note: /usr/local/include/jstr/macros.h:899:8: ***** Analysis failed with vector mode VOID
missed: statement clobbers memory: _3 = strerror (err_2);
/usr/local/include/jstr/macros.h:899:8: missed: statement clobbers memory: ret_7 = fprintf (stderr.34_4, "%s:%d:%s(): errno (%d): %s: ", "/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", line_5(D), func_6(D), err_2, _3);
/usr/local/include/jstr/macros.h:902:8: missed: statement clobbers memory: ret_10 = vfprintf (stderr.35_8, "%s", args_9(D));
/usr/local/include/jstr/macros.h:903:5: note: ***** Analysis failed with vector mode V8SI
/usr/local/include/jstr/macros.h:903:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:479:9: missed: statement clobbers memory: _4 = spmc_chan_send (&P.work, job_2(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:479:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:502:23: missed: statement clobbers memory: _3 = spmc_chan_try_recv (&P.work);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:502:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:529:9: missed: statement clobbers memory: _15 = spsc_chan_send (_8, res_13(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:529:9: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:529:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/usr/local/include/jstr/macros.h:934:2: missed: statement clobbers memory: __builtin_va_start (&args, 0);
/usr/local/include/jstr/macros.h:935:2: missed: statement clobbers memory: jstr_internal_verr.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", line_1(D), func_2(D), "%s", &args);
/usr/local/include/jstr/macros.h:936:2: missed: statement clobbers memory: __builtin_va_end (&args);
/usr/local/include/jstr/macros.h:937:2: missed: statement clobbers memory: exit (1);
/usr/local/include/jstr/macros.h:937:2: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: missed: statement clobbers memory: _14 = spsc_chan_try_recv (_8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:423:3: missed: statement clobbers memory: memcpy (_18, rm_17(D), 80);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:416:45: missed: statement clobbers memory: new_matches_7 = realloc (pretmp_45, prephitmp_39);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:425:3: missed: statement clobbers memory: memset (_44, 0, 80);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:423:3: missed: statement clobbers memory: memcpy (_44, rm_17(D), 80);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:417:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 417, &__PRETTY_FUNCTION__, "%s", "Out of memory allocating matches.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Analysis succeeded with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: node 0x29b101b8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: op template: *_14.start = start_15(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	stmt 0 *_14.start = start_15(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	stmt 1 *_14.end = end_16(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	children 0x29b10258
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: node (external) 0x29b10258 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	{ start_15(D), end_16(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Analysis succeeded with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: node 0x29b101b8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: op template: *_14.start = start_15(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	stmt 0 *_14.start = start_15(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	stmt 1 *_14.end = end_16(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	children 0x29b10258
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: node (external) 0x29b10258 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: 	{ start_15(D), end_16(D) }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: Cost model analysis for part in loop 0:
  Vector cost: 44
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: missed: not vectorized: vectorization is not profitable.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:582:9: missed: statement clobbers memory: _15 = spsc_chan_send (_8, res_13(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:420:39: note: ***** Analysis failed with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:582:9: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:582:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:608:26: missed: statement clobbers memory: _14 = spsc_chan_try_recv (_8);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:608:26: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:608:26: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:632:9: missed: statement clobbers memory: _4 = spsc_chan_send (&P.grep_msg, msg_2(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:632:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:655:28: missed: statement clobbers memory: _3 = spsc_chan_recv (&P.grep_msg);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:655:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:678:28: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.grep_msg);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:678:9: note: ***** Analysis failed with vector mode VOID
BB 5 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:702:9: missed: statement clobbers memory: _4 = spsc_chan_send (&P.grep_cfg, cfg_2(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:702:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:725:24: missed: statement clobbers memory: _3 = spsc_chan_recv (&P.grep_cfg);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:725:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:748:24: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.grep_cfg);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:748:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:772:9: missed: statement clobbers memory: _4 = spsc_chan_try_send (&P.grep_retire, lines_2(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:772:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:795:26: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.grep_retire);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:795:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:818:26: missed: statement clobbers memory: _3 = spsc_chan_recv (&P.ui_cmd);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:818:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1248:22: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1248:22: missed: SLP build failed.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1243:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1250:42: missed: statement clobbers memory: new_data_8 = realloc (_7, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1255:15: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1255:15: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 5 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:841:26: missed: statement clobbers memory: _3 = spsc_chan_try_recv (&P.ui_cmd);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:841:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:865:9: missed: statement clobbers memory: _7 = spsc_chan_send (&P.ui_ack, _3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:865:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1248:22: note: considering unrolling loop 1 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:888:18: missed: statement clobbers memory: v_6 = spsc_chan_recv (&P.ui_ack);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:891:27: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:915:6: missed: statement clobbers memory: _1 = spsc_chan_send (&P.ui_cmd, &cmd);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:888:18: missed: statement clobbers memory: v_11 = spsc_chan_recv (&P.ui_ack);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:891:27: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:41:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:6: missed: statement clobbers memory: iftmp.0_25 = fwrite_unlocked (data_16(D), 1, size_15(D), stdout.2_4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:5: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:43:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1015:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1017:6: missed: statement clobbers memory: _1 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1015:1: missed: statement clobbers memory: _2 = pipeline_start.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1015:1: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:68:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:71:7: missed: statement clobbers memory: iftmp.3_53 = fwrite_unlocked (fname_43(D), 1, fname_len_42(D), stderr.5_6);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: _74 = __overflow (stderr.6_10, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:77:7: missed: statement clobbers memory: iftmp.7_60 = fwrite_unlocked (fname_43(D), 1, fname_len_42(D), stdout.9_19);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: _90 = __overflow (stdout.10_84, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:79:6: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:79:6: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: statement clobbers memory: thrd_join (_6, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1135:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: statement clobbers memory: thrd_join (_6, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1128:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: statement clobbers memory: thrd_join (_6, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1130:6: missed: statement clobbers memory: _1 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1132:2: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 3, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1133:8: missed: statement clobbers memory: spsc_chan_send (&P.cmd, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1134:2: missed: statement clobbers memory: thrd_join (_2, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1136:3: missed: statement clobbers memory: thrd_join (_6, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1137:2: missed: statement clobbers memory: stop_ui_and_grep ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1138:2: missed: statement clobbers memory: free_state ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1139:2: missed: statement clobbers memory: __atomic_store_4 (&pipe_life, 0, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1139:2: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1139:2: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1135:23: note: considering unrolling loop 1 at BB 5
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1263:4: missed: statement clobbers memory: spsc_backoff (&spin);
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:167:15: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:197:1: missed: not vectorized: unsupported use in stmt.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:197:1: note: vectorized 0 loops in function.
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _102 = jstr_append_len (pretmp_183, _184, _190, "\x1b[31m", 5);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _110 = jstr_append_len (pretmp_183, _184, _190, fname_79(D), fname_len_83(D));
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _118 = jstr_append_len (pretmp_183, _184, _190, "\x1b[0m", 4);
/usr/local/include/jstr/builder.h:1069:60: missed: statement clobbers memory: _126 = jstr_pushback (pretmp_183, _184, _190, 58);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _134 = jstr_append_len (pretmp_183, _184, _190, "\x1b[32m", 5);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _153 = jstr_append_len (pretmp_183, _184, _190, _148, _147);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _161 = jstr_append_len (pretmp_183, _184, _190, "\x1b[0m", 4);
/usr/local/include/jstr/builder.h:1069:60: missed: statement clobbers memory: _169 = jstr_pushback (pretmp_183, _184, _190, 58);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _177 = jstr_append_len (pretmp_183, _184, _190, data_92(D), match_off_76(D));
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _185 = jstr_append_len (pretmp_183, _184, _190, "\x1b[31m", 5);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _193 = jstr_append_len (pretmp_183, _184, _190, _51, match_len_78(D));
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _201 = jstr_append_len (pretmp_183, _184, _190, "\x1b[0m", 4);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _209 = jstr_append_len (pretmp_183, _184, _190, _62, _60);
/usr/local/include/jstr/builder.h:1069:60: missed: statement clobbers memory: _217 = jstr_pushback (pretmp_183, _184, _190, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:135:5: note: ***** Analysis failed with vector mode V32QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:135:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V32QI
BB 10 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
BB 36 is always executed in loop 3
BB 38 is always executed in loop 2
BB 43 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1245:17: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1245:17: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1247:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1247:24: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1249:45: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1249:45: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1206:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: missed: statement clobbers memory: _157 = spsc_chan_try_recv (_156);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1208:6: missed: statement clobbers memory: _1 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1017:6: missed: statement clobbers memory: _123 = __atomic_load_4 (&pipe_life, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1206:1: missed: statement clobbers memory: _124 = pipeline_start.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1210:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_68, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1211:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_70, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1212:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_72, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1213:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_74, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1214:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_76, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1215:2: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_78, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1216:2: missed: statement clobbers memory: __atomic_store_4 (__atomic_store_ptr_80, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1218:20: missed: statement clobbers memory: _10 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1218:44: missed: statement clobbers memory: _11 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1219:2: missed: statement clobbers memory: __atomic_store_4 (__atomic_store_ptr_85, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1220:2: missed: statement clobbers memory: __atomic_store_8 (__atomic_store_ptr_87, 0, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1222:46: missed: statement clobbers memory: _15 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1222:70: missed: statement clobbers memory: _16 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1237:6: missed: statement clobbers memory: _27 = spsc_chan_send (&P.cmd, root_67(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1245:35: missed: statement clobbers memory: _33 = __atomic_load_8 (__atomic_store_ptr_70, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:26: missed: statement clobbers memory: _157 = spsc_chan_try_recv (_156);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1174:14: missed: statement clobbers memory: _140 = ui_result (_157, pretmp_49);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1178:5: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_68, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1170:5: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_68, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1184:2: missed: statement clobbers memory: ui_result_free (_157);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1252:6: missed: statement clobbers memory: ui_result_free (_157);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1263:4: missed: statement clobbers memory: spsc_backoff (&spin);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1265:2: missed: statement clobbers memory: __atomic_store_4 (__atomic_store_ptr_80, 4, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:24: missed: statement clobbers memory: _34 = __atomic_load_8 (__atomic_store_ptr_87, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1267:8: missed: statement clobbers memory: _39 = __atomic_load_4 (__atomic_store_ptr_85, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1226:7: missed: statement clobbers memory: _17 = spsc_chan_send (&P.ui_cmd, &cmd);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1228:7: missed: statement clobbers memory: _21 = spsc_chan_send (&P.cmd, root_67(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:888:18: missed: statement clobbers memory: v_126 = spsc_chan_recv (&P.ui_ack);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1235:10: missed: statement clobbers memory: _25 = __atomic_load_4 (__atomic_store_ptr_85, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1266:21: note: ***** Analysis failed with vector mode V4QI
BB 37 is always executed in loop 3
BB 40 is always executed in loop 2
BB 46 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:167:15: note: considering unrolling loop 1 at BB 12
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1687:8: note: considering unrolling loop 7 at BB 218
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1673:10: note: considering unrolling loop 6 at BB 210
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1119:9: note: considering unrolling loop 14 at BB 189
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1109:8: note: considering unrolling loop 16 at BB 180
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1107:8: note: considering unrolling loop 18 at BB 175
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1104:8: note: considering unrolling loop 20 at BB 167
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1102:8: note: considering unrolling loop 21 at BB 162
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1100:8: note: considering unrolling loop 22 at BB 154
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1099:9: note: considering unrolling loop 23 at BB 149
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1096:9: note: considering unrolling loop 25 at BB 144
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1094:8: note: considering unrolling loop 26 at BB 138
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:555:55: note: considering unrolling loop 3 at BB 39
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1247:24: note: considering unrolling loop 2 at BB 43
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/pipeline.c:1245:17: note: considering unrolling loop 1 at BB 23
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1642:45: note: considering unrolling loop 5 at BB 198
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1272:24: note: considering unrolling loop 13 at BB 112
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1555:26: note: considering unrolling loop 4 at BB 39
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1313:13: note: considering unrolling loop 12 at BB 46
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1531:10: note: considering unrolling loop 3 at BB 26
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1506:46: note: considering unrolling loop 2 at BB 21
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1234:30: note: considering unrolling loop 11 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:310:3: missed: statement clobbers memory: jstr_free_j (_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:311:3: missed: statement clobbers memory: free (_2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:313:2: missed: statement clobbers memory: free (_3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:314:6: missed: statement clobbers memory: _5 = pipeline_result_return_try_send (_4, res_9(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:315:3: missed: statement clobbers memory: free (res_9(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:316:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:316:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1232:29: note: considering unrolling loop 1 at BB 6
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: statement clobbers memory: _2 = ferror (stdout.32_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:9: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:9: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:544:35: missed: statement clobbers memory: tmp_37 = realloc (pretmp_67, prephitmp_7);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:549:24: missed: statement clobbers memory: _12 = malloc (_11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:551:2: missed: statement clobbers memory: jstr_strcpy_len (_12, fname_45(D), fname_len_41(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:505:21: missed: statement clobbers memory: free_ram_60 = get_free_ram_size ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:558:17: missed: not vectorized: more than one data ref in stmt: *file_40.content = *buf_54(D);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:550:2: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 550, &__PRETTY_FUNCTION__, "%s", "Out of memory copying cached filename.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:545:3: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 545, &__PRETTY_FUNCTION__, "%s", "Out of memory allocating cached files.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:560:29: note: ***** Analysis failed with vector mode V4QI
BB 3 is always executed in loop 2
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:747:1: missed: not vectorized: unsupported use in stmt.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:747:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: note: ***** Analysis failed with vector mode VOID
BB 3 is always executed in loop 2
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: note: considering unrolling loop 2 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 6 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:778:1: optimized: sinking common stores with same value to buf
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:786:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:778:1: missed: not vectorized: unsupported use in stmt.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:778:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: statement clobbers memory: _47 = ferror (stdout.32_46);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: missed: statement clobbers memory: fwrite_unlocked (_14, 1, prephitmp_45, stdout.41_13);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:790:8: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 5 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:786:13: note: considering unrolling loop 1 at BB 6
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.31_40, 10);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.22_17, 58);
BB 35 is always executed in loop 9
BB 30 is always executed in loop 7
BB 22 is always executed in loop 5
BB 17 is always executed in loop 4
BB 9 is always executed in loop 3
BB 4 is always executed in loop 1
loop 9's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _214 = __overflow (__stream_118, _213);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _196 = __overflow (__stream_109, _195);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _171 = __overflow (__stream_100, _170);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _163 = __overflow (__stream_95, _162);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _149 = __overflow (__stream_92, _148);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _133 = __overflow (pretmp_64, _132);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:359:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:359:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:357:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:357:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:354:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:354:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:352:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:352:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:349:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:349:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:347:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:347:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:342:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _133 = __overflow (pretmp_64, _132);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _149 = __overflow (__stream_92, _148);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _163 = __overflow (__stream_95, _162);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _171 = __overflow (__stream_100, _170);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _196 = __overflow (__stream_109, _195);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _214 = __overflow (__stream_118, _213);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _133 = __overflow (pretmp_64, _132);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:348:9: missed: statement clobbers memory: fwrite_unlocked (fname_82(D), 1, fname_len_87(D), stdout.17_9);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _149 = __overflow (__stream_92, _148);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.19_12, 58);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _163 = __overflow (__stream_95, _162);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:353:2: missed: statement clobbers memory: ui_print_size_t (line_98(D));
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _171 = __overflow (__stream_100, _170);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.22_17, 58);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:356:8: missed: statement clobbers memory: fwrite_unlocked (data_104(D), 1, match_off_103(D), stdout.24_21);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _196 = __overflow (__stream_109, _195);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:358:8: missed: statement clobbers memory: fwrite_unlocked (_28, 1, match_len_112(D), stdout.27_27);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _214 = __overflow (__stream_118, _213);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:360:8: missed: statement clobbers memory: fwrite_unlocked (_39, 1, _32, stdout.30_37);
/usr/include/bits/stdio.h:93:10: missed: statement clobbers memory: __overflow (stdout.31_40, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:362:1: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:362:1: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 34 is always executed in loop 9
BB 29 is always executed in loop 7
BB 21 is always executed in loop 5
BB 16 is always executed in loop 4
BB 8 is always executed in loop 3
BB 3 is always executed in loop 1
loop 9's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:359:8: note: considering unrolling loop 9 at BB 35
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:357:8: note: considering unrolling loop 7 at BB 30
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:354:8: note: considering unrolling loop 5 at BB 22
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:352:8: note: considering unrolling loop 4 at BB 17
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:349:9: note: considering unrolling loop 3 at BB 9
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:347:9: note: considering unrolling loop 1 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_91, 58);
BB 34 is always executed in loop 1
BB 29 is always executed in loop 2
BB 21 is always executed in loop 3
BB 16 is always executed in loop 4
BB 10 is always executed in loop 6
BB 4 is always executed in loop 7
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _130 = __overflow (__stream_119, _129);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _111 = __overflow (__stream_99, _110);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _87 = __overflow (__stream_76, _86);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _72 = __overflow (__stream_61, _71);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _38 = __overflow (pretmp_52, _37);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _19 = __overflow (__stream_7, _18);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:837:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:837:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:833:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:833:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:832:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:832:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:829:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:829:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:821:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _130 = __overflow (__stream_119, _129);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _111 = __overflow (__stream_99, _110);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _87 = __overflow (__stream_76, _86);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _72 = __overflow (__stream_61, _71);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _38 = __overflow (pretmp_52, _37);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _19 = __overflow (__stream_7, _18);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: statement clobbers memory: _2 = ferror (stdout.32_1);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _19 = __overflow (__stream_7, _18);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:830:8: missed: statement clobbers memory: fwrite_unlocked (fname_60(D), 1, fname_len_42(D), pretmp_52);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _38 = __overflow (pretmp_52, _37);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:830:8: missed: statement clobbers memory: fwrite_unlocked (fname_60(D), 1, fname_len_42(D), stdout.85_59);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _72 = __overflow (__stream_61, _71);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _87 = __overflow (__stream_76, _86);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_91, 58);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _111 = __overflow (__stream_99, _110);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:836:2: missed: statement clobbers memory: ui_print_size_t (line_118(D));
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _130 = __overflow (__stream_119, _129);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_134, 58);
/usr/include/bits/stdio.h:110:10: note: ***** Analysis failed with vector mode V4DI
/usr/include/bits/stdio.h:110:10: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 33 is always executed in loop 1
BB 28 is always executed in loop 2
BB 20 is always executed in loop 3
BB 15 is always executed in loop 4
BB 9 is always executed in loop 6
BB 4 is always executed in loop 7
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:837:8: note: considering unrolling loop 1 at BB 34
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:835:8: note: considering unrolling loop 2 at BB 29
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:833:8: note: considering unrolling loop 3 at BB 21
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:832:9: note: considering unrolling loop 4 at BB 16
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:829:9: note: considering unrolling loop 6 at BB 10
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:827:8: note: considering unrolling loop 7 at BB 4
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
BB 6 is always executed in loop 2
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_31, 32);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:871:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:871:23: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:875:15: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:875:15: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:865:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_31, 32);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: statement clobbers memory: _47 = ferror (stdout.32_46);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_38, _44);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_31, 32);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:886:11: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:886:11: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V4DI
BB 6 is always executed in loop 2
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:875:15: note: considering unrolling loop 2 at BB 7
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:871:23: note: considering unrolling loop 1 at BB 5
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_336, 10);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_297, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1062:6: missed: statement clobbers memory: ui_print_diff_line_chars (_246, seg_len_244, cols_109, &col);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_160, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:999:5: missed: statement clobbers memory: ui_print_diff_line_chars (_108, seg_len_106, cols_109, &col);
BB 115 is always executed in loop 1
BB 109 is always executed in loop 2
BB 98 is always executed in loop 6
BB 93 is always executed in loop 5
BB 83 is always executed in loop 7
BB 106 is always executed in loop 3
BB 79 is always executed in loop 18
BB 136 is always executed in loop 8
BB 55 is always executed in loop 10
BB 49 is always executed in loop 11
BB 38 is always executed in loop 15
BB 33 is always executed in loop 14
BB 23 is always executed in loop 16
BB 46 is always executed in loop 12
BB 19 is always executed in loop 17
BB 67 is always executed in loop 9
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 7's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 18's coldest_outermost_loop is 18, hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 8, hotter_than_inner_loop is NULL
loop 9's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 10's coldest_outermost_loop is 10, hotter_than_inner_loop is 9
loop 11's coldest_outermost_loop is 11, hotter_than_inner_loop is 9
loop 12's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 15's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 14's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 16's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 17's coldest_outermost_loop is 17, hotter_than_inner_loop is 9
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:927:1: optimized: sinking common stores with same value to col
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:951:27: optimized: sinking common stores to G.preview_lines_printed
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _293 = __overflow (pretmp_509, _292);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _277 = __overflow (__stream_266, _276);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _239 = __overflow (__stream_228, _238);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _222 = __overflow (pretmp_511, _221);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _332 = __overflow (pretmp_514, _331);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _156 = __overflow (pretmp_420, _155);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _140 = __overflow (__stream_129, _139);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _101 = __overflow (__stream_90, _100);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _83 = __overflow (pretmp_504, _82);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1072:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1072:11: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1070:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1070:11: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1035:16: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1035:16: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1056:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1056:13: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1036:31: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1036:47: missed: not vectorized: no vectype for stmt: _198 = *_197.end;
 scalar_type: const size_t
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:927:1: missed: not vectorized: unsupported use in stmt.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1087:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1087:11: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:947:65: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:947:65: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1009:10: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1009:10: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1007:10: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1007:10: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:972:15: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:972:15: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:993:12: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:993:12: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:973:30: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:973:46: missed: not vectorized: no vectype for stmt: _59 = *_58.end;
 scalar_type: const size_t
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:927:1: missed: not vectorized: unsupported use in stmt.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:927:1: note: vectorized 0 loops in function.
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _293 = __overflow (pretmp_509, _292);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _277 = __overflow (__stream_266, _276);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _222 = __overflow (pretmp_511, _221);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _239 = __overflow (__stream_228, _238);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _332 = __overflow (pretmp_514, _331);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _156 = __overflow (pretmp_420, _155);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _140 = __overflow (__stream_129, _139);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _83 = __overflow (pretmp_504, _82);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _101 = __overflow (__stream_90, _100);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:384:10: missed: statement clobbers memory: _2 = ferror (stdout.32_1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:941:25: missed: statement clobbers memory: _12 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:942:6: missed: statement clobbers memory: _16 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:943:10: missed: statement clobbers memory: cols_17 = terminal_cols ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:947:29: missed: statement clobbers memory: nl_25 = memchr (p_47, 10, _172);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:948:17: missed: statement clobbers memory: _19 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:961:3: missed: statement clobbers memory: print_line_prefix.constprop (fname_37(D), fname_len_38(D), line_35, _34, fname_color_39(D), line_color_40(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:964:7: missed: statement clobbers memory: _41 = terminal_active ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _83 = __overflow (pretmp_504, _82);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _101 = __overflow (__stream_90, _100);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:998:8: missed: statement clobbers memory: _107 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1001:11: missed: statement clobbers memory: fwrite_unlocked (_503, 1, seg_len_106, stdout.66_127);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:999:5: missed: statement clobbers memory: ui_print_diff_line_chars (_503, seg_len_106, cols_109, &col);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _140 = __overflow (__stream_129, _139);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1008:7: missed: statement clobbers memory: _144 = terminal_active ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _156 = __overflow (pretmp_420, _155);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_160, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1011:7: missed: statement clobbers memory: _167 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1078:17: missed: statement clobbers memory: _308 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1085:4: missed: statement clobbers memory: print_line_prefix.constprop (fname_37(D), fname_len_38(D), line_444, _319, fname_color_39(D), line_color_40(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1086:8: missed: statement clobbers memory: _320 = terminal_active ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _332 = __overflow (pretmp_514, _331);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_336, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1089:8: missed: statement clobbers memory: _343 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1017:17: missed: statement clobbers memory: _173 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1024:4: missed: statement clobbers memory: print_line_prefix.constprop (fname_37(D), fname_len_38(D), line_444, _184, fname_color_39(D), line_color_40(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1027:8: missed: statement clobbers memory: _185 = terminal_active ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _222 = __overflow (pretmp_511, _221);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _239 = __overflow (__stream_228, _238);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1061:9: missed: statement clobbers memory: _245 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1064:12: missed: statement clobbers memory: fwrite_unlocked (_510, 1, seg_len_244, stdout.77_264);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1062:6: missed: statement clobbers memory: ui_print_diff_line_chars (_510, seg_len_244, cols_109, &col);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _277 = __overflow (__stream_266, _276);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1071:8: missed: statement clobbers memory: _281 = terminal_active ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _293 = __overflow (pretmp_509, _292);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.10_297, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1074:8: missed: statement clobbers memory: _304 = terminal_active ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:940:15: note: ***** Analysis failed with vector mode V4DI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:940:15: note: ***** The result for vector mode V32QI would be the same
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:940:15: note: ***** Re-trying analysis with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:725:9: missed: statement clobbers memory: fwrite_unlocked (_591, 1, _572, stdout.201_590);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_561, 10);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_521, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:954:9: missed: statement clobbers memory: fwrite_unlocked ("-- [INSERT] --", 1, 14, stdout.195_519);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:940:15: note: ***** Analysis failed with vector mode V16QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:940:15: note: ***** Re-trying analysis with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1028:11: note: ***** Analysis failed with vector mode V8QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1028:11: note: ***** Re-trying analysis with vector mode V4QI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1028:11: note: ***** Analysis failed with vector mode V4QI
BB 116 is always executed in loop 1
BB 110 is always executed in loop 2
BB 99 is always executed in loop 6
BB 94 is always executed in loop 5
BB 84 is always executed in loop 7
BB 107 is always executed in loop 3
BB 80 is always executed in loop 18
BB 138 is always executed in loop 8
BB 56 is always executed in loop 10
BB 50 is always executed in loop 11
BB 39 is always executed in loop 15
BB 34 is always executed in loop 14
BB 24 is always executed in loop 16
BB 47 is always executed in loop 12
BB 20 is always executed in loop 17
BB 67 is always executed in loop 9
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is 3
loop 7's coldest_outermost_loop is 3, hotter_than_inner_loop is NULL
loop 18's coldest_outermost_loop is 18, hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 8, hotter_than_inner_loop is NULL
loop 9's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 10's coldest_outermost_loop is 10, hotter_than_inner_loop is 9
loop 11's coldest_outermost_loop is 11, hotter_than_inner_loop is 9
loop 12's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 15's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 14's coldest_outermost_loop is 9, hotter_than_inner_loop is 12
loop 16's coldest_outermost_loop is 9, hotter_than_inner_loop is NULL
loop 17's coldest_outermost_loop is 17, hotter_than_inner_loop is 9
BB 118 is always executed in loop 6
BB 110 is always executed in loop 8
BB 65 is always executed in loop 2
BB 55 is always executed in loop 5
BB 50 is always executed in loop 3
BB 23 is always executed in loop 7
BB 13 is always executed in loop 7
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is 1
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is 1
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: optimized: sinking common stores with same value to file_matches
consider run-time aliasing test between *_465 and G.mode
consider run-time aliasing test between *_465 and G.cflags
consider run-time aliasing test between *_465 and G.cflags
consider run-time aliasing test between *_465 and G.cflags
consider run-time aliasing test between *_465 and G.mode
consider run-time aliasing test between *_465 and G.cflags
consider run-time aliasing test between *_465 and G.mode
consider run-time aliasing test between *_465 and G.mode
consider run-time aliasing test between *_465 and G.mode
consider run-time aliasing test between *_465 and G.n
consider run-time aliasing test between *_465 and G.n
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _557 = __overflow (__stream_546, _556);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:465:21: missed: statement clobbers memory: base_506 = jstr_memrchr (_455, 47, _456);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _379 = __overflow (__stream_283, _378);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _297 = __overflow (__stream_275, _303);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2023:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2023:8: missed: not vectorized: Infinite loop detected.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:969:8: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:969:8: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1982:32: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1982:32: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1965:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1965:11: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1962:11: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1962:11: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:505:27: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:505:27: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:465:21: missed: statement clobbers memory: base_506 = jstr_memrchr (_455, 47, _456);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _297 = __overflow (__stream_275, _303);
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _379 = __overflow (__stream_283, _378);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:728:16: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:730:2: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:103:10: missed: failed: evolution of base is not affine.
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _557 = __overflow (__stream_546, _556);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1895:2: missed: statement clobbers memory: setup_terminal ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1896:2: missed: statement clobbers memory: vim_set_insert_mode (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1921:8: missed: statement clobbers memory: _9 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1923:4: missed: statement clobbers memory: jstr_unescape_copy (&G.find_plain, find_buf_222(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1924:4: missed: statement clobbers memory: jstr_unescape_copy (&G.rplc_plain, rplc_buf_224(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1930:5: missed: statement clobbers memory: term_home ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed: statement clobbers memory: term_home ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: missed: statement clobbers memory: rows_257 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1940:16: missed: statement clobbers memory: comp_ret_247 = far_compile (t_245(D), ptn_165, _16, iftmp.138_187, _18, 1, &err_buf, 256);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:410:19: missed: statement clobbers memory: ret_488 = jstr_re_comp (&G.include_re, iftmp.140_189, _487);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:412:4: missed: statement clobbers memory: regerror (ret_488, &G.include_re.reg, &tmp, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:413:4: missed: statement clobbers memory: snprintf (&err_buf, 256, "Invalid Include regex: %s", &tmp);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:405:4: missed: statement clobbers memory: jstr_re_free (&G.include_re);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:425:19: missed: statement clobbers memory: ret_494 = jstr_re_comp (&G.exclude_re, iftmp.139_188, _493);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:427:4: missed: statement clobbers memory: regerror (ret_494, &G.exclude_re.reg, &tmp, 128);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:428:4: missed: statement clobbers memory: snprintf (&err_buf, 256, "Invalid Exclude regex: %s", &tmp);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1946:6: missed: statement clobbers memory: _24 = strlen (&err_buf);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1946:6: missed: statement clobbers memory: jstr_strcpy_len (&last_err_buf, &err_buf, _24);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: missed: statement clobbers memory: rows_63 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:154:2: missed: statement clobbers memory: term_clear_screen ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:155:2: missed: statement clobbers memory: term_home ();
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _297 = __overflow (__stream_275, _303);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1963:11: missed: statement clobbers memory: fwrite_unlocked ("Regex error: ", 1, 13, stdout.142_27);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: missed: statement clobbers memory: _28 = strlen (&last_err_buf);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1964:11: missed: statement clobbers memory: fwrite_unlocked (&last_err_buf, 1, _28, stdout.145_33);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _379 = __overflow (__stream_283, _378);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1966:5: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_381, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:420:4: missed: statement clobbers memory: jstr_re_free (&G.exclude_re);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1956:32: missed: statement clobbers memory: rows_130 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:461:7: missed: statement clobbers memory: _503 = jstr_strstr_len (_455, _456, _457, _458);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:465:21: missed: statement clobbers memory: base_506 = jstr_memrchr (_455, 47, _456);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:469:7: missed: statement clobbers memory: _514 = jstr_re_match_len (&G.include_re, base_510, base_len_512, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:472:7: missed: statement clobbers memory: _516 = jstr_re_match_len (&G.exclude_re, base_510, base_len_512, 0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1990:6: missed: statement clobbers memory: ui_scan_file (t_245(D), _47, _455, _456, ptn_183, _41, iftmp.149_190, _43, &file_matches);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2005:11: missed: statement clobbers memory: fwrite_unlocked (". (some previews omitted)", 1, 25, stdout.152_57);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2006:5: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_389, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2012:4: missed: statement clobbers memory: term_clear_down ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:952:2: missed: statement clobbers memory: term_move_cursor (start_control_line_184, 1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:953:6: missed: statement clobbers memory: _518 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:956:9: missed: statement clobbers memory: fwrite_unlocked ("-- [NORMAL] --", 1, 14, pretmp_394);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:954:9: missed: statement clobbers memory: fwrite_unlocked ("-- [INSERT] --", 1, 14, pretmp_394);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:957:2: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_521, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:961:8: missed: statement clobbers memory: fwrite_unlocked ("  Stats:    ", 1, 12, stdout.197_528);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:962:2: missed: statement clobbers memory: ui_print_size_t (total_matches_170);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (pretmp_573, 43);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:965:8: missed: statement clobbers memory: fwrite_unlocked (" matches, ", 1, 10, stdout.198_537);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:966:2: missed: statement clobbers memory: ui_print_size_t (files_matched_175);
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (pretmp_683, 43);
/usr/include/bits/stdio.h:103:10: missed: statement clobbers memory: _557 = __overflow (__stream_546, _556);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:970:2: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_561, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _570 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _553 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _544 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _525 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _489 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _410 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:722:6: missed: statement clobbers memory: _559 = ui_ok ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:727:9: missed: statement clobbers memory: fwrite_unlocked (_611, 1, _592, pretmp_366);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:725:9: missed: statement clobbers memory: fwrite_unlocked (_591, 1, _572, pretmp_366);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:729:9: missed: statement clobbers memory: fwrite_unlocked (_613, 1, _612, stdout.205_630);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:730:2: missed: statement clobbers memory: term_clear_line_end ();
/usr/include/bits/stdio.h:110:10: missed: statement clobbers memory: __overflow (stdout.100_399, 10);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2028:4: missed: statement clobbers memory: term_clear_down ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2035:4: missed: statement clobbers memory: term_move_cursor (active_line_291, active_col_292);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2036:4: missed: statement clobbers memory: term_show_cursor ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2038:10: missed: statement clobbers memory: fflush (stdout.157_69);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2043:24: missed: statement clobbers memory: key_302 = confirm_read_key (&c);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2115:4: missed: statement clobbers memory: vim_set_insert_mode (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2105:5: missed: statement clobbers memory: memmove (_100, _99, _96);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2129:5: missed: statement clobbers memory: memmove (_117, _115, _113);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2084:4: missed: statement clobbers memory: vim_cancel_pending ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2067:4: missed: statement clobbers memory: vim_cancel_pending ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2152:5: missed: statement clobbers memory: vim_set_insert_mode (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2154:8: missed: statement clobbers memory: _127 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2167:5: missed: statement clobbers memory: vim_handle_key (c.189_153, _416, &cursors, &active_field, &needs_redraw, &needs_recompile, 7);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2170:10: missed: statement clobbers memory: _155 = vim_is_insert_mode ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2170:10: missed: statement clobbers memory: vim_is_insert_mode ();
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _414 = jstr_reserve (_413, _412, _411, _129);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2157:6: missed: statement clobbers memory: memmove (_140, _138, _136);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1886:1: missed: statement clobbers memory: restore_terminal.part.0 ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2124:10: missed: statement clobbers memory: fwrite_unlocked ("Aborted.\n", 1, 9, stderr.172_110);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2125:4: missed: statement clobbers memory: exit (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2156:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 2156, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:55:3: missed: statement clobbers memory: tcsetattr (0, 0, &orig_termios);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:57:7: missed: statement clobbers memory: write (1, "\x1b[?1049l\x1b[?25h", 14);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: node 0x38cbfd58 (max_nunits=4, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: op template: cursors[0] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 0 cursors[0] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 1 cursors[1] = _2;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 2 cursors[2] = _3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 3 cursors[3] = _4;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	children 0x38cbfe98
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: node (external) 0x38cbfe98 (max_nunits=1, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	{ _1, _2, _3, _4 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: Cost model analysis for part in loop 0:
  Vector cost: 28
  Scalar cost: 64
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: node 0x38cbffd8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: op template: cursors[4] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	stmt 0 cursors[4] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	stmt 1 cursors[5] = _6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	children 0x38cc0118
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: node (external) 0x38cc0118 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	{ _5, _6 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: Cost model analysis for part in loop 0:
  Vector cost: 20
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node 0x38cc01b8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	children 0x38cc0258
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node (constant) 0x38cc0258 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node 0x38cc02f8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	children 0x38cc0398
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node (constant) 0x38cc0398 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Cost model analysis for part in loop 1:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: optimized: basic block part vectorized using 32 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: node 0x38cbfd58 (max_nunits=4, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: op template: cursors[0] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 0 cursors[0] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 1 cursors[1] = _2;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 2 cursors[2] = _3;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	stmt 3 cursors[3] = _4;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	children 0x38cbfe98
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: node (external) 0x38cbfe98 (max_nunits=1, refcnt=1) vector(4) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: 	{ _1, _2, _3, _4 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: ------>vectorizing SLP node starting from: cursors[0] = _1;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: create vector_type-pointer variable to type: vector(4) long unsigned int  vectorizing a pointer ref: cursors[0]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: created &cursors[0]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: add new stmt: MEM <vector(4) long unsigned int> [(long unsigned int *)&cursors] = _618;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1904:22: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: node 0x38cbffd8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: op template: cursors[4] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	stmt 0 cursors[4] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	stmt 1 cursors[5] = _6;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	children 0x38cc0118
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: node (external) 0x38cc0118 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: 	{ _5, _6 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: ------>vectorizing SLP node starting from: cursors[4] = _5;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: cursors[4]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: created &cursors[4]
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)&cursors + 32B] = _620;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1908:25: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node 0x38cc01b8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	children 0x38cc0258
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node (constant) 0x38cc0258 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: ------>vectorizing SLP node starting from: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: created &G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)&G + 352B] = { 0, 0 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node 0x38cc02f8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: op template: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 0 G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	stmt 1 G.selected_line = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	children 0x38cc0398
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: node (constant) 0x38cc0398 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: 	{ 0, 0 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: ------>vectorizing SLP node starting from: G.scroll_offset = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: created &G.scroll_offset
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)&G + 352B] = { 0, 0 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1950:21: note: ***** The result for vector mode V32QI would be the same
BB 117 is always executed in loop 6
BB 109 is always executed in loop 8
BB 65 is always executed in loop 2
BB 55 is always executed in loop 5
BB 50 is always executed in loop 3
BB 23 is always executed in loop 7
BB 13 is always executed in loop 7
BB 4 is always executed in loop 1
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 8's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is 1
loop 3's coldest_outermost_loop is 3, hotter_than_inner_loop is 1
loop 7's coldest_outermost_loop is 7, hotter_than_inner_loop is 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1072:11: note: considering unrolling loop 1 at BB 131
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1070:11: note: considering unrolling loop 2 at BB 125
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1056:13: note: considering unrolling loop 6 at BB 112
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1054:13: note: considering unrolling loop 5 at BB 106
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1036:31: note: considering unrolling loop 7 at BB 93
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1035:16: note: considering unrolling loop 3 at BB 122
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: note: considering unrolling loop 18 at BB 89
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1087:11: note: considering unrolling loop 8 at BB 152
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1009:10: note: considering unrolling loop 10 at BB 63
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1007:10: note: considering unrolling loop 11 at BB 57
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:993:12: note: considering unrolling loop 15 at BB 44
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:991:12: note: considering unrolling loop 14 at BB 38
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:973:30: note: considering unrolling loop 16 at BB 25
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:972:15: note: considering unrolling loop 12 at BB 54
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:752:13: note: considering unrolling loop 17 at BB 21
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:947:65: note: considering unrolling loop 9 at BB 75
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2020:40: note: considering unrolling loop 6 at BB 108
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:969:8: note: considering unrolling loop 8 at BB 100
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1983:35: note: considering unrolling loop 2 at BB 59
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1965:11: note: considering unrolling loop 5 at BB 49
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1962:11: note: considering unrolling loop 3 at BB 44
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:505:27: note: considering unrolling loop 7 at BB 12
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:1920:6: note: considering unrolling loop 1 at BB 4
BB 54 is always executed in loop 3
BB 34 is always executed in loop 2
BB 53 is always executed in loop 1
BB 51 is always executed in loop 1
BB 48 is always executed in loop 1
BB 44 is always executed in loop 1
BB 42 is always executed in loop 1
BB 34 is always executed in loop 1
BB 33 is always executed in loop 1
BB 15 is always executed in loop 4
BB 30 is always executed in loop 5
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:53: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1342:51: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1342:32: missed: failed: evolution of base is not affine.
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _212 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, _49, _47);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:594:21: missed: statement clobbers memory: nl_292 = jstr_memrchr (pretmp_416, 10, _291);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1145:38: missed: statement clobbers memory: _247 = jstr_internal_re_notbol (_246, off_67, _245);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1207:39: missed: statement clobbers memory: p_276 = jstr_memmem_exec (t_160(D), _275, _273, find_162(D), find_len_163(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1322:12: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1322:12: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1339:25: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1339:25: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:34: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:34: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1132:9: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1132:9: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1206:27: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1207:39: missed: statement clobbers memory: p_276 = jstr_memmem_exec (t_160(D), _275, _273, find_162(D), find_len_163(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1286:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:594:21: missed: statement clobbers memory: nl_292 = jstr_memrchr (pretmp_416, 10, _291);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:53: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1342:51: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1342:32: missed: failed: evolution of base is not affine.
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _212 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, _49, _47);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1145:38: missed: statement clobbers memory: _247 = jstr_internal_re_notbol (_246, off_67, _245);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1207:39: missed: statement clobbers memory: p_276 = jstr_memmem_exec (t_160(D), _275, _273, find_162(D), find_len_163(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1300:42: missed: statement clobbers memory: rplc_backref1_154 = jstr_internal_re_rplcbackreffirst (rplc_151(D), rplc_len_152(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1303:45: missed: statement clobbers memory: rplc_backref1_e_156 = jstr_internal_re_rplcbackreflast (rplc_backref1_154, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1207:39: missed: statement clobbers memory: p_276 = jstr_memmem_exec (t_160(D), _275, _273, find_162(D), find_len_163(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1216:3: missed: statement clobbers memory: match_pushback.constprop (m_start_279, m_end_280, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1145:38: missed: statement clobbers memory: _247 = jstr_internal_re_notbol (_246, off_67, _245);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1147:3: missed: statement clobbers memory: memset (&rm, 0, 80);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1148:19: missed: statement clobbers memory: ret_251 = jstr_re_exec_len (&G.regex, _250, _249, 10, &rm, eflags_curr_248);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1157:4: missed: statement clobbers memory: match_pushback.constprop (m_start_257, m_end_259, &rm);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:594:21: missed: statement clobbers memory: nl_292 = jstr_memrchr (pretmp_416, 10, _291);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:623:33: missed: statement clobbers memory: nl_300 = memchr (_299, 10, _298);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:594:21: missed: statement clobbers memory: nl_326 = jstr_memrchr (pretmp_416, 10, _325);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:623:33: missed: statement clobbers memory: nl_334 = memchr (_333, 10, _332);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:689:14: missed: statement clobbers memory: _316 = jstr_countchr_len (_11, 10, pretmp_420);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:686:15: missed: statement clobbers memory: _313 = jstr_countchr_len (_312, 10, _310);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1336:4: missed: statement clobbers memory: ranges_reserve.isra (&G.old_ranges, num_block_matches_176);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1337:4: missed: statement clobbers memory: ranges_reserve.isra (&G.new_ranges, num_block_matches_176);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _212 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, _49, _47);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _219 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, rplc_151(D), rplc_len_152(D));
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1350:32: missed: statement clobbers memory: rplcwbackref_len_200 = jstr_internal_re_rplcbackrefstrlen (_60, rplc_backref1_131, rplc_backref1_e_132, rplc_len_152(D), 10);
/usr/local/include/jstr/builder.h:304:67: missed: statement clobbers memory: _213 = jstr_reserve (&MEM[(struct jstr_ty *)&G + 104B].data, &MEM[(struct jstr_ty *)&G + 104B].size, &MEM[(struct jstr_ty *)&G + 104B].capacity, _61);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1355:6: missed: statement clobbers memory: jstr_internal_re_rplcbackrefcpy (_77, mtc_src_203, _65, rplc_151(D), _76, 10);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _218 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, _78, rplcwbackref_len_200);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _220 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 128B].data, &MEM[(struct jstr_ty *)&G + 128B].size, &MEM[(struct jstr_ty *)&G + 128B].capacity, _92, _90);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1379:29: missed: statement clobbers memory: _452 = jstr_countchr_len (_450, 10, _451);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1380:23: missed: statement clobbers memory: _456 = jstr_countchr_len (pretmp_454, 10, pretmp_453);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1390:4: missed: statement clobbers memory: print_diff_lines.constprop (_450, _451, _120, num_block_matches_176, "\x1b[31m", "\x1b[31m", "\x1b[31m", fname_189(D), fname_len_190(D), cstore_318, _119);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1391:4: missed: statement clobbers memory: print_diff_lines.constprop (_124, _123, _122, num_block_matches_176, "\x1b[32m", "\x1b[32m", "\x1b[32m", fname_189(D), fname_len_190(D), new_line.47_121, trailing_nl_354);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1358:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1358, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1365:5: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1365, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1356:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1356, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1353:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1353, &__PRETTY_FUNCTION__, "%s", "Out of memory allocating replacement buffer.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1352:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1352, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1345:6: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c", 1345, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b301d8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: *_43.start = _44;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 0 *_43.start = _44;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 *_43.end = _46;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	children 0x29b30278
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b30278 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: _44 = _40 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 0 _44 = _40 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 _46 = _45 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	children 0x29b30318 0x29b303b8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b30318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	[l] stmt 0 _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 _45 = *_39.end;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node (external) 0x29b303b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	{ _331, _331 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: Cost model analysis for part in loop 3:
  Vector cost: 56
  Scalar cost: 64
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b301d8 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: *_43.start = _44;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 0 *_43.start = _44;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 *_43.end = _46;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	children 0x29b30278
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b30278 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: _44 = _40 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 0 _44 = _40 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 _46 = _45 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	children 0x29b30318 0x29b303b8
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node 0x29b30318 (max_nunits=2, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: op template: _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	[l] stmt 0 _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	stmt 1 _45 = *_39.end;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: node (external) 0x29b303b8 (max_nunits=1, refcnt=1) vector(2) long unsigned int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: 	{ _331, _331 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: ------>vectorizing SLP node starting from: _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: transform load.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: *_39.start
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: created vectp.416_379
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: add new stmt: vect__40.417_374 = MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.416_379];
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: extracting lane for live stmt _40 = *_39.start;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: ------>vectorizing SLP node starting from: _44 = _40 - _331;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: vect_is_simple_use: operand *_39.start, type of def: internal
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: transform binary/unary operation.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: add new stmt: vect__44.418_380 = vect__40.417_374 - _376;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: ------>vectorizing SLP node starting from: *_43.start = _44;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: vect_is_simple_use: operand _40 - _331, type of def: internal
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: create vector_type-pointer variable to type: vector(2) long unsigned int  vectorizing a pointer ref: *_43.start
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: created vectp.420_382
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: add new stmt: MEM <vector(2) long unsigned int> [(long unsigned int *)vectp.420_382] = vect__44.418_380;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1341:34: note: ***** The result for vector mode V32QI would be the same
BB 59 is always executed in loop 3
BB 37 is always executed in loop 2
BB 57 is always executed in loop 1
BB 55 is always executed in loop 1
BB 52 is always executed in loop 1
BB 48 is always executed in loop 1
BB 46 is always executed in loop 1
BB 37 is always executed in loop 1
BB 36 is always executed in loop 1
BB 15 is always executed in loop 4
BB 33 is always executed in loop 5
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 2's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 5's coldest_outermost_loop is 5, hotter_than_inner_loop is NULL
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1339:25: note: considering unrolling loop 3 at BB 63
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1325:34: note: considering unrolling loop 2 at BB 46
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1322:12: note: considering unrolling loop 1 at BB 44
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1132:9: note: considering unrolling loop 4 at BB 17
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:1206:32: note: considering unrolling loop 5 at BB 39
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2206:20: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2206:20: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2229:9: missed: statement clobbers memory: _3 = get_terminal_cols ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2229:9: note: ***** Analysis failed with vector mode VOID
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2252:9: missed: statement clobbers memory: _3 = get_terminal_rows ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2252:9: note: ***** Analysis failed with vector mode VOID
BB 38 is always executed in loop 3
BB 37 is always executed in loop 2
BB 15 is always executed in loop 5
BB 17 is always executed in loop 4
BB 12 is always executed in loop 6
BB 4 is always executed in loop 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is 1
loop 5's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: statement clobbers memory: free (_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:17: missed: statement clobbers memory: res_94 = pipeline_done_try_recv (w_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:10: missed: statement clobbers memory: _92 = __atomic_load_8 (__atomic_load_ptr_91, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2345:29: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2345:29: missed: not vectorized: unsupported control flow in loop.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2348:24: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: statement clobbers memory: free (_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2341:6: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2341:6: missed: not vectorized: loop nest containing two or more consecutive inner loops cannot be vectorized
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2283:23: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2283:23: missed: not vectorized: unsupported outerloop form.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:44: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:44: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:74: missed: couldn't vectorize loop
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:74: missed: not vectorized: latch block not empty.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2309:1: note: vectorized 0 loops in function.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: failed: evolution of base is not affine.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: statement clobbers memory: free (_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:17: missed: statement clobbers memory: res_94 = pipeline_done_try_recv (w_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:10: missed: statement clobbers memory: _92 = __atomic_load_8 (__atomic_load_ptr_91, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2315:30: missed: statement clobbers memory: cmd_41 = pipeline_ui_cmd_recv ();
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _72 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 152B].data, &MEM[(struct jstr_ty *)&G + 152B].size, &MEM[(struct jstr_ty *)&G + 152B].capacity, _6, _4);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: missed: statement clobbers memory: _11 = strlen (_10);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _73 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 248B].data, &MEM[(struct jstr_ty *)&G + 248B].size, &MEM[(struct jstr_ty *)&G + 248B].capacity, _10, _11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: missed: statement clobbers memory: _16 = strlen (_15);
/usr/local/include/jstr/builder.h:642:103: missed: statement clobbers memory: _74 = jstr_append_len (&MEM[(struct jstr_ty *)&G + 272B].data, &MEM[(struct jstr_ty *)&G + 272B].size, &MEM[(struct jstr_ty *)&G + 272B].capacity, _15, _16);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2340:3: missed: statement clobbers memory: grep_interactive_loop (_20, &G.interactive_find_buf, &G.interactive_files_buf, &G.interactive_include_buf, &G.interactive_exclude_buf, root_42);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2276:3: missed: statement clobbers memory: __atomic_store_1 (__atomic_store_ptr_90, 1, 3);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:10: missed: statement clobbers memory: _92 = __atomic_load_8 (__atomic_load_ptr_91, 2);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2278:10: missed: statement clobbers memory: _93 = pipeline_worker_count ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2280:4: missed: statement clobbers memory: nanosleep (&ts, 0B);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2283:25: missed: statement clobbers memory: _97 = pipeline_worker_count ();
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:17: missed: statement clobbers memory: res_94 = pipeline_done_try_recv (w_95);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2286:4: missed: statement clobbers memory: ui_result_free (res_94);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2327:4: missed: statement clobbers memory: pipeline_ui_ack_send (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2319:4: missed: statement clobbers memory: pipeline_ui_ack_send (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2339:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 2339, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2337:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 2337, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2335:4: missed: statement clobbers memory: jstr_internal_errdie.constprop ("/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c", 2335, &__PRETTY_FUNCTION__, "%s", "Out of memory.\n");
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2349:4: missed: statement clobbers memory: free (_26);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2350:3: missed: statement clobbers memory: free (_28);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2351:3: missed: statement clobbers memory: free (grep_retire_pending.208_70);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: ***** Analysis succeeded with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: SLPing BB part
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: Costing subgraph: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: node 0x38d6cfe8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	children 0x38d6d088
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: node (constant) 0x38d6d088 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: Cost model analysis: 
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: Cost model analysis for part in loop 6:
  Vector cost: 32
  Scalar cost: 32
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: Basic block will be vectorized using SLP
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: optimized: basic block part vectorized using 16 byte vectors
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: Vectorizing SLP tree:
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: node 0x38d6cfe8 (max_nunits=2, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: op template: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	stmt 0 ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	stmt 1 ts.tv_nsec = 1000000;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	children 0x38d6d088
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: node (constant) 0x38d6d088 (max_nunits=1, refcnt=1) vector(2) long int
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: 	{ 0, 1000000 }
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: ------>vectorizing SLP node starting from: ts.tv_sec = 0;
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: transform store.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: create vector_type-pointer variable to type: vector(2) long int  vectorizing a pointer ref: ts.tv_sec
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: created &ts
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: add new stmt: MEM <vector(2) long int> [(long int *)&ts] = { 0, 1000000 };
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: vectorizing stmts using SLP.
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2279:20: note: ***** The result for vector mode V32QI would be the same
BB 38 is always executed in loop 3
BB 37 is always executed in loop 2
BB 15 is always executed in loop 5
BB 17 is always executed in loop 4
BB 13 is always executed in loop 6
BB 4 is always executed in loop 1
loop 2's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 3's coldest_outermost_loop is 2, hotter_than_inner_loop is NULL
loop 1's coldest_outermost_loop is 1, hotter_than_inner_loop is NULL
loop 4's coldest_outermost_loop is 4, hotter_than_inner_loop is 1
loop 5's coldest_outermost_loop is 4, hotter_than_inner_loop is NULL
loop 6's coldest_outermost_loop is 6, hotter_than_inner_loop is 1
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2348:24: note: considering unrolling loop 3 at BB 40
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2345:29: note: considering unrolling loop 2 at BB 38
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2285:44: note: considering unrolling loop 5 at BB 15
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2283:23: note: considering unrolling loop 4 at BB 17
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2277:74: note: considering unrolling loop 6 at BB 13
considering unrolling loop with constant number of iterations
considering unrolling loop with runtime-computable number of iterations
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/terminal.c:2315:30: note: considering unrolling loop 1 at BB 4
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:284:7: missed: statement clobbers memory: _49 = ui_report_changed (_48, _47);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:279:8: missed: statement clobbers memory: _42 = ui_replaced_buf (_41, _40);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:263:8: missed: statement clobbers memory: _19 = isatty (0);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:263:32: missed: statement clobbers memory: _20 = isatty (1);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:267:9: missed: statement clobbers memory: ui_scan_file (_32, _31, _30, _29, _28, _27, _26, _25, &matches);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:272:6: missed: statement clobbers memory: ui_file_pushback (&G.files, _37, _36, _35, _34);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:264:5: missed: statement clobbers memory: ui_file_pushback (&G.files, pretmp_78, pretmp_77, _22, pretmp_76);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:256:9: missed: statement clobbers memory: _13 = ui_replaced_buf (_12, _11);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: missed: statement clobbers memory: ui_file_pushback (&G.files, pretmp_75, _8, _7, _6);
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: note: ***** Analysis failed with vector mode V8SI
/home/james/.local/src/iakobvs-workspace/find-and-replace/src/ui.c:253:5: note: ***** Skipping vector mode V32QI, which would repeat the analysis for V8SI
cc /tmp/far-gcc-remarks/main.o /tmp/far-gcc-remarks/io.o /tmp/far-gcc-remarks/traverse.o /tmp/far-gcc-remarks/process.o /tmp/far-gcc-remarks/terminal.o /tmp/far-gcc-remarks/vim.o /tmp/far-gcc-remarks/procfs.o /tmp/far-gcc-remarks/grep_worker.o /tmp/far-gcc-remarks/spsc.o /tmp/far-gcc-remarks/spmc.o /tmp/far-gcc-remarks/pipeline.o /tmp/far-gcc-remarks/ui.o -o /tmp/far-gcc-remarks/find-and-replace -L/usr/local/lib -pthread -ljstr
make: Leaving directory '/home/james/.local/src/iakobvs-workspace/find-and-replace'
```
