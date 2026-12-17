/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_grep_stdout_error() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'hit\\n' > \"$td/sub/f\"\n"
    "\trc=0; stdbuf -o0 \"$PROG\" hit x --grep -r \"$td/sub\" > /dev/full 2>/dev/null || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: grep stdout error should exit nonzero (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_grep_stdout_error \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_grep_stdout_error_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_grep_stdout_error", case_script);
}
