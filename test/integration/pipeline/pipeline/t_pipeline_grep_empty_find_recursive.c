/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_grep_empty_find_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'abc\\n' > \"$td/sub/f\"\n"
    "\t\"$PROG\" '' X --grep -r \"$td/sub\" > \"$td/out\" 2>/dev/null\n"
    "\trc=$?\n"
    "\t[ \"$rc\" -eq 0 ] && [ ! -s \"$td/out\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc size=$(wc -c < \"$td/out\")\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_grep_empty_find_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_grep_empty_find_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_grep_empty_find_recursive", case_script);
}
