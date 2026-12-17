/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_confirm_abort_sequential() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'old\\n' > \"$td/sub/a\"\n"
    "\tprintf 'old\\n' > \"$td/sub/b\"\n"
    "\tchmod 000 \"$td/sub/b\"\n"
    "\trc=0; printf 'y\\n' | \"$PROG\" old new -c -i -r \"$td/sub\" > /dev/null 2>&1 || rc=$?\n"
    "\tchmod 644 \"$td/sub/b\"\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: non-tty -c abort should exit nonzero (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_confirm_abort_sequential \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_confirm_abort_sequential_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_confirm_abort_sequential", case_script);
}
