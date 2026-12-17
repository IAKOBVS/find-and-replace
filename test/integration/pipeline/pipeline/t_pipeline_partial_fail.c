/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_partial_fail() {\n"
    "\ttd=$1; mkdir -p \"$td/sub1\" \"$td/sub2\"\n"
    "\tprintf 'aaa\\n' > \"$td/sub1/f\"\n"
    "\trc=0; \"$PROG\" aaa bbb -i -r \"$td/sub1\" \"$td/sub2/nonexistent\" > /dev/null 2>&1 || rc=$?\n"
    "\tcontent=$(cat \"$td/sub1/f\")\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$content\" = 'bbb' ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc content=[$content]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_partial_fail \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_partial_fail_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_partial_fail", case_script);
}
