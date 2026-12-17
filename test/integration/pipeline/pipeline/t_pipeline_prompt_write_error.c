/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_prompt_write_error() {\n"
    "\ttd=$1; printf 'old\\n' > \"$td/f\"\n"
    "\trc=0; printf 'y\\n' | stdbuf -o0 \"$PROG\" old new -c -i \"$td/f\" > /dev/full 2> \"$td/err\" || rc=$?\n"
    "\tcase \"$(cat \"$td/err\")\" in\n"
    "\t\t*\"write error on prompt\"*) msg=1 ;;\n"
    "\t\t*) msg=0 ;;\n"
    "\tesac\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$msg\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc msg=$msg\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_prompt_write_error \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_prompt_write_error_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_prompt_write_error", case_script);
}
