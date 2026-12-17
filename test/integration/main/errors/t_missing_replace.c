/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_missing_replace() {\n"
    "\ttd=$1; rc=0; \"$PROG\" find > /dev/null 2>&1 || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: missing REPLACE should exit non-zero\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_missing_replace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_missing_replace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_missing_replace", case_script);
}
