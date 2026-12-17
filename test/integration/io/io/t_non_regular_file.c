/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_non_regular_file() {\n"
    "\ttd=$1\n"
    "\tif command -v mkfifo > /dev/null 2>&1; then\n"
    "\t\tmkfifo \"$td/fifo\" 2>/dev/null\n"
    "\t\trc=0; \"$PROG\" foo bar -i \"$td/fifo\" > /dev/null 2>&1 || rc=$?\n"
    "\t\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: FIFO should error\" > \"$td/result\"\n"
    "\telse\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_non_regular_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_non_regular_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_non_regular_file", case_script);
}
