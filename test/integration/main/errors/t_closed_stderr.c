/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_closed_stderr() {\n"
    "\ttd=$1; printf 'foo\\n' > \"$td/f\"\n"
    "\trc=0; \"$PROG\" foo bar -i \"$td/f\" 2>&- || rc=$?\n"
    "\tnow=$(cat \"$td/f\")\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$now\" = 'bar' ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc now=[$now]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_closed_stderr \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_closed_stderr_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_closed_stderr", case_script);
}
