/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_quiet_long_flag() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello\\n' > \"$td/f\"\n"
    "\t\"$PROG\" hello bye -i --quiet \"$td/f\" 2>\"$td/err\" >/dev/null\n"
    "\t[ \"$(cat \"$td/f\")\" = 'bye' ] && [ ! -s \"$td/err\" ] && echo PASS > \"$td/result\" || echo \"FAIL: file=[$(cat \"$td/f\")] err=[$(cat \"$td/err\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_quiet_long_flag \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_quiet_long_flag_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_quiet_long_flag", case_script);
}
