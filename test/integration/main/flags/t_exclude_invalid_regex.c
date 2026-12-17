/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_exclude_invalid_regex() {\n"
    "\ttd=$1\n"
    "\tprintf 'xyz\\n' > \"$td/f\"\n"
    "\trc=0\n"
    "\t\"$PROG\" x y --exclude '[' \"$td/f\" >/dev/null 2>\"$td/err\" || rc=$?\n"
    "\tif [ \"$rc\" -ne 0 ] && grep -q -- '--exclude' \"$td/err\" && grep -q 'not a valid regex' \"$td/err\" && [ \"$(cat \"$td/f\")\" = 'xyz' ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc err=[$(cat \"$td/err\")] file=[$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_exclude_invalid_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_exclude_invalid_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_exclude_invalid_regex", case_script);
}
