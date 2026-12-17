/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_unknown_double_dash_flag() {\n"
    "\ttd=$1; printf 'hello world\\n' > \"$td/f\"\n"
    "\t\"$PROG\" hello goodbye --bogus \"$td/f\" 2>/dev/null > \"$td/out\"\n"
    "\tif [ \"$(cat \"$td/f\")\" = 'hello world' ] && grep -q 'goodbye world' \"$td/out\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: unknown --flag should be ignored; file=[$(cat \"$td/f\")] out=[$(cat \"$td/out\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_unknown_double_dash_flag \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_unknown_double_dash_flag_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_unknown_double_dash_flag", case_script);
}
