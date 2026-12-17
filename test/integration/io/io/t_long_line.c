/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_long_line() {\n"
    "\ttd=$1; long=$(printf '%1000s' | tr ' ' 'a')\n"
    "\tout=$(printf '%s\\n' \"$long\" | \"$PROG\" xxyyzz 'REPLACED' 2>/dev/null)\n"
    "\t[ \"$out\" = \"$long\" ] && echo PASS > \"$td/result\" || echo \"FAIL: long line mismatch\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_long_line \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_long_line_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_long_line", case_script);
}
