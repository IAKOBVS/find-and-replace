/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_z_flag_with_empty_find() {\n"
    "\ttd=$1; out=$(printf 'abc\\n' | \"$PROG\" '' X -Rz 2>/dev/null)\n"
    "\t[ \"$out\" = 'abc' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [abc] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_z_flag_with_empty_find \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_z_flag_with_empty_find_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_z_flag_with_empty_find", case_script);
}
