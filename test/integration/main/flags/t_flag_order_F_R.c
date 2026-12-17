/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_flag_order_F_R() {\n"
    "\ttd=$1; out=$(printf 'foo\\n' | \"$PROG\" foo bar -F -R 2>/dev/null)\n"
    "\t[ \"$out\" = 'bar' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [bar] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_flag_order_F_R \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_flag_order_F_R_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_flag_order_F_R", case_script);
}
