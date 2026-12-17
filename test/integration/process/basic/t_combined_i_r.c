/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_combined_i_r() {\n"
    "\ttd=$1; printf 'hello\\n' > \"$td/f\"; \"$PROG\" hello hi -ir \"$td/f\" 2>/dev/null\n"
    "\tbak=$(cat \"$td/fr\" 2>/dev/null); orig=$(cat \"$td/f\" 2>/dev/null)\n"
    "\t[ \"$orig\" = 'hi' ] && [ \"$bak\" = 'hello' ] && echo PASS > \"$td/result\" || echo \"FAIL: orig [$orig] bak [$bak]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_combined_i_r \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_combined_i_r_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_combined_i_r", case_script);
}
