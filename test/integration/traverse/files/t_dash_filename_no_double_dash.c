/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_dash_filename_no_double_dash() {\n"
    "\ttd=$1; printf 'match\\n' > \"$td/-f\"\n"
    "\tout=$(\"$PROG\" match replaced < \"$td/-f\" 2>/dev/null)\n"
    "\t[ \"$out\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [replaced] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_dash_filename_no_double_dash \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_dash_filename_no_double_dash_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_dash_filename_no_double_dash", case_script);
}
