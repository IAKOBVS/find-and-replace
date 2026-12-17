/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_identical() {\n"
    "\ttd=$1; printf 'unchanged\\n' > \"$td/f\"\n"
    "\t\"$PROG\" unchanged unchanged -i \"$td/f\" > /dev/null 2>&1\n"
    "\t[ \"$(cat \"$td/f\")\" = 'unchanged' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected unchanged got [$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_identical \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_identical_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_identical", case_script);
}
