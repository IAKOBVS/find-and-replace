/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_nonexistent_among_valid() {\n"
    "\ttd=$1; printf 'good\\n' > \"$td/good\"\n"
    "\trc=0; \"$PROG\" good replaced -i \"$td/good\" \"$td/nope\" > /dev/null 2>&1 || rc=$?\n"
    "\t[ \"$(cat \"$td/good\")\" = 'replaced' ] && [ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: good=[$(cat \"$td/good\")] rc=$rc\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_nonexistent_among_valid \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_nonexistent_among_valid_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_nonexistent_among_valid", case_script);
}
