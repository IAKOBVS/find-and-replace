/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backref_reorder() {\n"
    "\ttd=$1; out=$(printf 'apple, banana, cherry\\n' | \"$PROG\" '([a-z]+), ([a-z]+), ([a-z]+)' '\\\\3, \\\\1, \\\\2' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = 'cherry, apple, banana' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [cherry, apple, banana] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backref_reorder \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backref_reorder_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backref_reorder", case_script);
}
