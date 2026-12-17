/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backref_max_digits() {\n"
    "\ttd=$1; out=$(printf '1 2 3 4 5 6 7 8 9\\n' | \"$PROG\" '([0-9]) ([0-9]) ([0-9]) ([0-9]) ([0-9]) ([0-9]) ([0-9]) ([0-9]) ([0-9])' '\\\\9 \\\\8 \\\\7 \\\\6 \\\\5 \\\\4 \\\\3 \\\\2 \\\\1' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = '9 8 7 6 5 4 3 2 1' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [9 8 7 6 5 4 3 2 1] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backref_max_digits \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backref_max_digits_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backref_max_digits", case_script);
}
