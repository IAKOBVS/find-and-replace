/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backref_nested_groups() {\n"
    "\ttd=$1; out=$(printf 'date: 2023-10-25\\n' | \"$PROG\" '(([0-9]{4})-([0-9]{2})-([0-9]{2}))' 'Year: \\\\2, Month: \\\\3, Day: \\\\4 (Full: \\\\1)' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = 'date: Year: 2023, Month: 10, Day: 25 (Full: 2023-10-25)' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [date: Year: 2023, Month: 10, Day: 25 (Full: 2023-10-25)] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backref_nested_groups \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backref_nested_groups_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backref_nested_groups", case_script);
}
