/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_edge_backref_out_of_bounds() {\n"
    "\ttd=$1; out=$(printf 'a b\\n' | \"$PROG\" '([a-z]) ([a-z])' '\\\\3' -RE 2>/dev/null)\n"
    "\tif [ \"$out\" = '' ] || [ \"$out\" = '\\3' ] || [ \"$out\" = 'a b' ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: unexpected out of bounds backref behavior: [$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_edge_backref_out_of_bounds \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_edge_backref_out_of_bounds_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_edge_backref_out_of_bounds", case_script);
}
