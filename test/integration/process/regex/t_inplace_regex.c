/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_regex() {\n"
    "\ttd=$1; printf 'abc123def\\n' > \"$td/f\"\n"
    "\t\"$PROG\" '[0-9]+' 'NUM' -i -E \"$td/f\" 2>/dev/null\n"
    "\tcontent=$(cat \"$td/f\")\n"
    "\t[ \"$content\" = 'abcNUMdef' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [abcNUMdef] got [$content]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_regex", case_script);
}
