/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_extended_regex() {\n"
    "\ttd=$1; out=$(printf 'foo bar baz\\n' | \"$PROG\" '(foo|bar)' 'X' -E 2>/dev/null)\n"
    "\t[ \"$out\" = 'X bar baz' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [X bar baz] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_extended_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_extended_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_extended_regex", case_script);
}
