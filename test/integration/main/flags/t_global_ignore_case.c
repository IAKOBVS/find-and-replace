/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_global_ignore_case() {\n"
    "\ttd=$1; out=$(printf 'AaA AaA AaA\\n' | \"$PROG\" aaa xxx -I -g 2>/dev/null)\n"
    "\t[ \"$out\" = 'xxx xxx xxx' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [xxx xxx xxx] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_global_ignore_case \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_global_ignore_case_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_global_ignore_case", case_script);
}
