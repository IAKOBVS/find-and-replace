/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_G_then_global() {\n"
    "\ttd=$1; out=$(printf 'la la la\\n' | \"$PROG\" la lu -gG 2>/dev/null)\n"
    "\t[ \"$out\" = 'lu la la' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [lu la la] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_G_then_global \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_G_then_global_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_G_then_global", case_script);
}
