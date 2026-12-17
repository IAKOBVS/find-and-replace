/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_G_inplace() {\n"
    "\ttd=$1; printf 'la la la\\n' > \"$td/f\"\n"
    "\t\"$PROG\" la lu -i -G \"$td/f\" 2>/dev/null\n"
    "\tcontent=$(cat \"$td/f\")\n"
    "\t[ \"$content\" = 'lu la la' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [lu la la] got [$content]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_G_inplace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_G_inplace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_G_inplace", case_script);
}
