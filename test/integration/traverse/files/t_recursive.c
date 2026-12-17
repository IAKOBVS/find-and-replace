/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'deep\\n' > \"$td/sub/a.txt\"; printf 'deep\\n' > \"$td/sub/b.c\"\n"
    "\t\"$PROG\" deep shallow -i -r \"$td/sub\" 2>/dev/null\n"
    "\tt1=$(cat \"$td/sub/a.txt\"); t2=$(cat \"$td/sub/b.c\")\n"
    "\t[ \"$t1\" = 'shallow' ] && [ \"$t2\" = 'shallow' ] && echo PASS > \"$td/result\" || echo \"FAIL: txt [$t1] c [$t2]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_recursive", case_script);
}
