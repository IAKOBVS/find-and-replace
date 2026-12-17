/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_include_exclude_combined() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'aaa\\n' > \"$td/sub/a.txt\"; printf 'bbb\\n' > \"$td/sub/b.txt\"; printf 'ccc\\n' > \"$td/sub/c.c\"\n"
    "\t\"$PROG\" aaa REPLACED -i -r --include '\\.txt$' --exclude '^b' \"$td/sub\" 2>/dev/null\n"
    "\tta=$(cat \"$td/sub/a.txt\"); tb=$(cat \"$td/sub/b.txt\"); tc=$(cat \"$td/sub/c.c\")\n"
    "\t[ \"$ta\" = 'REPLACED' ] && [ \"$tb\" = 'bbb' ] && [ \"$tc\" = 'ccc' ] && echo PASS > \"$td/result\" || echo \"FAIL: a [$ta] b [$tb] c [$tc]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_include_exclude_combined \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_include_exclude_combined_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_include_exclude_combined", case_script);
}
