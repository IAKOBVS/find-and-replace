/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_exclude() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'keep\\n' > \"$td/sub/k.txt\"; printf 'ignore\\n' > \"$td/sub/i.txt\"\n"
    "\t\"$PROG\" keep kept -i --exclude '^i' \"$td/sub/k.txt\" \"$td/sub/i.txt\" 2>/dev/null\n"
    "\ttk=$(cat \"$td/sub/k.txt\"); ti=$(cat \"$td/sub/i.txt\")\n"
    "\t[ \"$tk\" = 'kept' ] && [ \"$ti\" = 'ignore' ] && echo PASS > \"$td/result\" || echo \"FAIL: keep [$tk] ignore [$ti]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_exclude \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_exclude_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_exclude", case_script);
}
