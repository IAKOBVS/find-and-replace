/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_include_and_exclude_same_glob() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'aaa\\n' > \"$td/sub/a.txt\"; printf 'aaa\\n' > \"$td/sub/b.txt\"\n"
    "\t\"$PROG\" aaa REPLACED -i -r --include '\\.txt$' --exclude '\\.txt$' \"$td/sub\" 2>/dev/null\n"
    "\tca=$(cat \"$td/sub/a.txt\"); cb=$(cat \"$td/sub/b.txt\")\n"
    "\t[ \"$ca\" = 'aaa' ] && [ \"$cb\" = 'aaa' ] && echo PASS > \"$td/result\" || echo \"FAIL: a [$ca] b [$cb]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_include_and_exclude_same_glob \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_include_and_exclude_same_glob_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_include_and_exclude_same_glob", case_script);
}
