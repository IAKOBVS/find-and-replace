/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_multi_file() {\n"
    "\ttd=$1; printf 'abc\\n' > \"$td/1\"; printf 'abc\\n' > \"$td/2\"\n"
    "\t\"$PROG\" abc xyz -i \"$td/1\" \"$td/2\" 2>/dev/null\n"
    "\tc1=$(cat \"$td/1\"); c2=$(cat \"$td/2\")\n"
    "\t[ \"$c1\" = 'xyz' ] && [ \"$c2\" = 'xyz' ] && echo PASS > \"$td/result\" || echo \"FAIL: file1 [$c1] file2 [$c2]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_multi_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_multi_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_multi_file", case_script);
}
