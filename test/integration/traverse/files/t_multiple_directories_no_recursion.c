/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_multiple_directories_no_recursion() {\n"
    "\ttd=$1; mkdir -p \"$td/d1\" \"$td/d2\"\n"
    "\tprintf 'aaa\\n' > \"$td/d1/f\"; printf 'bbb\\n' > \"$td/d2/f\"\n"
    "\t\"$PROG\" aaa replaced \"$td/d1\" \"$td/d2\" > /dev/null 2>&1\n"
    "\tca=$(cat \"$td/d1/f\"); cb=$(cat \"$td/d2/f\")\n"
    "\t[ \"$ca\" = 'aaa' ] && [ \"$cb\" = 'bbb' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected unchanged files got d1=[$ca] d2=[$cb]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_multiple_directories_no_recursion \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_multiple_directories_no_recursion_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_multiple_directories_no_recursion", case_script);
}
