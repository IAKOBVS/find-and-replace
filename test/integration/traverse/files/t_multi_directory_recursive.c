/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_multi_directory_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/d1\" \"$td/d2\"\n"
    "\tprintf 'hello\\n' > \"$td/d1/a.txt\"; printf 'world\\n' > \"$td/d2/b.txt\"\n"
    "\t\"$PROG\" hello hi -i -r \"$td/d1\" \"$td/d2\" 2>/dev/null\n"
    "\tca=$(cat \"$td/d1/a.txt\"); cb=$(cat \"$td/d2/b.txt\")\n"
    "\t[ \"$ca\" = 'hi' ] && [ \"$cb\" = 'world' ] && echo PASS > \"$td/result\" || echo \"FAIL: d1 [$ca] d2 [$cb]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_multi_directory_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_multi_directory_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_multi_directory_recursive", case_script);
}
