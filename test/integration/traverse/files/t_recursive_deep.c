/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_recursive_deep() {\n"
    "\ttd=$1; dir=\"$td/deep\"\n"
    "\tmkdir -p \"$dir/a/b/c/d/e/f/g/h\"\n"
    "\tprintf 'findme\\n' > \"$dir/a/b/c/d/e/f/g/h/target.txt\"\n"
    "\t\"$PROG\" findme found -i -r \"$dir\" > /dev/null 2>&1\n"
    "\t[ \"$(cat \"$dir/a/b/c/d/e/f/g/h/target.txt\")\" = 'found' ] && echo PASS > \"$td/result\" || echo \"FAIL: deep recursion failed\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_recursive_deep \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_recursive_deep_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_recursive_deep", case_script);
}
