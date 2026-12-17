/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_single_char_confirmed_dir() {\n"
    "\ttd=$1\n"
    "\tcd \"$td\" || exit 1\n"
    "\tprintf 'hello\\n' > f\n"
    "\trc=0\n"
    "\tprintf 'n\\n' | \"$PROG\" '' 'exp' -r -i -c -g -R . >/dev/null 2>\"$td/err\" || rc=$?\n"
    "\tif [ \"$rc\" -eq 0 ] && ! grep -q \"stdin\" \"$td/err\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc err=[$(cat \"$td/err\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_single_char_confirmed_dir \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_single_char_confirmed_dir_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_single_char_confirmed_dir", case_script);
}
