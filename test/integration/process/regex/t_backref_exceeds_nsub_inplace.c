/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backref_exceeds_nsub_inplace() {\n"
    "\ttd=$1; printf 'hello world\\n' > \"$td/f\"\n"
    "\trc=0\n"
    "\t\"$PROG\" '(hello)' '\\\\1\\\\2' -E -R -i \"$td/f\" >/dev/null 2>\"$td/err\" || rc=$?\n"
    "\tif [ \"$rc\" -ne 0 ] && grep -q 'Replace backreference \\\\2 exceeds find capture groups (1)' \"$td/err\"; then\n"
    "\t\t[ \"$(cat \"$td/f\")\" = 'hello world' ] && echo PASS > \"$td/result\" || echo \"FAIL: file changed\" > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc err=[$(cat \"$td/err\" 2>/dev/null)]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backref_exceeds_nsub_inplace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backref_exceeds_nsub_inplace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backref_exceeds_nsub_inplace", case_script);
}
