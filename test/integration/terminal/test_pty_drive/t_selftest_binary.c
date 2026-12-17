/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    FAR_CASE_PTY_DRIVER_SELFTEST
    "\n"
    "t_selftest_binary() {\n"
    "\ttd=$1\n"
    "\tif [ ! -x \"$SELFTEST\" ]; then\n"
    "\t\techo \"FAIL: pty_drive_selftest not executable at $SELFTEST\" > \"$td/result\"\n"
    "\t\treturn\n"
    "\tfi\n"
    "\t\"$SELFTEST\" > \"$td/out\" 2>&1\n"
    "\trc=$?\n"
    "\tif [ \"$rc\" -eq 0 ] && ! grep -q 'FAIL' \"$td/out\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: selftest rc=$rc last=[$(tail -n 1 \"$td/out\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_selftest_binary \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_selftest_binary_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_selftest_binary", case_script);
}
