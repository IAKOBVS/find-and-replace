/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_single_h() {\n"
    "\ttd=$1\n"
    "\trc=0\n"
    "\t\"$PROG\" -h > \"$td/usage\" 2>/dev/null || rc=$?\n"
    "\tif [ \"$rc\" -eq 0 ] && [ -s \"$td/usage\" ] && grep -q 'Usage' \"$td/usage\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc usage_bytes=$(wc -c < \"$td/usage\" 2>/dev/null)\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_single_h \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_single_h_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_single_h", case_script);
}
