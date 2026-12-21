/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "# Empty and dash-prefixed -j values are rejected before the numeric parse.\n"
    "t_j_invalid_value_forms() {\n"
    "\ttd=$1\n"
    "\trc=0; \"$PROG\" a b -j '' < /dev/null > \"$td/out1\" 2>&1 || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] || { echo \"FAIL: -j '' accepted\" > \"$td/result\"; return; }\n"
    "\tgrep -q 'invalid worker count' \"$td/out1\" || { echo \"FAIL: -j '' message missing\" > \"$td/result\"; return; }\n"
    "\trc=0; \"$PROG\" a b -j -1 < /dev/null > \"$td/out2\" 2>&1 || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] || { echo \"FAIL: -j -1 accepted\" > \"$td/result\"; return; }\n"
    "\tgrep -q 'invalid worker count' \"$td/out2\" || { echo \"FAIL: -j -1 message missing\" > \"$td/result\"; return; }\n"
    "\techo PASS > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_j_invalid_value_forms \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_j_invalid_value_forms_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_j_invalid_value_forms", case_script);
}
