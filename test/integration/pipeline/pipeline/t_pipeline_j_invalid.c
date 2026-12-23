/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    FAR_CASE_PIPELINE_BIN
    "\n"
    "t_pipeline_j_invalid() {\n"
    "\ttd=$1\n"
    "\trc=0; \"$PROG\" a b -j 0 < /dev/null > /dev/null 2>&1 || rc=$?\n"
    "\tif [ \"$rc\" -eq 0 ]; then echo \"FAIL: -j 0 accepted\" > \"$td/result\"; return; fi\n"
    "\t# ULONG_MAX overflows the worker-array size guard in pipeline_start: the\n"
    "\t# start must fail cleanly and quickly instead of hanging or continuing\n"
    "\t# with uninitialized state.\n"
    "\trc=0; timeout 10 \"$PROG\" a b -j 18446744073709551615 < /dev/null > /dev/null 2> \"$td/err\" || rc=$?\n"
    "\tif [ \"$rc\" -eq 124 ]; then echo \"FAIL: -j ULONG_MAX hung\" > \"$td/result\"; return; fi\n"
    "\tif [ \"$rc\" -eq 0 ]; then echo \"FAIL: -j ULONG_MAX accepted\" > \"$td/result\"; return; fi\n"
    "\tif ! grep -q \"Can.t start the pipeline threads\" \"$td/err\"; then\n"
    "\t\techo \"FAIL: -j ULONG_MAX missed the pipeline start guard: [$(cat \"$td/err\")]\" > \"$td/result\"; return\n"
    "\tfi\n"
    "\techo PASS > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_j_invalid \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_j_invalid_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_j_invalid", case_script);
}
