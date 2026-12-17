/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    FAR_CASE_PIPELINE_BIN
    "\n"
    "t_pipeline_tsan_stress() {\n"
    "\ttd=$1\n"
    "\tif [ ! -x \"$TEST_BIN_DIR/tsan_stress\" ]; then\n"
    "\t\techo \"FAIL: $TEST_BIN_DIR/tsan_stress missing (run python3 build.py build)\" > \"$td/result\"\n"
    "\t\treturn\n"
    "\tfi\n"
    "\tif \"$TEST_BIN_DIR/tsan_stress\" 8 > \"$td/out\" 2>&1; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: tsan stress: $(cat \"$td/out\")\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_tsan_stress \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_tsan_stress_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_tsan_stress", case_script);
}
