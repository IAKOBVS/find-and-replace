/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_env_threads_invalid_workers() {\n"
    "\ttd=$1; printf 'hello\\n' > \"$td/f\"\n"
    "\trc=0; FAR_THREADS=garbage \"$PROG\" hello hi -i \"$td/f\" 2>/dev/null || rc=$?\n"
    "\ta=$(cat \"$td/f\")\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$a\" = 'hi' ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc file=[$a]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_env_threads_invalid_workers \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_env_threads_invalid_workers_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_env_threads_invalid_workers", case_script);
}
