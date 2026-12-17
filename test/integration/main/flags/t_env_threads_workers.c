/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_env_threads_workers() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tfor i in 1 2 3 4; do printf 'foo\\n' > \"$td/sub/f$i\"; done\n"
    "\trc=0; FAR_THREADS=4 \"$PROG\" foo bar -i -r \"$td/sub\" 2>/dev/null || rc=$?\n"
    "\tbad=0\n"
    "\tfor f in \"$td\"/sub/f*; do [ \"$(cat \"$f\")\" = 'bar' ] || bad=$((bad + 1)); done\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$bad\" -eq 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc bad=$bad\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_env_threads_workers \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_env_threads_workers_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_env_threads_workers", case_script);
}
