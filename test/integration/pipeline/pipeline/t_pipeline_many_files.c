/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    FAR_CASE_PIPELINE_BIN
    "\n"
    "t_pipeline_many_files() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 200 ]; do\n"
    "\t\tprintf 'bulk\\n' > \"$td/sub/f$i\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\t\"$PROG\" bulk done -i -r \"$td/sub\" 2>/dev/null\n"
    "\tbad=0\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 200 ]; do\n"
    "\t\t[ \"$(cat \"$td/sub/f$i\")\" = 'done' ] || bad=$((bad + 1))\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\t[ \"$bad\" -eq 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: $bad of 200 files not replaced\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_many_files \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_many_files_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_many_files", case_script);
}
