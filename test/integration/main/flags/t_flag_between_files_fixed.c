/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_flag_between_files_fixed() {\n"
    "\ttd=$1\n"
    "\tprintf 'abc123\\n' > \"$td/b1\"\n"
    "\tprintf 'abc123\\n' > \"$td/b2\"\n"
    "\t\"$PROG\" '[0-9]+' X -R -E -i \"$td/b1\" -F \"$td/b2\" 2>/dev/null\n"
    "\trc=$?\n"
    "\tb1=$(cat \"$td/b1\"); b2=$(cat \"$td/b2\")\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$b1\" = 'abcX' ] && [ \"$b2\" = 'abc123' ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc b1=[$b1] b2=[$b2]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_flag_between_files_fixed \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_flag_between_files_fixed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_flag_between_files_fixed", case_script);
}
