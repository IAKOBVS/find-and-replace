/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_flag_between_files_regex() {\n"
    "\ttd=$1\n"
    "\tprintf 'abc123\\n' > \"$td/a1\"\n"
    "\tprintf 'abc123\\n' > \"$td/a2\"\n"
    "\t\"$PROG\" '[0-9]+' X -i \"$td/a1\" -R -E \"$td/a2\" 2>/dev/null\n"
    "\trc=$?\n"
    "\ta1=$(cat \"$td/a1\"); a2=$(cat \"$td/a2\")\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$a1\" = 'abc123' ] && [ \"$a2\" = 'abcX' ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc a1=[$a1] a2=[$a2]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_flag_between_files_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_flag_between_files_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_flag_between_files_regex", case_script);
}
