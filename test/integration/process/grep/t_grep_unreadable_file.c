/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_grep_unreadable_file() {\n"
    "\ttd=$1\n"
    "\tprintf 'hit\\n' > \"$td/f\"\n"
    "\tchmod 000 \"$td/f\"\n"
    "\trc=0; \"$PROG\" hit x --grep \"$td/f\" > /dev/null 2> \"$td/err\" || rc=$?\n"
    "\tchmod 644 \"$td/f\"\n"
    "\t[ \"$rc\" -eq 2 ] && grep -q 'error processing' \"$td/err\" && \\\n"
    "\t\techo PASS > \"$td/result\" || echo \"FAIL: rc=$rc err=[$(cat \"$td/err\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_unreadable_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_unreadable_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_unreadable_file", case_script);
}
