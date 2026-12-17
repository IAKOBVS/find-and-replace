/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    FAR_CASE_PIPELINE_BIN
    "\n"
    "t_pipeline_grep_regex_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'abc\\nxyz\\n' > \"$td/sub/f\"\n"
    "\t\"$PROG\" 'a.c' X --grep -R -r \"$td/sub\" > \"$td/out\" 2>/dev/null\n"
    "\trc=$?\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\tcase \"$out\" in\n"
    "\t\t*\"f:1:abc\"*) hit=1 ;;\n"
    "\t\t*) hit=0 ;;\n"
    "\tesac\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$hit\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_grep_regex_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_grep_regex_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_grep_regex_recursive", case_script);
}
