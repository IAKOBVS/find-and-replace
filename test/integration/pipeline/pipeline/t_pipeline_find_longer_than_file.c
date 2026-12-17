/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    FAR_CASE_PIPELINE_BIN
    "\n"
    "t_pipeline_find_longer_than_file() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'a\\n' > \"$td/sub/f\"\n"
    "\tout=$(\"$PROG\" 'longer-than-the-file' x -r \"$td/sub\" 2>/dev/null)\n"
    "\t[ -z \"$out\" ] && echo PASS > \"$td/result\" || echo \"FAIL: expected no output got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_find_longer_than_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_find_longer_than_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_find_longer_than_file", case_script);
}
