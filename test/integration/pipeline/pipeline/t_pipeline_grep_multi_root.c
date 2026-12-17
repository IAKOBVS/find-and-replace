/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_grep_multi_root() {\n"
    "\ttd=$1; mkdir -p \"$td/r1\" \"$td/r2\"\n"
    "\tprintf 'hit one\\n' > \"$td/r1/a\"\n"
    "\tprintf 'hit two\\n' > \"$td/r2/b\"\n"
    "\t\"$PROG\" hit hit --grep -r \"$td/r1\" \"$td/r2\" > \"$td/out\" 2>/dev/null\n"
    "\trc=$?\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\tcase \"$out\" in\n"
    "\t\t*\"a:1:hit one\"*\"b:1:hit two\"*) order=1 ;;\n"
    "\t\t*) order=0 ;;\n"
    "\tesac\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$order\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_grep_multi_root \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_grep_multi_root_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_grep_multi_root", case_script);
}
