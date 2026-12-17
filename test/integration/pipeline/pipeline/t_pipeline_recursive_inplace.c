/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_recursive_inplace() {\n"
    "\ttd=$1; mkdir -p \"$td/sub/deep\"\n"
    "\tprintf 'foo\\n' > \"$td/sub/a\"\n"
    "\tprintf 'foo\\n' > \"$td/sub/bb\"\n"
    "\tprintf 'foo\\n' > \"$td/sub/deep/ccc\"\n"
    "\t\"$PROG\" foo bar -i -r \"$td/sub\" 2>/dev/null\n"
    "\ta=$(cat \"$td/sub/a\"); b=$(cat \"$td/sub/bb\"); c=$(cat \"$td/sub/deep/ccc\")\n"
    "\t[ \"$a\" = 'bar' ] && [ \"$b\" = 'bar' ] && [ \"$c\" = 'bar' ] && echo PASS > \"$td/result\" || echo \"FAIL: a[$a] b[$b] c[$c]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_recursive_inplace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_recursive_inplace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_recursive_inplace", case_script);
}
