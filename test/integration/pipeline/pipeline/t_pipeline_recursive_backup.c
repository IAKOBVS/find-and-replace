/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_recursive_backup() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'old\\n' > \"$td/sub/a\"\n"
    "\tprintf 'old\\n' > \"$td/sub/b\"\n"
    "\t\"$PROG\" old new -i.bak -r \"$td/sub\" 2>/dev/null\n"
    "\ta=$(cat \"$td/sub/a\"); ab=$(cat \"$td/sub/a.bak\")\n"
    "\tb=$(cat \"$td/sub/b\"); bb=$(cat \"$td/sub/b.bak\")\n"
    "\t[ \"$a\" = 'new' ] && [ \"$ab\" = 'old' ] && [ \"$b\" = 'new' ] && [ \"$bb\" = 'old' ] && echo PASS > \"$td/result\" || echo \"FAIL: a[$a/$ab] b[$b/$bb]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_recursive_backup \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_recursive_backup_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_recursive_backup", case_script);
}
