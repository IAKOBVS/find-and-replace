/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_include_exclude() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'match\\n' > \"$td/sub/a.txt\"\n"
    "\tprintf 'match\\n' > \"$td/sub/b.txt\"\n"
    "\tprintf 'match\\n' > \"$td/sub/skip.log\"\n"
    "\t\"$PROG\" match replaced -i -r --include '\\.txt$' --exclude '^b' \"$td/sub\" 2>/dev/null\n"
    "\ta=$(cat \"$td/sub/a.txt\"); b=$(cat \"$td/sub/b.txt\"); c=$(cat \"$td/sub/skip.log\")\n"
    "\t[ \"$a\" = 'replaced' ] && [ \"$b\" = 'match' ] && [ \"$c\" = 'match' ] && echo PASS > \"$td/result\" || echo \"FAIL: a[$a] b[$b] log[$c]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_include_exclude \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_include_exclude_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_include_exclude", case_script);
}
