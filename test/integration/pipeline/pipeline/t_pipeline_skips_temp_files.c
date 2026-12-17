/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_skips_temp_files() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'foo\\n' > \"$td/sub/f\"\n"
    "\tprintf 'foo\\n' > \"$td/sub/f.far_tmp_abc123\"\n"
    "\trc=0; \"$PROG\" foo bar -i -r -j 12 \"$td/sub\" > /dev/null 2>&1 || rc=$?\n"
    "\ta=$(cat \"$td/sub/f\"); tmp=$(cat \"$td/sub/f.far_tmp_abc123\")\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$a\" = 'bar' ] && [ \"$tmp\" = 'foo' ] && \\\n"
    "\t\techo PASS > \"$td/result\" || echo \"FAIL: rc=$rc a=[$a] tmp=[$tmp]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_skips_temp_files \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_skips_temp_files_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_skips_temp_files", case_script);
}
