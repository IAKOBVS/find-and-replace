/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_multi_root_order() {\n"
    "\ttd=$1; mkdir -p \"$td/r1\" \"$td/r2\"\n"
    "\tprintf 'x1\\n' > \"$td/r1/a\"\n"
    "\tprintf 'x2\\n' > \"$td/r2/b\"\n"
    "\tout=$(\"$PROG\" x y -r \"$td/r1\" \"$td/r2\" 2>/dev/null)\n"
    "\texp='y1\n"
    "y2'\n"
    "\t[ \"$out\" = \"$exp\" ] && echo PASS > \"$td/result\" || echo \"FAIL: out=[$out] exp=[$exp]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_multi_root_order \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_multi_root_order_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_multi_root_order", case_script);
}
