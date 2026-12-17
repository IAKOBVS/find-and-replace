/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_multi_worker_grep() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tfor i in $(seq 1 100); do printf 'hit %s\\n' \"$i\" > \"$td/sub/f$i\"; done\n"
    "\tn=$(\"$PROG\" hit x --grep -r -j 4 \"$td/sub\" 2>/dev/null | wc -l)\n"
    "\t[ \"$n\" -eq 100 ] && echo PASS > \"$td/result\" || echo \"FAIL: got $n grep lines\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_multi_worker_grep \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_multi_worker_grep_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_multi_worker_grep", case_script);
}
