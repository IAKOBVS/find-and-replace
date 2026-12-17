/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_multi_worker_explicit_batch() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tfor i in $(seq 1 100); do printf 'foo\\n' > \"$td/sub/f$i\"; done\n"
    "\tset -- \"$td\"/sub/f*\n"
    "\t\"$PROG\" foo bar -i -j 4 \"$@\" 2>/dev/null\n"
    "\tbad=0\n"
    "\tfor f in \"$td\"/sub/f*; do\n"
    "\t\t[ \"$(cat \"$f\")\" = 'bar' ] || bad=$((bad + 1))\n"
    "\tdone\n"
    "\t[ \"$bad\" -eq 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: $bad explicit files not replaced\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_multi_worker_explicit_batch \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_multi_worker_explicit_batch_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_multi_worker_explicit_batch", case_script);
}
