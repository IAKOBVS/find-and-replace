/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "TEST_BIN_DIR=${PIPELINE_TEST_BIN_DIR:-\"$PROG_DIR/tests/pipeline/pipeline_bin\"}\n"
    "\n"
    "t_pipeline_confirm_abort_on_read_error() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 600 ]; do\n"
    "\t\tprintf 'old\\n' > \"$td/sub/f$i\"\n"
    "\t\tchmod 000 \"$td/sub/f$i\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\t\"$PROG_DIR/tests/pty_drive\" --prog \"$PROG\" --out \"$td/out\" --rc \"$td/rc\" --noready --timeout 30 -- old new -c -i -r \"$td/sub\" >/dev/null 2>&1\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tchmod -R u+rwX \"$td/sub\"\n"
    "\tcase \"$rc\" in\n"
    "\t\t''|0|timeout|sig:*) ok=0 ;;\n"
    "\t\t*) ok=1 ;;\n"
    "\tesac\n"
    "\t[ \"$ok\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: expected non-zero exit, rc=[$rc]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_pipeline_confirm_abort_on_read_error \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_pipeline_confirm_abort_on_read_error_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_pipeline_confirm_abort_on_read_error", case_script);
}
