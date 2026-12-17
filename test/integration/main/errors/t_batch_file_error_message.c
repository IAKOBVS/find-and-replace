/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_batch_file_error_message() {\n"
    "\ttd=$1; printf 'foo\\n' > \"$td/good\"; printf 'foo\\n' > \"$td/bad\"; chmod 000 \"$td/bad\"\n"
    "\trc=0; \"$PROG\" foo bar -i -q \"$td/good\" \"$td/bad\" > /dev/null 2> \"$td/err\" || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && grep -q 'error processing 2 files' \"$td/err\" && \\\n"
    "\t\techo PASS > \"$td/result\" || echo \"FAIL: rc=$rc err=[$(cat \"$td/err\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_batch_file_error_message \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_batch_file_error_message_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_batch_file_error_message", case_script);
}
