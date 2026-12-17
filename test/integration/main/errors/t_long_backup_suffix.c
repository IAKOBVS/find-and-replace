/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_long_backup_suffix() {\n"
    "\ttd=$1; printf 'content\\n' > \"$td/f\"\n"
    "\tsuffix=$(awk 'BEGIN{for(i=0;i<5000;i++) printf \"x\"}')\n"
    "\trc=0; msg=$(\"$PROG\" content replaced -i\".$suffix\" \"$td/f\" 2>&1 >/dev/null) || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: long backup suffix should error (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_long_backup_suffix \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_long_backup_suffix_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_long_backup_suffix", case_script);
}
