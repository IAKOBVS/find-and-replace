/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_flag_last_wins() {\n"
    "\ttd=$1; printf 'x\\n' > \"$td/f\"\n"
    "\t\"$PROG\" x y -ibak -i \"$td/f\" > /dev/null 2>&1\n"
    "\t[ \"$(cat \"$td/f\")\" = 'y' ] && [ ! -e \"$td/f.bak\" ] && echo PASS > \"$td/result\" || echo \"FAIL: f=[$(cat \"$td/f\")] bak=$([ -e \"$td/f.bak\" ] && echo yes || echo no)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_flag_last_wins \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_flag_last_wins_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_flag_last_wins", case_script);
}
