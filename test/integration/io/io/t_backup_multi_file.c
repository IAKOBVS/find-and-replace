/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_multi_file() {\n"
    "\ttd=$1; printf 'alpha\\n' > \"$td/f1\"; printf 'beta\\n' > \"$td/f2\"\n"
    "\t\"$PROG\" alpha aaaa -i.bak \"$td/f1\" \"$td/f2\" > /dev/null 2>&1\n"
    "\tc1=$(cat \"$td/f1\"); c2=$(cat \"$td/f2\"); b1=$(cat \"$td/f1.bak\" 2>/dev/null || echo 'NONE')\n"
    "\t[ \"$c1\" = 'aaaa' ] && [ \"$c2\" = 'beta' ] && [ \"$b1\" = 'alpha' ] && echo PASS > \"$td/result\" || echo \"FAIL: f1 [$c1] f2 [$c2] b1 [$b1]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_multi_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_multi_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_multi_file", case_script);
}
