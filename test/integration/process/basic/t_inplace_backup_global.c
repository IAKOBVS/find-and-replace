/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_backup_global() {\n"
    "\ttd=$1; printf 'one one one\\n' > \"$td/f\"\n"
    "\t\"$PROG\" one two -i.bak -g \"$td/f\" 2>/dev/null\n"
    "\tc=$(cat \"$td/f\"); b=$(cat \"$td/f.bak\" 2>/dev/null)\n"
    "\t[ \"$c\" = 'two two two' ] && [ \"$b\" = 'one one one' ] && echo PASS > \"$td/result\" || echo \"FAIL: content [$c] backup [$b]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_backup_global \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_backup_global_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_backup_global", case_script);
}
